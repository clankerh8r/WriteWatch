package main

import (
	"sort"
	"strings"
	"time"
)

// Sample is one process's cumulative write counter at a point in time.
type Sample struct {
	PID     uint32
	Created int64 // creation time; guards against PID reuse
	Name    string
	Written uint64
}

type procKey struct {
	pid     uint32
	created int64
}

type point struct {
	at    time.Time
	bytes uint64
}

type program struct {
	total     uint64
	recent    []point
	sustained bool
}

// Row is the state of one program (all processes sharing an exe name).
type Row struct {
	Name      string
	Total     uint64
	Delta     uint64
	GBHour    float64
	Over      bool // rolling rate is at or above the threshold
	Sustained bool // has kept writing for the whole Sustain period
	NewWarn   bool // became sustained on this update
}

type Tracker struct {
	Window    time.Duration // rolling window for the rate
	MinSpan   time.Duration // observe this long before reporting a rate
	Threshold float64       // GB per hour; 0 disables alerts
	Sustain   time.Duration // how long writing must continue before a warning

	start time.Time
	last  map[procKey]uint64
	progs map[string]*program
}

func NewTracker(window, minSpan, sustain time.Duration, threshold float64) *Tracker {
	return &Tracker{Window: window, MinSpan: minSpan, Sustain: sustain, Threshold: threshold,
		progs: map[string]*program{}}
}

// Update takes a full snapshot and returns one Row per program seen so far,
// highest current rate first.
func (t *Tracker) Update(now time.Time, samples []Sample) []Row {
	first := t.last == nil
	if first {
		t.start = now
	}
	next := make(map[procKey]uint64, len(samples))
	delta := map[string]uint64{}
	for _, s := range samples {
		k := procKey{s.PID, s.Created}
		next[k] = s.Written
		name := strings.ToLower(s.Name)
		if t.progs[name] == nil {
			t.progs[name] = &program{}
		}
		prev, seen := t.last[k]
		switch {
		case seen && s.Written >= prev:
			delta[name] += s.Written - prev
		case !seen && !first && s.Created >= t.start.UnixNano():
			// Started while we were watching: all of its writes count.
			delta[name] += s.Written
		}
	}
	t.last = next
	return t.add(now, delta)
}

// Add is like Update, but takes bytes written per program since the last call.
// A program with zero bytes still gets a row.
func (t *Tracker) Add(now time.Time, delta map[string]uint64) []Row {
	if t.start.IsZero() {
		t.start = now
	}
	for name := range delta {
		if t.progs[name] == nil {
			t.progs[name] = &program{}
		}
	}
	return t.add(now, delta)
}

func (t *Tracker) add(now time.Time, delta map[string]uint64) []Row {
	span := now.Sub(t.start)
	if span > t.Window {
		span = t.Window
	}
	cutoff := now.Add(-t.Window)
	keep := now.Add(-max(t.Window, t.Sustain))
	rows := make([]Row, 0, len(t.progs))
	for name, p := range t.progs {
		d := delta[name]
		p.total += d
		if d > 0 {
			p.recent = append(p.recent, point{now, d})
		}
		i := 0
		for i < len(p.recent) && !p.recent[i].at.After(keep) {
			i++
		}
		p.recent = p.recent[i:]
		var sum uint64
		for _, pt := range p.recent {
			if pt.at.After(cutoff) {
				sum += pt.bytes
			}
		}
		r := Row{Name: name, Total: p.total, Delta: d}
		if span >= t.MinSpan && span > 0 {
			r.GBHour = float64(sum) / 1e9 / span.Hours()
			r.Over = t.Threshold > 0 && r.GBHour >= t.Threshold
		}
		r.Sustained = t.isSustained(now, p.recent)
		r.NewWarn = r.Sustained && !p.sustained
		p.sustained = r.Sustained
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.GBHour != b.GBHour {
			return a.GBHour > b.GBHour
		}
		if a.Total != b.Total {
			return a.Total > b.Total
		}
		return a.Name < b.Name
	})
	return rows
}

const slices = 5

// isSustained splits the Sustain period into equal slices. The average over the
// whole period must reach the threshold, and every slice at least half of it.
// A single burst therefore never counts, while small pauses are tolerated.
func (t *Tracker) isSustained(now time.Time, pts []point) bool {
	if t.Threshold <= 0 || t.Sustain <= 0 || now.Sub(t.start) < t.Sustain {
		return false
	}
	width := t.Sustain / slices
	var got [slices]uint64
	var total uint64
	for _, p := range pts {
		age := now.Sub(p.at)
		if age >= t.Sustain {
			continue
		}
		i := min(int(age/width), slices-1)
		got[i] += p.bytes
		total += p.bytes
	}
	need := t.Threshold * 1e9 * t.Sustain.Hours()
	for _, b := range got {
		if float64(b) < need/slices/2 {
			return false
		}
	}
	return float64(total) >= need
}
