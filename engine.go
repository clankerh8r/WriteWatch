package main

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxRows  = 100
	maxFiles = 8
	maxImgs  = 20 // distinct exe paths remembered per program
)

// Item is something that can be looked up. ID is zero if it has no known path.
type Item struct {
	Name string `json:"name"`
	Path string `json:"path"`
	ID   int    `json:"id"`
}

type FileView struct {
	Item
	Bytes  uint64 `json:"bytes"`
	Lookup bool   `json:"lookup"`
}

type ProgramView struct {
	Name   string     `json:"name"`
	Files  []FileView `json:"files"`
	Images []Item     `json:"images"` // exe files seen under this name
	Writes uint64     `json:"fileBytes"`
	Rate   float64    `json:"rate"`
	Paging uint64     `json:"paging"`
	Pipes  uint64     `json:"pipes"`
	All    uint64     `json:"allBytes"`
	Status string     `json:"status"` // ok, burst or sustained
}

type Warning struct {
	Time    string `json:"time"`
	Program string `json:"program"`
	File    string `json:"file"`
}

type State struct {
	Version   string        `json:"version"`
	Running   int           `json:"runningSeconds"`
	FileMode  bool          `json:"fileMode"`
	Notices   []string      `json:"notices"`
	Threshold float64       `json:"threshold"`
	Sustain   string        `json:"sustain"`
	RateReady bool          `json:"rateReady"`
	Programs  []ProgramView `json:"programs"`
	Warnings  []Warning     `json:"warnings"`
}

// Round is what was observed since the previous round.
type Round struct {
	Now     time.Time
	Samples []Sample
	Images  map[uint32]string // pid -> full exe path, where readable
	Others  map[uint32]string // pid -> name, for processes without counters
	Writes  []FileWrite
	Tracing bool // file tracing is running
	Notices []string
}

type Engine struct {
	mu          sync.Mutex
	state       State
	started     time.Time
	sustain     time.Duration
	io, files   *Tracker
	totals      FileTotals
	names       map[uint32]string
	counter     map[string]uint64
	images      map[string]map[string]bool
	ids         map[string]int // path -> id
	paths       map[int]string // id -> path; the only paths that may be hashed
	nextID      int
	usedFiles   bool // basis of the previous round's rates
	warnings    []Warning
	IOLog, FLog *history
}

func NewEngine(window, sustain time.Duration, threshold float64, now time.Time) *Engine {
	return &Engine{
		started: now, sustain: sustain,
		io:     NewTracker(window, time.Minute, sustain, threshold),
		files:  NewTracker(window, time.Minute, sustain, threshold),
		totals: FileTotals{}, names: map[uint32]string{}, counter: map[string]uint64{},
		images: map[string]map[string]bool{}, ids: map[string]int{}, paths: map[int]string{},
		IOLog: &history{columns: []string{"program"}, pending: map[string]uint64{}},
		FLog:  &history{columns: []string{"program", "kind", "file"}, pending: map[string]uint64{}},
		state: State{Version: version, Threshold: threshold, Sustain: shortDuration(sustain),
			Programs: []ProgramView{}, Warnings: []Warning{}, Notices: []string{}},
	}
}

func shortDuration(d time.Duration) string {
	if d%time.Minute == 0 {
		return fmt.Sprintf("%d min", d/time.Minute)
	}
	return d.String()
}

// localPath reports whether p is a path on a lettered drive.
func localPath(p string) bool {
	return len(p) > 3 && p[1] == ':' && p[2] == '\\' &&
		((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z'))
}

func baseName(p string) string { return p[strings.LastIndex(p, `\`)+1:] }

func (e *Engine) item(path string) Item {
	it := Item{Name: baseName(path), Path: path}
	if localPath(path) {
		id, ok := e.ids[path]
		if !ok {
			e.nextID++
			id = e.nextID
			e.ids[path] = id
			e.paths[id] = path
		}
		it.ID = id
	}
	return it
}

// PathFor returns the path behind an id that has been shown to the user.
func (e *Engine) PathFor(id int) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, ok := e.paths[id]
	return p, ok
}

func (e *Engine) State() State {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state
}

// Step processes one round and returns the warnings that started in it.
func (e *Engine) Step(r Round) []Warning {
	e.mu.Lock()
	defer e.mu.Unlock()

	ioRows := e.io.Update(r.Now, r.Samples)
	e.IOLog.add(ioRows)
	delta := map[string]uint64{}
	for _, row := range ioRows {
		e.counter[row.Name] = row.Total
		delta[row.Name] = 0
	}
	if len(e.names) > 20000 { // names are kept for processes that just exited
		clear(e.names)
	}
	for _, s := range r.Samples {
		name := strings.ToLower(s.Name)
		e.names[s.PID] = name
		if img := r.Images[s.PID]; img != "" {
			if e.images[name] == nil {
				e.images[name] = map[string]bool{}
			}
			if len(e.images[name]) < maxImgs {
				e.images[name][img] = true
			}
		}
	}
	for pid, name := range r.Others {
		e.names[pid] = strings.ToLower(name)
	}
	for _, w := range r.Writes {
		name := e.names[w.PID]
		if name == "" {
			name = fmt.Sprintf("pid %d", w.PID)
		}
		path := e.totals.Add(name, w)
		if w.Kind == KindFile {
			delta[name] += w.Bytes
		} else if _, ok := delta[name]; !ok {
			delta[name] = 0
		}
		if e.FLog.path != "" {
			e.FLog.pending[name+"\x00"+w.Kind.String()+"\x00"+path] += w.Bytes
		}
	}
	fileRows := e.files.Add(r.Now, delta)
	rows := ioRows
	if r.Tracing {
		rows = fileRows
	}

	// After switching between file writes and All I/O, warn about everything
	// that counts as sustained on the new basis.
	switched := r.Tracing != e.usedFiles
	e.usedFiles = r.Tracing

	var fresh []Warning
	for _, row := range rows {
		if row.NewWarn || (switched && row.Sustained) {
			w := Warning{Time: r.Now.Format("15:04:05"), Program: row.Name}
			if top := e.totals.Top(row.Name, 1); r.Tracing && len(top) > 0 {
				w.File = top[0].Path
			}
			fresh = append(fresh, w)
		}
	}
	e.warnings = append(e.warnings, fresh...)
	if len(e.warnings) > 20 {
		e.warnings = e.warnings[len(e.warnings)-20:]
	}

	views := []ProgramView{}
	for _, row := range rows {
		all := e.counter[row.Name]
		paging, pipes := e.totals.Sum(row.Name, KindPaging), e.totals.Sum(row.Name, KindPipe)
		if row.Total == 0 && all == 0 && paging == 0 && pipes == 0 {
			continue
		}
		if len(views) == maxRows {
			break
		}
		v := ProgramView{Name: row.Name, Rate: row.GBHour, All: all, Paging: paging, Pipes: pipes,
			Status: "ok", Files: []FileView{}, Images: []Item{}}
		if r.Tracing {
			v.Writes = row.Total
		}
		switch {
		case row.Sustained:
			v.Status = "sustained"
		case row.Over:
			v.Status = "burst"
		}
		var imgs []string
		for p := range e.images[row.Name] {
			imgs = append(imgs, p)
		}
		sort.Strings(imgs)
		for _, p := range imgs {
			v.Images = append(v.Images, e.item(p))
		}
		for _, f := range e.totals.Top(row.Name, maxFiles) {
			fv := FileView{Bytes: f.Bytes}
			if f.Path == unknownFile || f.Path == otherFiles {
				fv.Item = Item{Name: f.Path}
			} else {
				fv.Item = e.item(f.Path)
				fv.Lookup = true
			}
			v.Files = append(v.Files, fv)
		}
		views = append(views, v)
	}

	e.state.Running = int(r.Now.Sub(e.started).Seconds())
	e.state.RateReady = r.Now.Sub(e.started) >= time.Minute
	e.state.FileMode = r.Tracing
	e.state.Notices = append([]string{}, r.Notices...)
	e.state.Programs = views
	e.state.Warnings = append([]Warning{}, e.warnings...)
	return fresh
}
