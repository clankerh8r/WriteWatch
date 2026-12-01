package main

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTracker(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	old := t0.Add(-time.Hour).UnixNano()
	tr := NewTracker(5*time.Minute, time.Minute, 10*time.Minute, 1)
	s := func(pid uint32, created int64, w uint64) Sample { return Sample{pid, created, "A.exe", w} }

	r := tr.Update(t0, []Sample{s(1, old, 9e9)})
	if r[0].Total != 0 {
		t.Fatal("writes from before start must not count")
	}
	// 100 MB in one minute = 6 GB/hour
	r = tr.Update(t0.Add(time.Minute), []Sample{s(1, old, 9e9+1e8)})
	if math.Abs(r[0].GBHour-6) > 1e-9 || !r[0].Over || r[0].NewWarn {
		t.Fatalf("rate/alert: %+v", r[0])
	}
	r = tr.Update(t0.Add(2*time.Minute), []Sample{s(1, old, 9e9+2e8)})
	if r[0].Sustained || !r[0].Over {
		t.Fatalf("too early for sustained: %+v", r[0])
	}
	// PID reused by a process born during monitoring; second exe instance merges.
	born := t0.Add(150 * time.Second).UnixNano()
	r = tr.Update(t0.Add(3*time.Minute), []Sample{s(1, born, 5e7)})
	if len(r) != 1 || r[0].Total != 25e7 {
		t.Fatalf("pid reuse: %+v", r)
	}
	// Quiet for longer than the window: rate falls to zero, total stays.
	r = tr.Update(t0.Add(20*time.Minute), []Sample{s(1, born, 5e7)})
	if r[0].GBHour != 0 || r[0].Over || r[0].Total != 25e7 {
		t.Fatalf("expiry: %+v", r[0])
	}
	// An old process that only now became readable must not dump its history.
	r = tr.Update(t0.Add(21*time.Minute), []Sample{s(7, old, 5e9)})
	if r[0].Total != 25e7 {
		t.Fatalf("late visibility: %+v", r[0])
	}
}

func TestHistory(t *testing.T) {
	p := filepath.Join(t.TempDir(), "h.csv")
	h := &history{path: p, columns: []string{"program"}, pending: map[string]uint64{}}
	for i := 0; i < 2; i++ {
		h.add([]Row{{Name: "a,b.exe", Delta: 10}, {Name: "=cmd", Delta: 1}})
		if err := h.flush(time.Unix(0, 0).UTC()); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(p)
	if strings.Count(string(b), "time,program") != 1 || strings.Count(string(b), `"a,b.exe",10`) != 2 ||
		!strings.Contains(string(b), ",'=cmd,1") {
		t.Fatal(string(b))
	}
	link := filepath.Join(t.TempDir(), "link.csv")
	if err := os.Symlink(p, link); err == nil {
		h = &history{path: link, pending: map[string]uint64{"x": 1}}
		if h.flush(time.Now()) == nil {
			t.Fatal("must not write through a link")
		}
	}
	off := &history{pending: map[string]uint64{}}
	off.add([]Row{{Name: "a", Delta: 1}})
	if len(off.pending) != 0 {
		t.Fatal("history that is off must not collect")
	}
}
