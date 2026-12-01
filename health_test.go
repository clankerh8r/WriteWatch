package main

import (
	"strings"
	"testing"
	"time"
)

func TestTraceHealth(t *testing.T) {
	for _, c := range []struct {
		name          string
		good, bad, io uint64
		age           time.Duration
		ok            bool
	}{
		{"normal", 100, 0, 1e9, time.Hour, true},
		{"just started", 0, 0, 1e9, 10 * time.Second, true},
		{"idle PC", 0, 0, 1000, time.Hour, true},
		{"silent", 0, 0, 1e8, 2 * time.Minute, false},
		{"all unreadable", 0, 50, 0, time.Second, false},
		{"some unreadable", 1000, 1, 0, time.Second, false},
	} {
		ok, why := traceHealth(c.good, c.bad, c.io, c.age)
		if ok != c.ok || ok != (why == "") || (!ok && !strings.Contains(why, "All I/O")) {
			t.Fatal(c.name, ok, why)
		}
	}
}

// A heavy writer that All I/O already considers sustained must still raise a
// warning when WriteWatch falls back to All I/O.
func TestWarningAfterFallback(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	e := NewEngine(5*time.Minute, 3*time.Minute, 1, t0)
	var warned []Warning
	for s := 0; s <= 600; s += 5 {
		got := e.Step(Round{Now: t0.Add(time.Duration(s) * time.Second), Tracing: s < 400,
			Samples: []Sample{{1, 1, "heavy.exe", uint64(s) * 600_000}}})
		if s < 400 && len(got) != 0 {
			t.Fatal("no file writes, so no warning while tracing is trusted")
		}
		warned = append(warned, got...)
	}
	if len(warned) != 1 || warned[0].Program != "heavy.exe" || e.State().FileMode {
		t.Fatalf("%+v", warned)
	}
}
