package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func ev(fields []any, name string) []byte {
	var b []byte
	for _, f := range fields {
		switch v := f.(type) {
		case uint64:
			b = binary.LittleEndian.AppendUint64(b, v)
		case uint32:
			b = binary.LittleEndian.AppendUint32(b, v)
		}
	}
	if name != "" {
		for _, c := range utf16.Encode([]rune(name + "\x00")) {
			b = binary.LittleEndian.AppendUint16(b, c)
		}
	}
	return b
}

func TestAggregator(t *testing.T) {
	drives := map[string]string{`\device\harddiskvolume3`: "C:"}
	a := NewAggregator(func(p string) (string, bool) { return translatePath(drives, p) })
	z := uint32(0)
	write := func(obj, key uint64, n uint32) []byte {
		return ev([]any{uint64(0), uint64(1), obj, key, uint32(9), n, z}, "")
	}
	a.Handle(opCreate, 3, 5, ev([]any{uint64(1), uint64(100), z, z, z, z}, `\Device\HarddiskVolume3\Logg\blåbær.log`))
	a.Watch = "blåbær"
	a.Handle(opWrite, 3, 5, write(100, 200, 10))
	a.Handle(opWrite, 3, 5, write(100, 200, 15))
	if len(a.Details) != 2 {
		t.Fatalf("details: %v", a.Details)
	}
	got := a.Drain()
	if len(got) != 1 || got[0] != (FileWrite{5, `C:\Logg\blåbær.log`, KindFile, 25}) {
		t.Fatalf("create name: %+v", got)
	}
	// The name by FileKey wins; pipes and other objects are counted apart.
	a.Handle(opFileCreate, 3, 0, ev([]any{uint64(200)}, `\Device\NamedPipe\x`))
	a.Handle(opWrite, 3, 5, write(100, 200, 10))
	if got = a.Drain(); len(got) != 1 || got[0] != (FileWrite{5, pipeLabel, KindPipe, 10}) {
		t.Fatalf("pipe: %+v", got)
	}
	a.Handle(opFileCreate, 3, 0, ev([]any{uint64(200)}, `\Device\Afd\x`))
	a.Handle(opWrite, 3, 5, write(100, 200, 11))
	if got = a.Drain(); len(got) != 1 || got[0].Kind != KindOther {
		t.Fatalf("other: %+v", got)
	}
	a.Handle(opFileDelete, 3, 0, ev([]any{uint64(200)}, "x"))
	a.Handle(opClose, 3, 5, ev([]any{uint64(1), uint64(100)}, ""))
	a.Handle(opWrite, 3, 5, write(100, 200, 7))
	if got = a.Drain(); len(got) != 1 || got[0].Path != unknownFile {
		t.Fatalf("unknown: %+v", got)
	}
	pg := write(100, 200, 7)
	pg[40] = pagingFlag
	a.Handle(opWrite, 3, 4, pg)
	if got = a.Drain(); len(got) != 1 || got[0].Path != unknownFile || got[0].Kind != KindPaging {
		t.Fatalf("paging: %+v", got)
	}
	a.Handle(opWrite, 2, 5, write(1, 2, 7))
	a.Handle(opWrite, 3, 5, []byte{1, 2})
	if a.BadEvents != 2 || len(a.Drain()) != 0 {
		t.Fatal("bad events must be counted, not decoded")
	}
}

func TestSustained(t *testing.T) {
	// perMinute gives the MB written in each minute.
	run := func(perMinute func(int) uint64) (warnings, firstAt int) {
		tr := NewTracker(5*time.Minute, time.Minute, 10*time.Minute, 1)
		t0 := time.Unix(1_000_000, 0)
		var total uint64
		for s := 0; s <= 30*60; s += 5 {
			if s > 0 {
				total += perMinute((s-1)/60) * 1e6 / 12
			}
			r := tr.Update(t0.Add(time.Duration(s)*time.Second),
				[]Sample{{1, 1, "a.exe", total}})
			if r[0].NewWarn {
				warnings++
				firstAt = s / 60
			}
		}
		return
	}
	if n, at := run(func(int) uint64 { return 34 }); n != 1 || at != 10 {
		t.Fatalf("steady 2 GB/h: %d warnings at minute %d", n, at)
	}
	if n, _ := run(func(int) uint64 { return 9 }); n != 0 {
		t.Fatal("steady 0.5 GB/h must stay quiet")
	}
	if n, _ := run(func(m int) uint64 {
		if m == 12 {
			return 900
		}
		return 0
	}); n != 0 {
		t.Fatal("one big burst must stay quiet")
	}
	if n, _ := run(func(m int) uint64 { return uint64(m%2) * 68 }); n != 1 {
		t.Fatalf("every other minute is still sustained, got %d", n)
	}
}

func TestFileTotals(t *testing.T) {
	f := FileTotals{}
	f.Add("a", FileWrite{Path: "x", Bytes: 1})
	f.Add("a", FileWrite{Path: "y", Bytes: 5})
	f.Add("a", FileWrite{Path: "z", Kind: KindPaging, Bytes: 100})
	f.Add("a", FileWrite{Path: pipeLabel, Kind: KindPipe, Bytes: 200})
	if top := f.Top("a", 5); len(top) != 2 || top[0].Path != "y" {
		t.Fatal("only normal files are listed", top)
	}
	if f.Sum("a", KindFile) != 6 || f.Sum("a", KindPaging) != 100 || f.Sum("a", KindPipe) != 200 {
		t.Fatal("sums")
	}
	if len(f.Top("none", 3)) != 0 || f.Sum("none", KindFile) != 0 || shorten("abcdefgh", 6) != "...fgh" {
		t.Fatal("edge cases")
	}
}

// File-based rates: heavy pipe traffic alone must not raise a warning.
func TestAddRates(t *testing.T) {
	tr := NewTracker(5*time.Minute, time.Minute, 3*time.Minute, 1)
	t0 := time.Unix(1_000_000, 0)
	for s := 0; s <= 600; s += 5 {
		var wrote uint64
		if s > 0 {
			wrote = 2_800_000
		}
		for _, r := range tr.Add(t0.Add(time.Duration(s)*time.Second),
			map[string]uint64{"writer": wrote, "piper": 0}) {
			if r.Name == "piper" && (r.Over || r.Sustained || r.Total != 0) {
				t.Fatal("piper", r)
			}
			if r.Name == "writer" && s == 600 && (!r.Sustained || r.GBHour < 1.9 || r.GBHour > 2.1) {
				t.Fatal("writer", r)
			}
		}
	}
}

// Replays the write events from a self-test run on real Windows, which wrote
// 20,000,000 bytes and was first counted as 25,000,000.
func TestReplayRealWrites(t *testing.T) {
	raw, err := os.ReadFile("testdata/selftest-writes.txt")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(nil)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var off, obj uint64
		var size, flags, tid uint32
		if _, err := fmt.Sscanf(strings.TrimSpace(line), "%d %d 0x%x %x %d", &off, &size, &flags, &obj, &tid); err != nil {
			t.Fatal(err, line)
		}
		a.Handle(opWrite, 3, 1, ev([]any{off, uint64(1), obj, uint64(0), tid, size, flags}, ""))
	}
	got := map[Kind]uint64{}
	for _, w := range a.Drain() {
		got[w.Kind] += w.Bytes
	}
	if got[KindFile] != 20000000 || got[KindPaging] != 20000768 || a.Retries != 5 {
		t.Fatal(got, a.Retries)
	}
}

// Real repeated writes to one spot must all be counted.
func TestRepeatedWritesCount(t *testing.T) {
	for _, flags := range []uint32{0, 0x060a00} {
		a := NewAggregator(nil)
		for i := 0; i < 3; i++ {
			a.Handle(opWrite, 3, 1, ev([]any{uint64(0), uint64(1), uint64(2), uint64(0), uint32(9), uint32(100), flags}, ""))
		}
		if got := a.Drain(); len(got) != 1 || got[0].Bytes != 300 {
			t.Fatal(flags, got)
		}
	}
}
