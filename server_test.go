package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestServerSecurity(t *testing.T) {
	quits := 0
	e := NewEngine(5*time.Minute, 10*time.Minute, 1, time.Now())
	s := &Server{engine: e, token: "secret", quit: func() { quits++ }}
	ts := httptest.NewServer(s)
	defer ts.Close()
	s.host = strings.TrimPrefix(ts.URL, "http://")

	do := func(method, path string, edit func(*http.Request)) (int, string) {
		req, _ := http.NewRequest(method, ts.URL+path, nil)
		if edit != nil {
			edit(req)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	good := func(r *http.Request) { r.Header.Set("Origin", ts.URL); r.Header.Set("X-WriteWatch", "1") }

	for _, p := range []string{"/k/secret/", "/k/secret/app.js", "/k/secret/style.css", "/k/secret/api/state"} {
		if code, _ := do("GET", p, nil); code != 200 {
			t.Fatal(p, code)
		}
	}
	for _, p := range []string{"/", "/api/state", "/k/wrong/api/state", "/k//api/state", "/k/secret"} {
		if code, _ := do("GET", p, nil); code != 403 {
			t.Fatal("must refuse", p, code)
		}
	}
	if code, _ := do("GET", "/k/secret/api/state", func(r *http.Request) { r.Host = "evil.example" }); code != 403 {
		t.Fatal("DNS rebinding", code)
	}
	for name, edit := range map[string]func(*http.Request){
		"bare":      nil,
		"no header": func(r *http.Request) { r.Header.Set("Origin", ts.URL) },
		"no origin": func(r *http.Request) { r.Header.Set("X-WriteWatch", "1") },
		"other site": func(r *http.Request) {
			good(r)
			r.Header.Set("Origin", "https://evil.example")
		},
	} {
		if code, _ := do("POST", "/k/secret/api/quit", edit); code != 403 {
			t.Fatal(name, code)
		}
	}
	if code, _ := do("GET", "/k/secret/api/quit", good); code != 403 || quits != 0 {
		t.Fatal("GET must not quit")
	}

	// Hashing works only for ids that were handed out; paths are ignored.
	file := filepath.Join(t.TempDir(), "x.bin")
	os.WriteFile(file, []byte("abc"), 0o600)
	e.paths[1] = file
	code, body := do("POST", "/k/secret/api/hash?id=1", good)
	if code != 200 || !strings.Contains(body, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") {
		t.Fatal(code, body)
	}
	for _, q := range []string{"id=2", "id=abc", "path=" + file, ""} {
		if code, _ := do("POST", "/k/secret/api/hash?"+q, good); code != 404 {
			t.Fatal("hash", q, code)
		}
	}
	e.paths[3] = filepath.Dir(file)
	if _, body := do("POST", "/k/secret/api/hash?id="+strconv.Itoa(3), good); !strings.Contains(body, "not a normal file") {
		t.Fatal(body)
	}
	if code, _ := do("POST", "/k/secret/api/quit", good); code != 200 || quits != 1 {
		t.Fatal("quit", code)
	}
}

func TestEngine(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	e := NewEngine(5*time.Minute, 3*time.Minute, 1, t0)
	var warned []Warning
	for s := 0; s <= 300; s += 5 {
		var w []FileWrite
		if s > 0 {
			w = []FileWrite{{1, `C:\logs\big.log`, KindFile, 2_800_000}, {1, unknownFile, KindFile, 10},
				{2, pipeLabel, KindPipe, 50_000_000}, {1, `\Device\HarddiskVolume9\x`, KindFile, 1}}
		}
		warned = append(warned, e.Step(Round{Now: t0.Add(time.Duration(s) * time.Second), Tracing: true,
			Samples: []Sample{{1, 1, "Writer.exe", uint64(s) * 1000}, {2, 1, "piper.exe", uint64(s) * 10_000_000}},
			Images:  map[uint32]string{1: `C:\apps\Writer.exe`}, Writes: append(w, FileWrite{9, `C:\s.log`, KindFile, 1}),
			Others: map[uint32]string{9: "Protected.exe"}})...)
	}
	if len(warned) != 1 || warned[0].Program != "writer.exe" || warned[0].File != `C:\logs\big.log` {
		t.Fatalf("%+v", warned)
	}
	st := e.State()
	named := false
	for _, v := range st.Programs {
		named = named || v.Name == "protected.exe"
	}
	if !named {
		t.Fatal("unreadable processes must keep their names")
	}
	p := st.Programs[0]
	if p.Name != "writer.exe" || p.Status != "sustained" || len(p.Images) != 1 || p.Images[0].ID == 0 || len(p.Files) != 3 {
		t.Fatalf("%+v", p)
	}
	for _, f := range p.Files {
		switch {
		case f.Name == unknownFile && (f.Lookup || f.ID != 0):
			t.Fatal("unknown file has no lookup")
		case strings.HasPrefix(f.Path, `\Device`) && f.ID != 0:
			t.Fatal("only drive paths may be hashed")
		}
	}
	if path, ok := e.PathFor(p.Images[0].ID); !ok || path != `C:\apps\Writer.exe` {
		t.Fatal(path)
	}
	for _, v := range st.Programs {
		if v.Name == "piper.exe" && v.Status != "ok" {
			t.Fatal("pipe traffic must not warn in file mode")
		}
	}
	if _, err := json.Marshal(st); err != nil {
		t.Fatal(err)
	}
}
