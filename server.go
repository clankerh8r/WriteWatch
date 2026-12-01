package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
)

//go:embed web/index.html web/app.js web/style.css
var webFiles embed.FS

const maxHashSize = 2 << 30

// Server serves the interface to this PC only. The program runs as
// administrator, so every request must pass all of these:
//   - the Host header is our loopback address (blocks DNS rebinding)
//   - the path holds the random per-run token
//   - changes also need our Origin and a custom header (blocks other sites)
//
// Clients can never name a file; they can only refer to ids we handed out.
type Server struct {
	engine *Engine
	host   string // 127.0.0.1:port
	token  string
	quit   func()
	hash   sync.Mutex // one hash at a time
}

func newToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Server) URL() string { return "http://" + s.host + "/k/" + s.token + "/" }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; "+
		"connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	if r.Host != s.host {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/k/")
	token, route, found := strings.Cut(rest, "/")
	if !ok || !found || subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	static := map[string][2]string{
		"":          {"web/index.html", "text/html; charset=utf-8"},
		"app.js":    {"web/app.js", "text/javascript; charset=utf-8"},
		"style.css": {"web/style.css", "text/css; charset=utf-8"},
	}
	if f, ok := static[route]; ok && r.Method == http.MethodGet {
		b, err := webFiles.ReadFile(f[0])
		if err != nil {
			http.Error(w, "missing", http.StatusInternalServerError)
			return
		}
		h.Set("Content-Type", f[1])
		w.Write(b)
		return
	}
	if route == "api/state" && r.Method == http.MethodGet {
		reply(w, s.engine.State())
		return
	}
	if r.Method != http.MethodPost || r.Header.Get("Origin") != "http://"+s.host || r.Header.Get("X-WriteWatch") != "1" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	switch route {
	case "api/hash":
		id, err := strconv.Atoi(r.URL.Query().Get("id"))
		path, known := s.engine.PathFor(id)
		if err != nil || !known {
			http.Error(w, "unknown item", http.StatusNotFound)
			return
		}
		s.hash.Lock()
		defer s.hash.Unlock()
		sum, err := hashFile(path)
		if err != nil {
			reply(w, map[string]string{"error": err.Error()})
			return
		}
		reply(w, map[string]string{"sha256": sum})
	case "api/quit":
		reply(w, map[string]bool{"ok": true})
		s.quit()
	default:
		http.NotFound(w, r)
	}
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func hashFile(path string) (string, error) {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "", errors.New("the file no longer exists")
	}
	if err != nil {
		return "", errors.New("the file could not be read")
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("this is not a normal file")
	}
	if st.Size() > maxHashSize {
		return "", errors.New("the file is larger than 2 GB")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("the file could not be opened; another program may be locking it")
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, io.LimitReader(f, maxHashSize)); err != nil {
		return "", errors.New("the file could not be read")
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}
