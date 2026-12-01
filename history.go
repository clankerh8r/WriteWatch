package main

import (
	"encoding/csv"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"
)

const maxLogSize = 20_000_000

// history buffers bytes per key and appends them to a CSV once a minute, so the
// monitor itself causes very little disk activity. It is off if path is empty.
type history struct {
	path    string
	columns []string          // key columns, between "time" and "bytes_written"
	pending map[string]uint64 // key column values joined by NUL
}

func (h *history) add(rows []Row) {
	if h.path == "" {
		return
	}
	for _, r := range rows {
		if r.Delta > 0 {
			h.pending[r.Name] += r.Delta
		}
	}
}

// safeCell stops spreadsheet programs from reading a name as a formula.
func safeCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (h *history) flush(now time.Time) error {
	if h.path == "" || len(h.pending) == 0 {
		return nil
	}
	// The program runs as administrator, so never write through a link.
	st, err := os.Lstat(h.path)
	switch {
	case err == nil && !st.Mode().IsRegular():
		return errors.New("log path is not a normal file: " + h.path)
	case err == nil && st.Size() > maxLogSize:
		if err := os.Rename(h.path, h.path+".old"); err != nil {
			return err
		}
	case err != nil && !os.IsNotExist(err):
		return err
	}
	f, err := os.OpenFile(h.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	if opened.Size() == 0 {
		w.Write(append(append([]string{"time"}, h.columns...), "bytes_written"))
	}
	for key, b := range h.pending {
		rec := []string{now.Format(time.RFC3339)}
		for _, part := range strings.Split(key, "\x00") {
			rec = append(rec, safeCell(part))
		}
		w.Write(append(rec, strconv.FormatUint(b, 10)))
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}
	clear(h.pending)
	return nil
}
