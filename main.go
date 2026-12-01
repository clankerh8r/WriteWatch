package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const version = "1.0.3"

const interval = 5 * time.Second

// imageKey identifies a process; the creation time guards against PID reuse.
type imageKey struct {
	pid     uint32
	created int64
}

func main() {
	window := flag.Duration("window", 5*time.Minute, "rolling window used for the GB/hour rate")
	alert := flag.Float64("alert", 1.0, "GB/hour threshold (0 = off)")
	sustain := flag.Duration("sustain", 10*time.Minute, "how long writing must continue before a warning")
	files := flag.Bool("files", true, "trace which files are written")
	noBrowser := flag.Bool("no-browser", false, "do not open the browser")
	keepHistory := flag.Bool("history", false, "save CSV history, which includes file paths")
	selftest := flag.Bool("selftest", false, "check that file tracing works, then exit")
	flag.Parse()

	if *selftest {
		code := runSelfTest()
		pause()
		os.Exit(code)
	}
	if *window < time.Minute || *sustain < slices*interval {
		fail("need -window of at least 1m and -sustain of at least 25s")
	}
	if err := run(*window, *sustain, *alert, *files, !*noBrowser, *keepHistory); err != nil {
		fail(err.Error())
	}
}

// pause keeps a console window that Windows opened for us from vanishing.
func pause() {
	if ownConsole() {
		fmt.Println("\nPress Enter to close.")
		fmt.Scanln()
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "error:", msg)
	pause()
	os.Exit(1)
}

func run(window, sustain time.Duration, alert float64, files, browser, keepHistory bool) error {
	if err := enableDebugPrivilege(); err != nil {
		fmt.Println("Some system processes may not be readable:", err)
	}
	if _, _, err := snapshot(); err != nil {
		return err
	}
	engine := NewEngine(window, sustain, alert, time.Now())
	if keepHistory {
		base, err := os.UserCacheDir() // %LocalAppData%
		if err != nil {
			return err
		}
		dir := filepath.Join(base, "WriteWatch")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
			return fmt.Errorf("history folder is not a normal folder: %s", dir)
		}
		engine.IOLog.path = filepath.Join(dir, "programs.csv")
		engine.FLog.path = filepath.Join(dir, "files.csv")
		fmt.Println("Saving history in", dir)
	}

	var trace *fileTrace
	var traceErr error
	if files {
		trace, traceErr = startFileTrace()
		if trace != nil {
			defer trace.Stop()
		}
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	token, err := newToken()
	if err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	quit := make(chan struct{})
	var once sync.Once
	server := &Server{engine: engine, host: listener.Addr().String(), token: token,
		quit: func() { once.Do(func() { close(quit) }) }}
	web := &http.Server{Handler: server, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16384}
	serveErr := make(chan error, 1)
	go func() { serveErr <- web.Serve(listener) }()
	defer web.Close()

	traceStart := time.Now()
	var ioPeak uint64 // All I/O written since tracing started
	firstIO := map[imageKey]uint64{}
	lastProblem := false
	round := func() error {
		samples, denied, err := snapshot()
		if err != nil {
			return err
		}
		r := Round{Now: time.Now(), Samples: samples, Images: imagePaths(samples), Others: denied}
		if len(denied) > 3 {
			r.Notices = append(r.Notices, fmt.Sprintf("All I/O could not be read for %d processes.", len(denied)))
		}
		switch {
		case trace != nil && trace.Err() == nil:
			r.Writes = trace.agg.Drain()
			var ioTotal uint64
			for _, s := range samples {
				k := imageKey{s.PID, s.Created}
				base, seen := firstIO[k]
				if !seen {
					if s.Created < traceStart.UnixNano() {
						base = s.Written
					}
					firstIO[k] = base
				}
				if s.Written > base {
					ioTotal += s.Written - base
				}
			}
			ioPeak = max(ioPeak, ioTotal) // never goes down when processes exit
			good, bad := trace.agg.counts(0), trace.agg.counts(2)
			ok, why := traceHealth(good, bad, ioPeak, time.Since(traceStart))
			r.Tracing = ok
			if !ok {
				r.Notices = append(r.Notices, why)
				if !lastProblem {
					fmt.Println("\aWARNING:", why)
				}
			}
			lastProblem = !ok
			if lost := trace.Lost(); lost > 0 {
				r.Notices = append(r.Notices, fmt.Sprintf("File tracing lost data (%d events or buffers), so file totals are too low.", lost))
			}
		case trace != nil:
			r.Notices = append(r.Notices, "File tracing stopped: "+trace.Err().Error())
		case traceErr != nil:
			r.Notices = append(r.Notices, "File tracing is off: "+traceErr.Error())
		}
		for _, w := range engine.Step(r) {
			fmt.Printf("\a%s  WARNING: %s keeps writing. %s\n", w.Time, w.Program, w.File)
		}
		return nil
	}
	flush := func() {
		for _, log := range []*history{engine.IOLog, engine.FLog} {
			engine.mu.Lock()
			err := log.flush(time.Now())
			engine.mu.Unlock()
			if err != nil {
				fmt.Println("Could not save history:", err)
			}
		}
	}
	if err := round(); err != nil {
		return err
	}

	fmt.Printf("WriteWatch %s is running. Keep this window open; closing it stops monitoring.\n\n", version)
	fmt.Println("Interface (this PC only, do not share this address):")
	fmt.Println(" ", server.URL())
	if traceErr != nil {
		fmt.Println("File tracing is off:", traceErr)
	}
	if browser {
		if err := openBrowser(server.URL()); err != nil {
			fmt.Println("Could not open the browser. Copy the address above into it.")
		}
	}

	tick := time.NewTicker(interval)
	defer tick.Stop()
	minute := time.NewTicker(time.Minute)
	defer minute.Stop()
	defer flush()
	for {
		select {
		case <-tick.C:
			if err := round(); err != nil {
				return err
			}
		case <-minute.C:
			flush()
		case err := <-serveErr:
			return err
		case <-stop:
			return nil
		case <-quit:
			time.Sleep(300 * time.Millisecond) // let the reply reach the page
			return nil
		}
	}
}
