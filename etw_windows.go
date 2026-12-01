//go:build windows && amd64

package main

// Real-time file tracing with Event Tracing for Windows, standard library only.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	advapi32          = syscall.NewLazyDLL("advapi32.dll")
	procStartTrace    = advapi32.NewProc("StartTraceW")
	procControlTrace  = advapi32.NewProc("ControlTraceW")
	procOpenTrace     = advapi32.NewProc("OpenTraceW")
	procProcessTrace  = advapi32.NewProc("ProcessTrace")
	procCloseTrace    = advapi32.NewProc("CloseTrace")
	procQueryDos      = kernel32.NewProc("QueryDosDeviceW")
	procOpenThread    = kernel32.NewProc("OpenThread")
	procPidOfThread   = kernel32.NewProc("GetProcessIdOfThread")
	fileIoGUID        = syscall.GUID{Data1: 0x90cbdc39, Data2: 0x4a3e, Data3: 0x11d1, Data4: [8]byte{0x84, 0xf4, 0, 0, 0xf8, 0x04, 0x64, 0xe3}}
	sessionGUID       = syscall.GUID{Data1: 0x7b1e4c52, Data2: 0x93da, Data3: 0x4f0b, Data4: [8]byte{0xa6, 0x21, 0x5d, 0x0e, 0x8c, 0x37, 0x19, 0xaf}}
	activeAggregator  *Aggregator // read by the single event callback
	eventCallbackOnce sync.Once
	eventCallback     uintptr
)

const sessionName = "WriteWatch-Files"

type wnodeHeader struct {
	BufferSize, ProviderID uint32
	HistoricalContext      uint64
	TimeStamp              int64
	GUID                   syscall.GUID
	ClientContext, Flags   uint32
}

type traceProperties struct { // EVENT_TRACE_PROPERTIES, then room for the name
	Wnode                                                       wnodeHeader
	BufferSize, MinimumBuffers, MaximumBuffers, MaximumFileSize uint32
	LogFileMode, FlushTimer, EnableFlags                        uint32
	AgeLimit                                                    int32
	NumberOfBuffers, FreeBuffers, EventsLost, BuffersWritten    uint32
	LogBuffersLost, RealTimeBuffersLost                         uint32
	LoggerThreadID                                              uintptr
	LogFileNameOffset, LoggerNameOffset                         uint32
	Name                                                        [128]uint16
}

type traceLogfile struct { // EVENT_TRACE_LOGFILEW
	LogFileName, LoggerName        *uint16
	CurrentTime                    int64
	BuffersRead, ProcessTraceMode  uint32
	CurrentEvent                   [88]byte
	LogfileHeader                  [280]byte
	BufferCallback                 uintptr
	BufferSize, Filled, EventsLost uint32
	_                              uint32
	EventRecordCallback            uintptr
	IsKernelTrace                  uint32
	_                              uint32
	Context                        uintptr
}

type eventRecord struct { // EVENT_RECORD
	Size, HeaderType, Flags, EventProperty uint16
	ThreadID, ProcessID                    uint32
	TimeStamp                              int64
	ProviderID                             syscall.GUID
	ID                                     uint16
	Version, Channel, Level, Opcode        uint8
	Task                                   uint16
	Keyword, ProcessorTime                 uint64
	ActivityID                             syscall.GUID
	BufferContext                          uint32
	ExtendedDataCount, UserDataLength      uint16
	ExtendedData                           uintptr
	UserData                               unsafe.Pointer
	UserContext                            uintptr
}

// Compile-time checks against the sizes Windows expects on x64.
var (
	_ [120 + 256]byte = [unsafe.Sizeof(traceProperties{})]byte{}
	_ [448]byte       = [unsafe.Sizeof(traceLogfile{})]byte{}
	_ [112]byte       = [unsafe.Sizeof(eventRecord{})]byte{}
	_ [424]byte       = [unsafe.Offsetof(traceLogfile{}.EventRecordCallback)]byte{}
	_ [96]byte        = [unsafe.Offsetof(eventRecord{}.UserData)]byte{}
)

type fileTrace struct {
	agg     *Aggregator
	session uint64
	done    chan struct{}
	mu      sync.Mutex
	err     error
	stopped bool
}

func newProperties() *traceProperties {
	p := &traceProperties{}
	p.Wnode.BufferSize = uint32(unsafe.Sizeof(*p))
	p.Wnode.GUID = sessionGUID
	p.Wnode.ClientContext = 1
	p.Wnode.Flags = 0x00020000 // WNODE_FLAG_TRACED_GUID
	p.BufferSize = 256         // KB
	p.MinimumBuffers = 16
	p.MaximumBuffers = 128
	p.FlushTimer = 1
	p.LogFileMode = 0x00000100 | 0x02000000 // real time, private system logger
	// process, disk file names, file I/O, file open
	p.EnableFlags = 0x00000001 | 0x00000200 | 0x02000000 | 0x04000000
	p.LoggerNameOffset = uint32(unsafe.Offsetof(p.Name))
	return p
}

func control(code uintptr) (*traceProperties, error) {
	p := newProperties()
	name, _ := syscall.UTF16PtrFromString(sessionName)
	r, _, _ := procControlTrace.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(p)), code)
	if r != 0 {
		return nil, syscall.Errno(r)
	}
	return p, nil
}

func startFileTrace() (*fileTrace, error) {
	name, _ := syscall.UTF16PtrFromString(sessionName)
	t := &fileTrace{agg: NewAggregator(driveTranslator()), done: make(chan struct{})}
	start := func() uintptr {
		p := newProperties()
		r, _, _ := procStartTrace.Call(uintptr(unsafe.Pointer(&t.session)),
			uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(p)))
		return r
	}
	r := start()
	if r == 183 { // already exists: left over from a run that was killed
		if mutexHeld() {
			return nil, errors.New("another WriteWatch is already tracing")
		}
		control(1) // stop
		r = start()
	}
	if r == 5 {
		return nil, errors.New("access denied; run as administrator")
	}
	if r != 0 {
		return nil, fmt.Errorf("StartTrace: %w", syscall.Errno(r))
	}
	holdMutex()

	activeAggregator = t.agg
	eventCallbackOnce.Do(func() { eventCallback = syscall.NewCallback(onEvent) })
	lf := &traceLogfile{LoggerName: name, ProcessTraceMode: 0x00000100 | 0x10000000, EventRecordCallback: eventCallback}
	h, _, callErr := procOpenTrace.Call(uintptr(unsafe.Pointer(lf)))
	if uint64(h) == ^uint64(0) {
		control(1)
		return nil, fmt.Errorf("OpenTrace: %w", callErr)
	}
	go func() {
		handle := uint64(h)
		r, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&handle)), 1, 0, 0)
		procCloseTrace.Call(h)
		t.mu.Lock()
		if !t.stopped {
			t.err = fmt.Errorf("ProcessTrace ended: %v", syscall.Errno(r))
		}
		t.mu.Unlock()
		close(t.done)
	}()
	return t, nil
}

func onEvent(rec *eventRecord) uintptr {
	if rec.ProviderID != fileIoGUID || rec.UserData == nil {
		return 0
	}
	data := unsafe.Slice((*byte)(rec.UserData), int(rec.UserDataLength))
	pid := rec.ProcessID
	if rec.Opcode == opWrite && pid == ^uint32(0) && len(data) >= 36 {
		pid = pidOfThread(*(*uint32)(unsafe.Pointer(&data[32])))
	}
	activeAggregator.Handle(rec.Opcode, rec.Version, pid, data)
	return 0
}

func pidOfThread(tid uint32) uint32 {
	h, _, _ := procOpenThread.Call(0x0800, 0, uintptr(tid)) // query limited
	if h == 0 {
		return ^uint32(0)
	}
	defer syscall.CloseHandle(syscall.Handle(h))
	pid, _, _ := procPidOfThread.Call(h)
	return uint32(pid)
}

var mutexHandle uintptr

const mutexName = `Global\WriteWatchFileTrace`

func mutexHeld() bool {
	n, _ := syscall.UTF16PtrFromString(mutexName)
	h, _, _ := kernel32.NewProc("OpenMutexW").Call(0x00100000, 0, uintptr(unsafe.Pointer(n)))
	if h == 0 {
		return false
	}
	syscall.CloseHandle(syscall.Handle(h))
	return true
}

func holdMutex() {
	n, _ := syscall.UTF16PtrFromString(mutexName)
	mutexHandle, _, _ = kernel32.NewProc("CreateMutexW").Call(0, 0, uintptr(unsafe.Pointer(n)))
}

func (t *fileTrace) Err() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

func (t *fileTrace) Lost() uint32 {
	p, err := control(0) // query
	if err != nil {
		return 0
	}
	return p.EventsLost + p.RealTimeBuffersLost
}

// Stop ends the session and waits for the remaining events.
func (t *fileTrace) Stop() {
	t.mu.Lock()
	was := t.stopped
	t.stopped = true
	t.mu.Unlock()
	if was {
		return
	}
	control(1)
	select {
	case <-t.done:
	case <-time.After(5 * time.Second):
	}
	if mutexHandle != 0 {
		syscall.CloseHandle(syscall.Handle(mutexHandle))
		mutexHandle = 0
	}
}

// driveTranslator maps \Device\HarddiskVolumeN\... to drive letters.
func driveTranslator() func(string) (string, bool) {
	drives := map[string]string{}
	for c := 'A'; c <= 'Z'; c++ {
		d := string(c) + ":"
		name, _ := syscall.UTF16PtrFromString(d)
		buf := make([]uint16, 1024)
		n, _, _ := procQueryDos.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n != 0 {
			drives[strings.ToLower(syscall.UTF16ToString(buf))] = d
		}
	}
	return func(p string) (string, bool) { return translatePath(drives, p) }
}

// runSelfTest writes known amounts and checks what tracing reports.
func runSelfTest() int {
	t, err := startFileTrace()
	if err != nil {
		fmt.Println("FAIL: could not start tracing:", err)
		return 1
	}
	defer t.Stop()
	t.agg.mu.Lock()
	t.agg.Watch = "writewatch-selftest-"
	t.agg.mu.Unlock()
	time.Sleep(time.Second)

	ok := fileTest(t, "append", 20, false)
	ok = fileTest(t, "overwrite", 50, true) && ok
	pipeTest(t)

	lost := t.Lost()
	fmt.Printf("\nwrite events %d, repeat reports ignored %d, unreadable %d, lost %d, trace error: %v\n",
		t.agg.counts(0), t.agg.counts(1), t.agg.counts(2), lost, t.Err())
	if ok && lost == 0 && t.Err() == nil {
		fmt.Println("PASS (file tests)")
		return 0
	}
	fmt.Println("FAIL")
	return 1
}

// collect waits for buffered events and returns them with the write details.
func collect(t *fileTrace) ([]FileWrite, []string) {
	time.Sleep(3 * time.Second)
	writes := t.agg.Drain()
	t.agg.mu.Lock()
	defer t.agg.mu.Unlock()
	details := t.agg.Details
	t.agg.Details = nil
	return writes, details
}

// fileTest writes mb megabytes to a temp file, either appending, or writing
// through to the same position each time as test-writes.ps1 does.
func fileTest(t *fileTrace, label string, mb int, overwrite bool) bool {
	f, err := os.CreateTemp("", "writewatch-selftest-*.bin")
	if err != nil {
		fmt.Println("FAIL:", err)
		return false
	}
	path := f.Name()
	defer os.Remove(path)
	if overwrite {
		f.Close()
		name, _ := syscall.UTF16PtrFromString(path)
		h, err := syscall.CreateFile(name, syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_EXISTING,
			0x80000000, 0) // FILE_FLAG_WRITE_THROUGH
		if err != nil {
			fmt.Println("FAIL:", err)
			return false
		}
		f = os.NewFile(uintptr(h), path)
	}
	chunk := make([]byte, 1_000_000)
	for i := 0; i < mb; i++ {
		if overwrite {
			_, err = f.WriteAt(chunk, 0)
			time.Sleep(20 * time.Millisecond)
		} else {
			_, err = f.Write(chunk)
		}
		if err != nil {
			fmt.Println("FAIL:", err)
			f.Close()
			return false
		}
	}
	f.Sync()
	f.Close()

	writes, details := collect(t)
	// Match on the file name: the temp path may use a short (8.3) form.
	want := strings.ToLower(filepath.Base(path))
	var mine, paging uint64
	for _, w := range writes {
		if !strings.HasSuffix(strings.ToLower(w.Path), want) {
			continue
		}
		if w.Kind == KindPaging {
			paging += w.Bytes
		} else if w.Kind == KindFile && w.PID == uint32(os.Getpid()) {
			mine += w.Bytes
		}
	}
	expected := uint64(mb * len(chunk))
	passed := mine == expected
	result := "ok"
	if !passed {
		result = "WRONG"
	}
	fmt.Printf("\n%s test: wrote %d, traced to us %d, paging %d: %s\n", label, expected, mine, paging, result)
	if !passed {
		fmt.Printf("our pid %d; write events:\n", os.Getpid())
		for i, line := range details {
			fmt.Printf("%3d %s\n", i+1, line)
		}
	}
	return passed
}

// pipeTest is informational: it shows whether tracing sees pipe writes, and
// whether they are recognised as pipes.
func pipeTest(t *fileTrace) {
	t.agg.Drain()
	r, w, err := os.Pipe()
	if err != nil {
		fmt.Println("pipe test skipped:", err)
		return
	}
	done := make(chan struct{})
	go func() {
		io.Copy(io.Discard, r)
		close(done)
	}()
	chunk := make([]byte, 65536)
	var sent uint64
	for i := 0; i < 100; i++ {
		n, err := w.Write(chunk)
		sent += uint64(n)
		if err != nil {
			fmt.Println("pipe write failed:", err)
			break
		}
	}
	w.Close()
	<-done
	r.Close()

	writes, _ := collect(t)
	var got [kinds]uint64
	var unnamed uint64
	for _, e := range writes {
		if e.PID != uint32(os.Getpid()) {
			continue
		}
		if e.Path == unknownFile {
			unnamed += e.Bytes
		} else {
			got[e.Kind] += e.Bytes
		}
	}
	fmt.Printf("\npipe test (information only): sent %d\n", sent)
	fmt.Printf("  seen as pipe %d, unknown name %d, named file %d, other %d, paging %d\n",
		got[KindPipe], unnamed, got[KindFile], got[KindOther], got[KindPaging])
}
