package main

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"
)

// Opcodes of the Windows kernel "FileIo" event class.
const (
	opName       = 0
	opFileCreate = 32
	opFileDelete = 35
	opRundown    = 36
	opCreate     = 64
	opClose      = 66
	opWrite      = 68
)

const (
	unknownFile = "(file name unknown)"
	otherFiles  = "(other files)"
	maxNames    = 200000
	pagingFlag  = 0x2 // IRP_PAGING_IO: cache or memory-mapped flush

	pipeLabel   = "(pipes)"
	deviceLabel = "(other non-file)"
	maxPaths    = 2000 // per program
)

// Kind says what was written to.
type Kind int

const (
	KindFile   Kind = iota // normal write to a file, or to an unnamed object
	KindPaging             // cache or memory-mapped flush
	KindPipe
	KindOther // some other object that is not a file on a local drive
	kinds
)

func (k Kind) String() string { return [...]string{"file", "paging", "pipe", "other"}[k] }

type FileWrite struct {
	PID   uint32
	Path  string
	Kind  Kind
	Bytes uint64
}

type writeKey struct {
	pid  uint32
	path string
	kind Kind
}

type writeSig struct {
	object, offset uint64
	size           uint32
	noFlags        bool
}

// Aggregator decodes 64-bit FileIo events. It is safe for concurrent use.
type Aggregator struct {
	// Translate turns a kernel path into a display path. It returns false
	// for things that are not files on a local drive, such as pipes.
	Translate func(string) (string, bool)

	// Watch, if set, records every write event for paths containing it
	// (lower case) in Details. Used by the self-test.
	Watch   string
	Details []string

	Retries   uint64              // repeated reports of one write, not counted
	lastWrite map[uint32]writeSig // by thread

	mu          sync.Mutex
	byKey       map[uint64]string
	byObject    map[uint64]string
	pending     map[writeKey]uint64
	WriteEvents uint64
	BadEvents   uint64 // write events in a layout we do not understand
}

func NewAggregator(translate func(string) (string, bool)) *Aggregator {
	return &Aggregator{Translate: translate, byKey: map[uint64]string{},
		byObject: map[uint64]string{}, lastWrite: map[uint32]writeSig{}, pending: map[writeKey]uint64{}}
}

func wide(b []byte) string {
	var u []uint16
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

func put(m map[uint64]string, k uint64, v string) {
	if len(m) >= maxNames {
		clear(m)
	}
	m[k] = v
}

// Handle processes one event. data is only valid during the call.
func (a *Aggregator) Handle(opcode, version uint8, pid uint32, data []byte) {
	le := binary.LittleEndian
	a.mu.Lock()
	defer a.mu.Unlock()
	switch opcode {
	case opName, opFileCreate, opRundown: // FileKey, name
		if len(data) > 8 {
			put(a.byKey, le.Uint64(data), wide(data[8:]))
		}
	case opFileDelete:
		if len(data) >= 8 {
			delete(a.byKey, le.Uint64(data))
		}
	case opCreate: // Irp, FileObject, 4 x uint32, path
		if version == 3 && len(data) > 32 {
			put(a.byObject, le.Uint64(data[8:]), wide(data[32:]))
		}
	case opClose: // Irp, FileObject
		if len(data) >= 16 {
			delete(a.byObject, le.Uint64(data[8:]))
		}
	case opWrite: // Offset, Irp, FileObject, FileKey, thread, size, flags
		if version != 3 || len(data) < 44 {
			a.BadEvents++
			return
		}
		a.WriteEvents++
		name := a.byKey[le.Uint64(data[24:])]
		if name == "" {
			name = a.byObject[le.Uint64(data[16:])]
		}
		kind := KindFile
		if name == "" {
			name = unknownFile
		} else if a.Translate != nil {
			if path, ok := a.Translate(name); ok {
				name = path
			} else if isPipe(name) {
				name, kind = pipeLabel, KindPipe
			} else {
				name, kind = deviceLabel, KindOther
			}
		}
		if a.Watch != "" && len(a.Details) < 200 && strings.Contains(strings.ToLower(name), a.Watch) {
			a.Details = append(a.Details, fmt.Sprintf("off=%-9d size=%-8d flags=0x%06x irp=%x obj=%x pid=%d tid=%d",
				le.Uint64(data), le.Uint32(data[36:]), le.Uint32(data[40:]),
				le.Uint64(data[8:]), le.Uint64(data[16:]), pid, le.Uint32(data[32:])))
		}
		// Kept apart so a flush of cached data is not mistaken for a second write.
		if kind == KindFile && le.Uint32(data[40:])&pagingFlag != 0 {
			kind = KindPaging
		}
		if a.isRetry(data) {
			a.Retries++
			return
		}
		a.pending[writeKey{pid, name, kind}] += uint64(le.Uint32(data[36:]))
	}
}

// isRetry spots one write reported twice: first without flags, then directly
// after, by the same thread, with flags and the same file object, offset and
// size. Seen in the self-test on real Windows; the likely cause is a fast I/O
// attempt that is retried the normal way. Paging writes are left alone.
func (a *Aggregator) isRetry(data []byte) bool {
	le := binary.LittleEndian
	flags := le.Uint32(data[40:])
	if flags&pagingFlag != 0 {
		return false
	}
	tid := le.Uint32(data[32:])
	sig := writeSig{le.Uint64(data[16:]), le.Uint64(data), le.Uint32(data[36:]), flags == 0}
	prev, ok := a.lastWrite[tid]
	if len(a.lastWrite) >= maxNames {
		clear(a.lastWrite)
	}
	a.lastWrite[tid] = sig
	if !ok || !prev.noFlags || sig.noFlags {
		return false
	}
	prev.noFlags = false
	return prev == sig
}

// counts reads a statistic: 0 write events, 1 retries, 2 unreadable events.
func (a *Aggregator) counts(i int) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return [...]uint64{a.WriteEvents, a.Retries, a.BadEvents}[i]
}

// Drain returns and clears the writes seen since the last call.
func (a *Aggregator) Drain() []FileWrite {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]FileWrite, 0, len(a.pending))
	for k, b := range a.pending {
		out = append(out, FileWrite{k.pid, k.path, k.kind, b})
	}
	clear(a.pending)
	return out
}

type programFiles struct {
	files map[string]uint64 // normal writes by path
	kind  [kinds]uint64
}

// FileTotals holds traced writes per program since start.
type FileTotals map[string]*programFiles

// Add records a write and returns the path it was filed under.
func (t FileTotals) Add(program string, w FileWrite) string {
	p := t[program]
	if p == nil {
		p = &programFiles{files: map[string]uint64{}}
		t[program] = p
	}
	p.kind[w.Kind] += w.Bytes
	path := w.Path
	if w.Kind != KindFile {
		return path
	}
	if _, ok := p.files[path]; !ok && len(p.files) >= maxPaths {
		path = otherFiles
	}
	p.files[path] += w.Bytes
	return path
}

func (t FileTotals) Sum(program string, k Kind) uint64 {
	if p := t[program]; p != nil {
		return p.kind[k]
	}
	return 0
}

// Top lists the files with the most normal writes.
func (t FileTotals) Top(program string, n int) []FileWrite {
	p := t[program]
	if p == nil {
		return nil
	}
	var out []FileWrite
	for path, b := range p.files {
		out = append(out, FileWrite{Path: path, Bytes: b})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Bytes != out[j].Bytes {
			return out[i].Bytes > out[j].Bytes
		}
		return out[i].Path < out[j].Path
	})
	return out[:min(n, len(out))]
}

// shorten keeps the end of a long path, which holds the file name.
func shorten(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return "..." + string(r[len(r)-n+3:])
}
