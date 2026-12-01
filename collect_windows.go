package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	kernel32          = syscall.NewLazyDLL("kernel32.dll")
	procGetIoCounters = kernel32.NewProc("GetProcessIoCounters")
)

const queryLimited = 0x1000 // PROCESS_QUERY_LIMITED_INFORMATION

type ioCounters struct {
	ReadOps, WriteOps, OtherOps       uint64
	ReadBytes, WriteBytes, OtherBytes uint64
}

// snapshot also returns the names of processes whose counters cannot be read.
func snapshot() ([]Sample, map[uint32]string, error) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("listing processes: %w", err)
	}
	defer syscall.CloseHandle(snap)

	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	if err := syscall.Process32First(snap, &e); err != nil {
		return nil, nil, fmt.Errorf("listing processes: %w", err)
	}
	var out []Sample
	denied := map[uint32]string{}
	for {
		if e.ProcessID != 0 {
			if s, ok := read(e.ProcessID); ok {
				s.Name = syscall.UTF16ToString(e.ExeFile[:])
				out = append(out, s)
			} else {
				denied[e.ProcessID] = syscall.UTF16ToString(e.ExeFile[:])
			}
		}
		if err := syscall.Process32Next(snap, &e); err != nil {
			if err == syscall.ERROR_NO_MORE_FILES {
				return out, denied, nil
			}
			return nil, nil, fmt.Errorf("listing processes: %w", err)
		}
	}
}

func read(pid uint32) (Sample, bool) {
	h, err := syscall.OpenProcess(queryLimited, false, pid)
	if err != nil {
		return Sample{}, false
	}
	defer syscall.CloseHandle(h)
	var c, x, k, u syscall.Filetime
	if syscall.GetProcessTimes(h, &c, &x, &k, &u) != nil {
		return Sample{}, false
	}
	var io ioCounters
	if r, _, _ := procGetIoCounters.Call(uintptr(h), uintptr(unsafe.Pointer(&io))); r == 0 {
		return Sample{}, false
	}
	return Sample{PID: pid, Created: c.Nanoseconds(), Written: io.WriteBytes}, true
}
