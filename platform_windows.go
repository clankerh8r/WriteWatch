package main

import (
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

var (
	procImageName   = kernel32.NewProc("QueryFullProcessImageNameW")
	procWindowsDir  = kernel32.NewProc("GetWindowsDirectoryW")
	procConsoleList = kernel32.NewProc("GetConsoleProcessList")
)

type imageKey struct {
	pid     uint32
	created int64
}

var imageCache = map[imageKey]string{}

// imagePaths returns the full exe path for each process that allows it.
func imagePaths(samples []Sample) map[uint32]string {
	out := make(map[uint32]string, len(samples))
	next := make(map[imageKey]string, len(samples))
	for _, s := range samples {
		k := imageKey{s.PID, s.Created}
		p, ok := imageCache[k]
		if !ok {
			p = imagePath(s.PID)
		}
		next[k] = p
		if p != "" && strings.EqualFold(baseName(p), s.Name) {
			out[s.PID] = p
		}
	}
	imageCache = next
	return out
}

func imagePath(pid uint32) string {
	h, err := syscall.OpenProcess(queryLimited, false, pid)
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(h)
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	r, _, _ := procImageName.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:n])
}

// openBrowser hands the address to Explorer, which runs without administrator
// rights, so that the browser is not started as administrator.
func openBrowser(url string) error {
	buf := make([]uint16, 260)
	n, _, _ := procWindowsDir.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || n >= uintptr(len(buf)) {
		return syscall.EINVAL
	}
	cmd := exec.Command(syscall.UTF16ToString(buf[:n])+`\explorer.exe`, url)
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

// ownConsole reports whether this process is the only one using the console.
func ownConsole() bool {
	var ids [2]uint32
	n, _, _ := procConsoleList.Call(uintptr(unsafe.Pointer(&ids[0])), 2)
	return n == 1
}

// enableDebugPrivilege lets an administrator read the counters of system
// processes. A program started from an elevated PowerShell may get it already,
// but one started by double-clicking must switch it on itself. WriteWatch only
// uses it to open processes for limited queries.
func enableDebugPrivilege() error {
	advapi := syscall.NewLazyDLL("advapi32.dll")
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return err
	}
	var token syscall.Token
	if err := syscall.OpenProcessToken(self, 0x0020|0x0008, &token); err != nil { // adjust, query
		return err
	}
	defer token.Close()
	var privileges struct {
		Count, LUIDLow uint32
		LUIDHigh       int32
		Attributes     uint32
	}
	name, err := syscall.UTF16PtrFromString("SeDebugPrivilege")
	if err != nil {
		return err
	}
	r, _, callErr := advapi.NewProc("LookupPrivilegeValueW").Call(0,
		uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&privileges.LUIDLow)))
	if r == 0 {
		return callErr
	}
	privileges.Count, privileges.Attributes = 1, 0x2 // enabled
	r, _, callErr = advapi.NewProc("AdjustTokenPrivileges").Call(uintptr(token), 0,
		uintptr(unsafe.Pointer(&privileges)), 0, 0, 0)
	// The call can succeed without granting anything; the last error tells.
	if r == 0 || callErr != syscall.Errno(0) {
		return callErr
	}
	return nil
}
