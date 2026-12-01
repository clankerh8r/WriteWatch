//go:build !windows

package main

func imagePaths([]Sample) map[uint32]string { return nil }
func openBrowser(string) error              { return nil }
func ownConsole() bool                      { return false }
func enableDebugPrivilege() error           { return nil }
