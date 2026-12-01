//go:build !(windows && amd64)

package main

import (
	"errors"
	"fmt"
)

type fileTrace struct{ agg *Aggregator }

func startFileTrace() (*fileTrace, error) {
	return nil, errors.New("file tracing needs 64-bit x86 Windows")
}
func (t *fileTrace) Err() error   { return nil }
func (t *fileTrace) Lost() uint32 { return 0 }
func (t *fileTrace) Stop()        {}

func runSelfTest() int {
	fmt.Println("file tracing needs 64-bit x86 Windows")
	return 1
}
