//go:build !windows

package main

import "errors"

func snapshot() ([]Sample, map[uint32]string, error) {
	return nil, nil, errors.New("WriteWatch currently supports Windows only")
}
