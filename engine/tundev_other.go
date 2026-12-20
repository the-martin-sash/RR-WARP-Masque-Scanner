//go:build !linux

package main

import (
	"fmt"
	"io"
	"runtime"
)

func openTUN(string, int) (io.ReadWriteCloser, error) {
	return nil, fmt.Errorf("the tunnel command needs Linux, not %s", runtime.GOOS)
}
