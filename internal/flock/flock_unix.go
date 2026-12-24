//go:build !windows

// Package flock takes an exclusive cross-process advisory lock on a file.
package flock

import (
	"os"
	"syscall"
)

// Lock blocks until it holds an exclusive lock on path (created 0600 if missing)
// and returns the function that releases it.
func Lock(path string) (func(), error) {
	lf, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		lf.Close()
		return nil, err
	}
	return func() { _ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN); lf.Close() }, nil
}
