//go:build windows

// Package flock takes an exclusive cross-process advisory lock on a file.
package flock

import (
	"os"

	"golang.org/x/sys/windows"
)

// Lock blocks until it holds an exclusive lock on path (created if missing) and
// returns the function that releases it.
func Lock(path string) (func(), error) {
	lf, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	h := windows.Handle(lf.Fd())
	ol := new(windows.Overlapped)
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, ol); err != nil {
		lf.Close()
		return nil, err
	}
	return func() { _ = windows.UnlockFileEx(h, 0, 1, 0, ol); lf.Close() }, nil
}
