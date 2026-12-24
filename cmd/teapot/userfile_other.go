//go:build !linux

package main

import (
	"errors"
	"os"
)

// openUserFile: hardened mode is Linux only.
func openUserFile(string, uint32) (*os.File, error) {
	return nil, errors.New("hardened mode is Linux only")
}
