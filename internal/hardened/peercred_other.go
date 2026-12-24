//go:build !linux

package hardened

import (
	"errors"
	"net"
)

// PeerUID: hardened mode is Linux only.
func PeerUID(net.Conn) (uint32, error) { return 0, errors.New("hardened mode is Linux only") }
