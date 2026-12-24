package hardened

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"syscall"
	"time"
)

func isRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }

// Proxy copies in → the MCP socket and the socket → out, byte for byte, until the
// daemon closes the connection (after in reaches EOF, or on its own) or ctx ends.
// It never looks at the messages and never opens a vault.
func Proxy(ctx context.Context, in io.Reader, out io.Writer, socket string) error {
	c, err := net.Dial("unix", socket)
	if err != nil {
		return dialErr(socket, err)
	}
	defer c.Close()
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(out, c)
		done <- err
	}()
	go func() {
		_, _ = io.Copy(c, in)
		if uc, ok := c.(*net.UnixConn); ok {
			_ = uc.CloseWrite() // the agent hung up: let the daemon finish and close
		}
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// WatchEvents reads events from the daemon's events socket and calls fn for each,
// reconnecting (every retry) after the daemon restarts, until ctx ends.
func WatchEvents(ctx context.Context, path string, retry time.Duration, fn func(Event)) {
	for ctx.Err() == nil {
		if c, err := net.Dial("unix", path); err == nil {
			stop := context.AfterFunc(ctx, func() { c.Close() })
			sc := bufio.NewScanner(c)
			for sc.Scan() {
				var ev Event
				if json.Unmarshal(sc.Bytes(), &ev) == nil {
					fn(ev)
				}
			}
			stop()
			c.Close()
		}
		select {
		case <-ctx.Done():
		case <-time.After(retry):
		}
	}
}
