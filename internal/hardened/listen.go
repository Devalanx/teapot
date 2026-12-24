package hardened

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"time"

	msdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/elitesoft/teapot/internal/mcp"
)

// Listen serves a unix socket at path that only uid allowed (and root) may use.
//
// Socket permissions: the file is 0666 and the directory 0755, and the kernel's
// peer credentials (SO_PEERCRED) decide who gets in. The alternative — 0660 with
// group teapot and the human added to that group — needs a re-login before it
// works, makes every process of the human a member of the daemon's group, and
// would still need the uid check to tell the human from other group members. So
// the uid check is the one gate, and it is enforced on every connection.
func Listen(path string, allowed uint32) (net.Listener, error) {
	_ = os.Remove(path) // a stale socket from a previous run
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return nil, err
	}
	return credListener{ln, allowed}, nil
}

type credListener struct {
	net.Listener
	allowed uint32
}

// Accept returns the next connection from an allowed peer; others are closed.
func (l credListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uid, err := PeerUID(c)
		if err == nil && Allowed(uid, l.allowed) {
			return c, nil
		}
		log.Printf("teapot daemon: refused a connection on %s (uid %d, %v)", l.Addr(), uid, err)
		c.Close()
	}
}

// Allowed: the configured human, or root (who can read everything anyway).
func Allowed(uid, allowed uint32) bool { return uid == allowed || uid == 0 }

// ServeMCP runs one MCP session per accepted connection until ctx ends.
func ServeMCP(ctx context.Context, ln net.Listener, srv *msdk.Server) error {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		t, err := mcp.ConnTransport(c)
		if err != nil {
			c.Close()
			return err
		}
		ss, err := srv.Connect(ctx, t)
		if err != nil {
			c.Close()
			continue
		}
		go func() { _ = ss.Wait(); c.Close() }()
	}
}

// Event is one line on the events socket: something the human must do.
type Event struct {
	Kind    string `json:"kind"`
	Service string `json:"service"`
	Env     string `json:"env"`
	Detail  string `json:"detail"`
}

// Hub fans events out to every connected proxy.
type Hub struct {
	mu   sync.Mutex
	subs map[net.Conn]bool
}

// NewHub returns an empty hub.
func NewHub() *Hub { return &Hub{subs: map[net.Conn]bool{}} }

// Serve accepts subscribers on ln until ctx ends. Subscribers only listen.
func (h *Hub) Serve(ctx context.Context, ln net.Listener) error {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		h.mu.Lock()
		h.subs[c] = true
		h.mu.Unlock()
		go func() { // drop it when the proxy hangs up
			_, _ = c.Read(make([]byte, 1))
			h.drop(c)
		}()
	}
}

func (h *Hub) drop(c net.Conn) {
	h.mu.Lock()
	delete(h.subs, c)
	h.mu.Unlock()
	c.Close()
}

// Publish sends ev to every subscriber; a slow or gone one is dropped.
func (h *Hub) Publish(ev Event) {
	line, _ := json.Marshal(ev)
	line = append(line, '\n')
	h.mu.Lock()
	subs := make([]net.Conn, 0, len(h.subs))
	for c := range h.subs {
		subs = append(subs, c)
	}
	h.mu.Unlock()
	for _, c := range subs {
		_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(line); err != nil {
			h.drop(c)
		}
	}
}

// ErrNoDaemon explains a proxy that can't reach the daemon.
var ErrNoDaemon = errors.New("the Teapot daemon isn't running (hardened mode): sudo systemctl start " + UnitName)

func dialErr(path string, err error) error {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) || isRefused(err) {
		return fmt.Errorf("%w (%s: %v)", ErrNoDaemon, path, err)
	}
	return err
}
