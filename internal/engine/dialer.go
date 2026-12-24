package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/elitesoft/teapot/internal/sshexec"
	"github.com/elitesoft/teapot/internal/store"
)

// Dialer is how a connector reaches the network (spec §1). Connectors never open
// sockets themselves: the engine hands them one bound to a single pinned address,
// with any jump hosts already in it. Env.Hosts (the HTTP allowlist) is never
// consulted here.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// hopDial is one jump host, ready to log in to.
type hopDial struct {
	name   string // service/env, for messages
	target sshexec.Target
	auth   sshexec.Auth
}

// pinnedDialer connects only to allowed (host:port), through hops in order. With
// check set it connects to any address check accepts instead (an API env reaches
// its allowed hosts, any port, through a jump host).
type pinnedDialer struct {
	allowed string
	hops    []hopDial
	check   func(addr string) error
}

var _ Dialer = (*pinnedDialer)(nil)

func (d *pinnedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	target := d.allowed
	if d.check != nil && network == "tcp" {
		if err := d.check(addr); err != nil {
			return nil, err
		}
		target = addr
	} else if network != "tcp" || !sameAddr(addr, d.allowed) {
		return nil, fmt.Errorf("address not allowed: %s %s (this endpoint may only reach %s)", network, addr, d.allowed)
	}
	if len(d.hops) == 0 {
		var nd net.Dialer
		return nd.DialContext(ctx, "tcp", target)
	}
	var clients []*ssh.Client
	closeAll := func() {
		for i := len(clients) - 1; i >= 0; i-- {
			clients[i].Close()
		}
	}
	var next sshexec.DialFunc // nil: the first hop is dialed directly
	for _, h := range d.hops {
		t := h.target
		t.Dial = next
		c, err := sshexec.Connect(ctx, t, h.auth)
		if err != nil {
			closeAll()
			return nil, &hopError{hop: h.name, addr: h.target.User + "@" + h.target.Addr, err: err}
		}
		clients = append(clients, c)
		next = c.DialContext
	}
	conn, err := next(ctx, "tcp", target)
	if err != nil {
		closeAll()
		last := d.hops[len(d.hops)-1]
		return nil, &hopError{hop: last.name, addr: last.target.User + "@" + last.target.Addr,
			err: fmt.Errorf("could not reach %s: %w", target, err)}
	}
	return &chainConn{Conn: conn, closeAll: closeAll}, nil
}

// chainConn closes the jump-host clients with the connection they carry.
type chainConn struct {
	net.Conn
	once     sync.Once
	closeAll func()
}

func (c *chainConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.closeAll)
	return err
}

// hopError is a failure at a jump host: reported as "connection failed".
type hopError struct {
	hop, addr string
	err       error
}

func (h *hopError) Error() string {
	return "jump host " + h.hop + " (" + h.addr + "): " + h.err.Error()
}
func (h *hopError) Unwrap() error { return h.err }

func sameAddr(a, b string) bool {
	ah, ap, err1 := net.SplitHostPort(a)
	bh, bp, err2 := net.SplitHostPort(b)
	return err1 == nil && err2 == nil && ap == bp && strings.EqualFold(ah, bh)
}

// dialerFor builds the Dialer for an endpoint at addr (defPort when it has none)
// reached through chain (from walkVia). Hop credentials are loaded here; the
// caller has already made sure they exist (gateSecrets).
func (e *Engine) dialerFor(addr, defPort string, chain []viaHop) (*pinnedDialer, error) {
	d := &pinnedDialer{allowed: sshexec.WithPort(addr, defPort)}
	for _, h := range chain {
		auth, err := e.sshAuth(h.ref.Service, h.ref.Env, h.env)
		if err != nil {
			return nil, fmt.Errorf("jump host %s: %w", h.ref, err)
		}
		d.hops = append(d.hops, hopDial{name: h.ref.String(), auth: auth,
			target: sshexec.Target{Addr: sshexec.WithPort(h.env.SSH.Addr, "22"), User: h.env.SSH.User, HostKey: h.env.SSH.HostKey}})
	}
	return d, nil
}

// sshAuth loads an SSH env's login credential. Internal only: never returned.
func (e *Engine) sshAuth(service, env string, en store.Env) (sshexec.Auth, error) {
	var auth sshexec.Auth
	if en.SSH.KeyFile != "" { // a key the user picked from ~/.ssh, read per call
		b, err := e.readKeyFile(en.SSH.KeyFile)
		if err != nil {
			return auth, err
		}
		auth.Key = b
	} else if k, ok := e.secret(service, env, SSHKeyName); ok {
		auth.Key = []byte(k)
	}
	if auth.Key != nil {
		auth.KeyPassphrase, _ = e.secret(service, env, SSHKeyPassName)
	}
	auth.Password, _ = e.secret(service, env, SSHPasswordName)
	return auth, nil
}

// FetchHostKey reads a server's host key for the human to confirm, through the
// jump host via (nil = direct). Console only: the loop check with the server
// being set up happens when it is saved.
func (e *Engine) FetchHostKey(ctx context.Context, addr string, via *store.ViaRef) (ssh.PublicKey, error) {
	if via == nil {
		return sshexec.FetchHostKey(ctx, addr)
	}
	chain, err := e.walkVia(store.ViaRef{}, via)
	if err != nil {
		return nil, err
	}
	if msg := e.hopsUnavailable(chain); msg != "" { // a locked hop's login is not used, not even here
		return nil, errors.New(msg)
	}
	d, err := e.dialerFor(addr, "22", chain)
	if err != nil {
		return nil, err
	}
	return sshexec.FetchHostKeyVia(ctx, addr, d.DialContext)
}
