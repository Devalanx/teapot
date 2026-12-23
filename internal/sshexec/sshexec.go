// Package sshexec runs one non-interactive command on a remote host over SSH. It
// does no gating, secret resolution, or redaction — those are the engine's job.
// The host key is always pinned: there is no insecure "accept any key" path.
package sshexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// DialFunc opens a TCP connection to addr (host:port). nil means a direct dial.
// The engine passes one that goes through jump hosts.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Target is where to connect. HostKey is the pinned server key in authorized_keys
// form ("ssh-ed25519 AAAA..."); it is required. Dial is how to reach Addr.
type Target struct {
	Addr    string // host or host:port (default port 22)
	User    string
	HostKey string
	Dial    DialFunc // nil = direct TCP
}

// Auth is the credential. Set Key (PEM private key, optional KeyPassphrase) or
// Password. Values live only in memory for the duration of the call.
type Auth struct {
	Key           []byte
	KeyPassphrase string
	Password      string
}

// Request is one command. Stdin is fed to the command; Timeout bounds the whole
// call (dial + run); MaxOutput caps each of stdout/stderr (rest is discarded).
type Request struct {
	Command   string
	Stdin     string
	Timeout   time.Duration
	MaxOutput int
	// StdinReader/StdoutWriter stream large data (file copies) instead of
	// Stdin/the capped stdout buffer. StdinReader is read after Stdin.
	StdinReader  io.Reader
	StdoutWriter io.Writer
}

// Result is the raw (un-redacted) outcome. ExitCode is -1 when the remote didn't
// report one (e.g. killed by a signal).
type Result struct {
	ExitCode  int
	Stdout    []byte
	Stderr    []byte
	Truncated bool
}

// Connect dials t (through t.Dial when set) and logs in. The caller closes the
// client; its DialContext opens direct-tcpip channels (the next hop).
func Connect(ctx context.Context, t Target, a Auth) (*ssh.Client, error) {
	cfg, err := clientConfig(t, a)
	if err != nil {
		return nil, err
	}
	return dial(ctx, t.Addr, t.Dial, cfg)
}

// Exec dials, authenticates against the pinned host key, runs the command, and
// returns its output.
func Exec(ctx context.Context, t Target, a Auth, r Request) (*Result, error) {
	cfg, err := clientConfig(t, a)
	if err != nil {
		return nil, err
	}
	if r.Timeout <= 0 {
		r.Timeout = 60 * time.Second
	}
	if r.MaxOutput <= 0 {
		r.MaxOutput = 1 << 20
	}
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()

	client, err := dial(ctx, t.Addr, t.Dial, cfg)
	if err != nil {
		return nil, err
	}
	return run(ctx, client, r)
}

// clientConfig checks the pinned key and credential and builds the SSH config.
func clientConfig(t Target, a Auth) (*ssh.ClientConfig, error) {
	if strings.TrimSpace(t.HostKey) == "" {
		return nil, errors.New("no pinned host key")
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.HostKey))
	if err != nil {
		return nil, fmt.Errorf("bad pinned host key: %w", err)
	}
	var methods []ssh.AuthMethod
	if len(a.Key) > 0 {
		signer, err := parseKey(a.Key, a.KeyPassphrase)
		if err != nil {
			return nil, err
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if a.Password != "" {
		pw := a.Password
		methods = append(methods, ssh.Password(pw), ssh.KeyboardInteractive(
			func(_, _ string, qs []string, _ []bool) ([]string, error) {
				ans := make([]string, len(qs))
				for i := range ans {
					ans[i] = pw
				}
				return ans, nil
			}))
	}
	if len(methods) == 0 {
		return nil, errors.New("no SSH credential (key or password)")
	}
	return &ssh.ClientConfig{User: t.User, Auth: methods, HostKeyCallback: ssh.FixedHostKey(pk)}, nil
}

// run executes r on a connected client and closes it.
func run(ctx context.Context, client *ssh.Client, r Request) (*Result, error) {
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	stdout := &capped{max: r.MaxOutput}
	stderr := &capped{max: r.MaxOutput}
	sess.Stdout, sess.Stderr = stdout, stderr
	if r.StdoutWriter != nil {
		sess.Stdout = r.StdoutWriter
	}
	sess.Stdin = strings.NewReader(r.Stdin)
	if r.StdinReader != nil {
		sess.Stdin = io.MultiReader(strings.NewReader(r.Stdin), r.StdinReader)
	}

	done := make(chan error, 1)
	go func() { done <- sess.Run(r.Command) }()
	select {
	case <-ctx.Done():
		client.Close() // unblocks Run
		<-done
		return nil, fmt.Errorf("ssh command timed out after %s", r.Timeout)
	case err = <-done:
	}

	res := &Result{Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes(), Truncated: stdout.over || stderr.over}
	var exitErr *ssh.ExitError
	var missing *ssh.ExitMissingError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		res.ExitCode = exitErr.ExitStatus()
	case errors.As(err, &missing):
		res.ExitCode = -1
	default:
		return nil, err
	}
	return res, nil
}

// FetchHostKey connects without authenticating and returns the server's host key,
// for the human to confirm (trust-on-first-use with a human in the loop).
func FetchHostKey(ctx context.Context, addr string) (ssh.PublicKey, error) {
	return FetchHostKeyVia(ctx, addr, nil)
}

// FetchHostKeyVia is FetchHostKey over via (a jump-host dialer; nil = direct).
func FetchHostKeyVia(ctx context.Context, addr string, via DialFunc) (ssh.PublicKey, error) {
	var got ssh.PublicKey
	stop := errors.New("got host key")
	_, err := dial(ctx, addr, via, &ssh.ClientConfig{
		User: "teapot",
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			got = k
			return stop
		},
	})
	if got != nil {
		return got, nil
	}
	if err == nil {
		err = errors.New("server presented no host key")
	}
	return nil, err
}

// AuthorizedKey renders a key in the one-line form stored as the pin.
func AuthorizedKey(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

// ValidateKey reports whether pem parses as a private key with the passphrase.
func ValidateKey(pem []byte, passphrase string) error {
	_, err := parseKey(pem, passphrase)
	return err
}

// NeedsPassphrase reports whether pem is an encrypted key.
func NeedsPassphrase(pem []byte) bool {
	_, err := ssh.ParsePrivateKey(pem)
	var pm *ssh.PassphraseMissingError
	return errors.As(err, &pm)
}

func parseKey(pem []byte, passphrase string) (ssh.Signer, error) {
	if passphrase != "" {
		return ssh.ParsePrivateKeyWithPassphrase(pem, []byte(passphrase))
	}
	return ssh.ParsePrivateKey(pem)
}

// WithPort adds port to addr when it has none ("host" → "host:22", "::1" → "[::1]:22").
func WithPort(addr, port string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), port)
}

func dial(ctx context.Context, addr string, via DialFunc, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	addr = WithPort(addr, "22")
	if via == nil {
		var d net.Dialer
		via = d.DialContext
	}
	conn, err := via(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl) // a tunnel channel doesn't support deadlines: the watcher below covers it
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() }) // bounds the handshake on any conn
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	stop()
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{}) // handshake done; the ctx watcher in Exec bounds the rest
	return ssh.NewClient(c, chans, reqs), nil
}

// capped keeps the first max bytes and drops the rest (never blocks the session).
type capped struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
			c.over = true
		} else {
			c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.over = true
	}
	return len(p), nil
}
