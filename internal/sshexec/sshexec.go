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

// Target is where to connect. HostKey is the pinned server key in authorized_keys
// form ("ssh-ed25519 AAAA..."); it is required.
type Target struct {
	Addr    string // host or host:port (default port 22)
	User    string
	HostKey string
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

// Exec dials, authenticates against the pinned host key, runs the command, and
// returns its output.
func Exec(ctx context.Context, t Target, a Auth, r Request) (*Result, error) {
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
	if r.Timeout <= 0 {
		r.Timeout = 60 * time.Second
	}
	if r.MaxOutput <= 0 {
		r.MaxOutput = 1 << 20
	}
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()

	client, err := dial(ctx, t.Addr, &ssh.ClientConfig{
		User: t.User, Auth: methods, HostKeyCallback: ssh.FixedHostKey(pk), Timeout: r.Timeout,
	})
	if err != nil {
		return nil, err
	}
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
	var got ssh.PublicKey
	stop := errors.New("got host key")
	_, err := dial(ctx, addr, &ssh.ClientConfig{
		User:    "teapot",
		Timeout: 10 * time.Second,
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

func dial(ctx context.Context, addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "22")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{}) // handshake done; the ctx watcher bounds the rest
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
