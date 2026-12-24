// Package winrmexec runs one PowerShell script on a Windows server over WinRM
// (WS-Management), on connections the caller dials. It never opens a socket
// itself, never uses a proxy, and pins the server's TLS certificate.
package winrmexec

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/masterzen/winrm"
)

// DialFunc opens a connection; the engine's is pinned to the endpoint.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Target is a pinned WinRM endpoint.
type Target struct {
	Addr  string // host:port
	User  string // user, DOMAIN\user or user@domain
	Login string // "" NTLM | basic
	HTTP  bool   // plain HTTP (the engine allows it only through a tunnel)
	Pin   string // SHA-256 of the TLS leaf certificate (hex); required for HTTPS
}

// Request is one script run.
type Request struct {
	Script, Stdin string
	Timeout       time.Duration
	MaxBytes      int // per stream; 0 = 1 MiB
}

// Result is the raw (unmasked) output.
type Result struct {
	Stdout, Stderr string
	ExitCode       *int
	Truncated      bool
}

// ErrTimedOut: the script ran past its timeout; it was terminated and the shell closed.
var ErrTimedOut = errors.New("timed out")

// ConnError: the script never started (connection, TLS, login or shell).
type ConnError struct{ Err error }

func (e *ConnError) Error() string { return e.Err.Error() }
func (e *ConnError) Unwrap() error { return e.Err }

// Client is the real runner.
type Client struct{}

const (
	opTimeout    = "PT10S"          // a Receive long-poll returns within ~10 s
	envelopeSize = 153600           // WS-Man MaxEnvelopeSize (bytes)
	inputChunk   = 64 << 10         // < envelope after base64
	graceTime    = 30 * time.Second // Signal/Delete may still go out after a timeout
	cleanupTime  = 15 * time.Second
)

// Run runs r.Script with r.Stdin as $TeapotStdin.
func (Client) Run(ctx context.Context, t Target, password string, dial DialFunc, r Request) (Result, error) {
	if len(r.Script) > MaxScript || len(r.Stdin) > MaxStdin {
		return Result{}, fmt.Errorf("script is limited to %d KiB and stdin to %d KiB", MaxScript>>10, MaxStdin>>10)
	}
	if r.MaxBytes <= 0 {
		r.MaxBytes = 1 << 20
	}
	tr, changed, err := newTransport(t, password, dial)
	if err != nil {
		return Result{}, &ConnError{err}
	}
	defer tr.idle()
	connErr := func(err error) error {
		if c := changed(); c != nil {
			return &ConnError{c} // AC-44, whatever the TLS stack made of it
		}
		return &ConnError{tidy(err)}
	}
	reqCtx, cancelReq := context.WithTimeout(context.WithoutCancel(ctx), r.Timeout+graceTime)
	defer cancelReq()
	tr.setCtx(reqCtx)
	host, port, _ := net.SplitHostPort(t.Addr)
	p, _ := strconv.Atoi(port)
	params := winrm.NewParameters(opTimeout, "en-US", envelopeSize)
	params.TransportDecorator = func() winrm.Transporter { return tr }
	client, err := winrm.NewClientWithParameters(&winrm.Endpoint{Host: host, Port: p, HTTPS: !t.HTTP}, t.User, password, params)
	if err != nil {
		return Result{}, &ConnError{err}
	}
	shell, err := client.CreateShell()
	if err != nil {
		return Result{}, connErr(err)
	}
	defer func() { // AC-48: the shell is deleted even after a timeout
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTime)
		defer cancel()
		tr.setCtx(cctx)
		_ = shell.Close()
	}()
	runCtx, cancelRun := context.WithTimeout(ctx, r.Timeout)
	defer cancelRun()
	cmd, err := shell.ExecuteWithContext(runCtx, psCommand)
	if err != nil {
		return Result{}, connErr(err)
	}
	out, errOut := &capWriter{max: r.MaxBytes}, &capWriter{max: r.MaxBytes}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(out, cmd.Stdout) }() // drain: the library's pipes block
	go func() { defer wg.Done(); _, _ = io.Copy(errOut, cmd.Stderr) }()
	sendErr := sendInput(cmd, wrap(r.Script, r.Stdin))
	if sendErr != nil {
		if l := tr.last(); l != nil {
			sendErr = l
		}
		cancelRun() // the command would wait for input until the timeout
	}
	cmd.Wait()
	wg.Wait()
	res := Result{Stdout: out.String(), Stderr: errOut.String(), Truncated: out.cut || errOut.cut}
	switch {
	case ctx.Err() != nil:
		return res, ctx.Err()
	case sendErr != nil:
		return res, fmt.Errorf("sending the script: %w", tidy(sendErr))
	case runCtx.Err() != nil:
		return res, ErrTimedOut
	case cmd.Error() != nil:
		return res, tidy(cmd.Error())
	}
	code := cmd.ExitCode()
	res.ExitCode = &code
	return res, nil
}

// sendInput writes the line in chunks that fit an envelope after base64 (the
// library splits at EnvelopeSize-1000 bytes before encoding, which can exceed
// it), then ends the input. The library's WriteClose sends nothing in this
// version, so the end goes out with Close, as its own RunWithInput does.
func sendInput(cmd *winrm.Command, line []byte) error {
	for len(line) > 0 {
		n := min(len(line), inputChunk)
		if _, err := cmd.Stdin.Write(line[:n]); err != nil {
			return err
		}
		line = line[n:]
	}
	return cmd.Stdin.Close()
}

// FetchCert returns the server's TLS leaf certificate. It does a TLS
// handshake only: no HTTP request, so no user name or password is sent (AC-57).
func (Client) FetchCert(ctx context.Context, t Target, dial DialFunc) (*x509.Certificate, error) {
	if t.HTTP {
		return nil, errors.New("plain HTTP has no certificate")
	}
	host, _, err := net.SplitHostPort(t.Addr)
	if err != nil {
		return nil, err
	}
	conn, err := dial(ctx, "tcp", t.Addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	var leaf *x509.Certificate
	tc := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12,
		InsecureSkipVerify: true, // we only read it; the human confirms it
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("server sent no certificate")
			}
			leaf = cs.PeerCertificates[0]
			return nil
		}})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return leaf, nil
}

// capWriter keeps the first max bytes and discards the rest.
type capWriter struct {
	buf bytes.Buffer
	max int
	cut bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); room < len(p) {
		w.cut = true
		if room > 0 {
			w.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return w.buf.Write(p)
}

func (w *capWriter) String() string { return strings.ToValidUTF8(w.buf.String(), "�") }

var faultText = regexp.MustCompile(`(?s)<(?:\w+:)?(?:Message|Text)\b[^>]*>\s*([^<]+?)\s*<`)

// tidy turns "http error 500: <s:Envelope…>" into "http error 500: <fault text>".
func tidy(err error) error {
	s := err.Error()
	i := strings.Index(s, "http error ")
	if i < 0 {
		return err
	}
	head := s[i:]
	if j := strings.Index(head, ": "); j > 0 {
		if m := faultText.FindStringSubmatch(head); m != nil {
			return errors.New(head[:j] + ": " + m[1])
		}
		if len(head) > 300 {
			return errors.New(head[:300] + "…")
		}
	}
	return errors.New(head)
}
