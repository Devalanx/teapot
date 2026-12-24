// Package httpexec sends a fully-resolved HTTP request and returns the response.
// It does no gating, injection, or redaction — those are the engine's job. The
// http.Client is injectable so tests drive it against httptest servers.
package httpexec

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Request is a ready-to-send HTTP request: secrets are already injected into
// Headers by the engine, the host is already allowlist-checked. TLS (pinned
// certificate, private CA, client certificate) and Dial (jump hosts) are optional;
// either one gets the request its own transport, closed after the call.
type Request struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    string
	TLS     *tls.Config
	Dial    DialFunc
}

// DialFunc opens a connection, e.g. through SSH jump hosts.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Response is the raw (un-redacted) result. The engine redacts Body before it
// leaves Teapot.
type Response struct {
	Status  int
	Headers map[string]string
	Body    []byte
}

// Executor sends requests with a bounded body read.
type Executor struct {
	client  *http.Client
	maxBody int64
}

// New returns an Executor with sane defaults (30s timeout, 1 MiB body cap).
func New() *Executor {
	return NewWith(nil, 0)
}

// noRedirects: a redirect is returned to the agent as-is, never followed. Following
// it would carry injected credentials (custom headers, body) to whatever host the
// server names, past the allowlist. The agent can make a new call to the Location,
// which goes through the gate like any other.
func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// NewWith injects a client and body cap (for tests or custom transports).
func NewWith(client *http.Client, maxBody int64) *Executor {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if maxBody <= 0 {
		maxBody = 1 << 20
	}
	client.CheckRedirect = noRedirects
	return &Executor{client: client, maxBody: maxBody}
}

// Do sends the request and reads up to maxBody of the response.
func (e *Executor) Do(ctx context.Context, r Request) (*Response, error) {
	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if r.Body != "" {
		body = strings.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), r.URL, body)
	if err != nil {
		return nil, err
	}
	for k, v := range r.Headers {
		req.Header.Set(k, v)
	}
	client := e.client
	if r.TLS != nil || r.Dial != nil {
		tr := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: r.TLS, ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: 10 * time.Second}
		if r.Dial != nil {
			tr.Proxy = nil // through a jump host the dialer is the only way out
			tr.DialContext = r.Dial
		}
		defer tr.CloseIdleConnections()
		client = &http.Client{Transport: tr, Timeout: e.client.Timeout, CheckRedirect: noRedirects}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, e.maxBody))
	if err != nil {
		return nil, err
	}
	h := make(map[string]string, len(resp.Header))
	for k := range resp.Header {
		h[k] = resp.Header.Get(k)
	}
	return &Response{Status: resp.StatusCode, Headers: h, Body: b}, nil
}

// FetchCert does a TLS handshake with addr (no HTTP request, so no credential is
// sent) and returns the server's leaf certificate for the human to confirm and pin.
// Nothing is verified here. dial nil = a direct connection.
func FetchCert(ctx context.Context, addr, serverName string, dial DialFunc) (*x509.Certificate, error) {
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	c, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	// Reading the certificate to show it, not trusting it: the pin is what's checked later.
	tc := tls.Client(c, &tls.Config{ServerName: serverName, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("server sent no certificate")
	}
	return certs[0], nil
}
