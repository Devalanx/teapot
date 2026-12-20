// Package httpexec sends a fully-resolved HTTP request and returns the response.
// It does no gating, injection, or redaction — those are the engine's job. The
// http.Client is injectable so tests drive it against httptest servers.
package httpexec

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"
)

// Request is a ready-to-send HTTP request: secrets are already injected into
// Headers by the engine, the host is already allowlist-checked.
type Request struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    string
}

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
	return &Executor{client: &http.Client{Timeout: 30 * time.Second}, maxBody: 1 << 20}
}

// NewWith injects a client and body cap (for tests or custom transports).
func NewWith(client *http.Client, maxBody int64) *Executor {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if maxBody <= 0 {
		maxBody = 1 << 20
	}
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
	resp, err := e.client.Do(req)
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
