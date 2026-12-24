package httpexec

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/elitesoft/teapot/internal/dbexec"
)

func TestDoSendsAndReads(t *testing.T) {
	var gotMethod, gotHeader, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotHeader = r.Header.Get("X-Test")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("X-Reply", "yes")
		w.WriteHeader(201)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	resp, err := New().Do(context.Background(), Request{
		Method: "post", URL: srv.URL, Headers: map[string]string{"X-Test": "abc"}, Body: `{"a":1}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotMethod != "POST" || gotHeader != "abc" || gotBody != `{"a":1}` {
		t.Fatalf("server saw method=%s header=%s body=%s", gotMethod, gotHeader, gotBody)
	}
	if resp.Status != 201 || string(resp.Body) != `{"ok":true}` || resp.Headers["X-Reply"] != "yes" {
		t.Fatalf("response = %+v", resp)
	}
}

func TestBodyCapped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("x", 5000)))
	}))
	defer srv.Close()
	resp, err := NewWith(nil, 100).Do(context.Background(), Request{Method: "GET", URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Body) != 100 {
		t.Fatalf("body not capped: %d", len(resp.Body))
	}
}

func TestDefaultsMethodGET(t *testing.T) {
	var m string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m = r.Method }))
	defer srv.Close()
	if _, err := New().Do(context.Background(), Request{URL: srv.URL}); err != nil {
		t.Fatal(err)
	}
	if m != "GET" {
		t.Fatalf("empty method should default to GET, got %s", m)
	}
}

// A request with a pinned TLS config reaches the server with the right pin and
// never with a wrong one: the handler isn't reached (AC-32a, transport level).
func TestRequestPinnedTLS(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	defer srv.Close()
	ex := New()
	good, _, _ := dbexec.PinnedTLS(dbexec.CertPin(srv.Certificate()), "127.0.0.1")
	if r, err := ex.Do(context.Background(), Request{URL: srv.URL, TLS: good}); err != nil || r.Status != 200 {
		t.Fatalf("%v %v", r, err)
	}
	bad, probe, _ := dbexec.PinnedTLS(strings.Repeat("0", 64), "127.0.0.1")
	if _, err := ex.Do(context.Background(), Request{URL: srv.URL, TLS: bad}); err == nil || probe() == nil {
		t.Fatalf("a wrong pin must fail the handshake: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("handler reached %d times", hits.Load())
	}
}

// Request.Dial is the only way out: the URL's host is never resolved.
func TestRequestDial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(r.Host)) }))
	defer srv.Close()
	var asked []string
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		asked = append(asked, addr)
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Listener.Addr().String())
	}
	r, err := New().Do(context.Background(), Request{URL: "http://api.internal.test:8080/x", Dial: dial})
	if err != nil || string(r.Body) != "api.internal.test:8080" || len(asked) != 1 || asked[0] != "api.internal.test:8080" {
		t.Fatalf("%v %v %v", r, err, asked)
	}
}

// FetchCert reads the leaf certificate without verifying it (for the human to pin).
func TestFetchCert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	c, err := FetchCert(context.Background(), srv.Listener.Addr().String(), "127.0.0.1", nil)
	if err != nil || dbexec.CertPin(c) != dbexec.CertPin(srv.Certificate()) {
		t.Fatalf("%v", err)
	}
}
