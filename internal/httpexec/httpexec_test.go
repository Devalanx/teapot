package httpexec

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
