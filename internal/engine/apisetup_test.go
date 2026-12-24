package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/policy"
)

// A call to an API Teapot doesn't know waits while the user sets it up in the
// window (host, auth, token), then runs authenticated.
func TestAPISetupWaitsThenRuns(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	e := newEngine(t)
	e.wait = 5 * time.Second
	done := make(chan *CallResult, 1)
	go func() {
		r, _ := e.Call(context.Background(), CallRequest{Code: "x.me", Service: "x", Env: "dev", Method: "GET", URL: srv.URL})
		done <- r
	}()
	waitNeed(t, e)
	if n := e.Needs()[0]; n.Kind != "api" || n.Host != hostOf(t, srv.URL) {
		t.Fatalf("want an api need for the host, got %+v", n)
	}
	if err := e.SetupAPI(APISetup{ForService: "x", ForEnv: "dev", Service: "x", Env: "dev", Host: hostOf(t, srv.URL),
		Mode: "bearer", Secret: "API_TOKEN", Value: "tok123", Access: "guarded"}); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.Decision != "allow" || r.Status != 200 || got != "Bearer tok123" {
			t.Fatalf("call should run authenticated after setup: %+v auth=%q", r, got)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("call still waiting after setup")
	}
	if en, _ := e.store.GetEnv("x", "dev"); en.Access != policy.Guarded {
		t.Fatalf("access not applied: %v", en.Access)
	}
}

func TestGuessAuth(t *testing.T) {
	cases := []struct {
		r          CallRequest
		host, mode string
		key        string
	}{
		{CallRequest{AuthHint: "header:X-Token"}, "x.io", "header", "X-Token"},
		{CallRequest{Headers: map[string]string{"X-API-Key": ""}}, "x.io", "header", "X-API-Key"},
		{CallRequest{Headers: map[string]string{"Authorization": "Basic"}}, "x.io", "basic", ""},
		{CallRequest{URL: "https://x.io/v1?api_key=&q=1"}, "x.io", "query", "api_key"},
		{CallRequest{URL: "https://gitlab.com/api/v4/user"}, "gitlab.com", "header", "PRIVATE-TOKEN"},
		{CallRequest{URL: "https://sonar.devops.example/api"}, "sonar.devops.example", "basic", ""},
		{CallRequest{URL: "https://unknown.example/"}, "unknown.example", "bearer", ""},
	}
	for _, c := range cases {
		g := guessAuth(c.r, c.host)
		if g.Mode != c.mode || g.Key != c.key || g.From == "" {
			t.Errorf("guessAuth(%+v) = %+v, want %s %s", c.r, g, c.mode, c.key)
		}
	}
}

// The user may set the API up under another name/env than the agent asked for;
// the waiting call follows it and tells the agent.
func TestAPISetupUnderOtherEnv(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(r.Header.Get("X-API-Key")))
	}))
	defer srv.Close()
	e := newEngine(t)
	e.wait = 5 * time.Second
	done := make(chan *CallResult, 1)
	go func() {
		r, _ := e.Call(context.Background(), CallRequest{Code: "c", Service: "thing", Env: "production", Method: "GET", URL: srv.URL, AuthHint: "header:X-API-Key"})
		done <- r
	}()
	waitNeed(t, e)
	if a := e.Needs()[0].Auth; a == nil || a.Mode != "header" || a.Key != "X-API-Key" {
		t.Fatalf("auth not preselected: %+v", a)
	}
	if err := e.SetupAPI(APISetup{ForService: "thing", ForEnv: "production", Service: "acme", Env: "prod", Host: hostOf(t, srv.URL),
		Mode: "header", Key: "X-API-Key", Secret: "ACME_TOKEN", Value: "k-123456789012", Access: "open"}); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.Decision != "allow" || !strings.Contains(r.Message, `"acme"`) || !strings.Contains(r.Message, `"prod"`) {
		t.Fatalf("call should run under acme/prod and say so: %+v", r)
	}
}
