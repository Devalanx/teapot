package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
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
	if err := e.SetupAPI("x", "dev", hostOf(t, srv.URL), "bearer", "", "API_TOKEN", "tok123", "guarded"); err != nil {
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
