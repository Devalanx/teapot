package engine

import (
	"context"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
)

// Declining a secret request ends the agent's waiting call at once with a refusal,
// and retries are refused without asking the user again.
func TestDeclineEndsWaitAndSticks(t *testing.T) {
	e := newEngine(t)
	e.wait = 5 * time.Second
	_ = e.SetEnv("api", "prod", []string{"127.0.0.1"}, policy.Open)
	opened := 0
	e.onNeed = func(Need) { opened++ }

	// HTTP: missing secret → need; decline → retry refused, no new window.
	req := CallRequest{Code: "x", Service: "api", Env: "prod", Method: "GET", URL: "http://127.0.0.1:9/",
		Injections: []store.Injection{{Mode: "bearer", Secret: "TOKEN"}}}
	first := make(chan *CallResult, 1)
	go func() { r, _ := e.Call(context.Background(), req); first <- r }()
	waitNeed(t, e)
	e.DeclineNeed(e.Needs()[0])
	if r := <-first; r.Decision != "deny" {
		t.Fatalf("decline must end the waiting call: %+v", r)
	}
	res, _ := e.Call(context.Background(), req)
	if res.Decision != "deny" || len(e.Needs()) != 0 || opened != 1 {
		t.Fatalf("declined retry must be refused quietly: %+v needs=%v opened=%d", res, e.Needs(), opened)
	}

	// SSH setup: the waiting call returns as soon as the user declines.
	done := make(chan *SSHResult, 1)
	go func() {
		r, _ := e.RequestSSHSetup(context.Background(), "deploy@10.0.0.9", "box", "prod")
		done <- r
	}()
	waitNeed(t, e)
	start := time.Now()
	e.DeclineNeed(e.Needs()[0])
	select {
	case r := <-done:
		if r.Decision != "deny" || time.Since(start) > 2*time.Second {
			t.Fatalf("decline must end the wait: %+v", r)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("call still waiting after decline")
	}
}

func waitNeed(t *testing.T, e *Engine) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for len(e.Needs()) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if len(e.Needs()) == 0 {
		t.Fatal("need never appeared")
	}
}
