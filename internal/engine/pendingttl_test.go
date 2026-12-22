package engine

import (
	"context"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/policy"
)

// A request leaves the window when the agent's call stops waiting for it, and an
// expired request can't be approved.
func TestPendingExpires(t *testing.T) {
	e := newEngine(t)
	e.wait = 300 * time.Millisecond
	_ = e.SetEnv("x", "prod", []string{"api.good.com"}, policy.Guarded)
	res, _ := e.Call(context.Background(), CallRequest{Code: "x.w", Service: "x", Env: "prod", Method: "POST", URL: "https://api.good.com/"})
	if res.Decision != "ask" || len(e.Pendings()) != 0 {
		t.Fatalf("timed-out call must leave no request behind: %+v pendings=%v", res, e.Pendings())
	}

	// Nothing waiting (CLI): the request lasts minPendingTTL, then goes.
	now := time.Now()
	e.wait, e.now = 0, func() time.Time { return now }
	e.Call(context.Background(), CallRequest{Code: "x.w", Service: "x", Env: "prod", Method: "POST", URL: "https://api.good.com/"})
	p := e.Pendings()
	if len(p) != 1 || !p[0].Expires.Equal(now.Add(minPendingTTL)) {
		t.Fatalf("want one request expiring in %v: %+v", minPendingTTL, p)
	}
	now = now.Add(minPendingTTL)
	if e.Approve(p[0].ID, "once", 0) || len(e.Pendings()) != 0 {
		t.Fatal("an expired request must not be approvable and must be gone")
	}
}
