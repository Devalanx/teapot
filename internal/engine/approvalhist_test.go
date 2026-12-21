package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/elitesoft/teapot/internal/policy"
)

// Always-approve runs without asking, shows in history as active, and once
// disabled the same request asks again.
func TestAlwaysApprovalHistoryAndDisable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	e := newEngine(t)
	_ = e.SetEnv("db", "prod", []string{"127.0.0.1"}, policy.Ask)
	ctx := context.Background()
	req := CallRequest{Code: "q", Service: "db", Env: "prod", Method: "GET", URL: srv.URL + "/x"}
	res, _ := e.Call(ctx, req)
	e.Approve(res.PendingID, "always", 0)
	if res, _ := e.Call(ctx, req); res.Decision != "allow" {
		t.Fatalf("always must not ask: %+v", res)
	}
	h := e.ApprovalHistory("db")
	if len(h) != 1 || h[0].Decision != "always" || !h[0].Active {
		t.Fatalf("history: %+v", h)
	}
	if err := e.DisableAlways(h[0].Key); err != nil {
		t.Fatal(err)
	}
	again, _ := e.Call(ctx, req)
	if again.Decision != "ask" {
		t.Fatalf("disabled approval must ask again: %+v", again)
	}
	if !e.Deny(again.PendingID) {
		t.Fatal("deny failed")
	}
	h = e.ApprovalHistory("db")
	if len(h) < 3 || h[0].Decision != "denied" || h[1].Decision != "disabled" || h[2].Active {
		t.Fatalf("history after disable/deny: %+v", h)
	}
}
