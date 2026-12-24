package engine

import (
	"context"
	"testing"

	"github.com/elitesoft/teapot/internal/policy"
)

// A stopped environment also refuses plans (no approval cards) and agent secrets.
func TestStoppedEnvRefusesPlanAndAgentSecret(t *testing.T) {
	e := newEngine(t)
	_ = e.SetEnv("svc", "prod", []string{"api.good.com"}, policy.Guarded)
	if err := e.StopEnv("prod", true); err != nil {
		t.Fatal(err)
	}
	res, err := e.Plan(context.Background(), PlanRequest{Service: "svc", Env: "prod", Steps: []PlanStep{{Tool: "call",
		Call: &CallRequest{Code: "c", Service: "svc", Env: "prod", Method: "POST", URL: "https://api.good.com/x"}}}})
	if err != nil || res.Decision != "deny" || len(e.Pendings()) != 0 {
		t.Fatalf("plan in a stopped env must be refused without a card: %+v %v pendings=%v", res, err, e.Pendings())
	}
	if err := e.AgentSetSecret("svc", "prod", "NEW_ONE", "", 32); err == nil {
		t.Fatal("agent secret_set into a stopped env must be refused")
	}
}
