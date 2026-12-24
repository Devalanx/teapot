package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/policy"
)

// AC-5, AC-7, AC-8, AC-9: policy plus the shared overrides.
func TestGateDecision(t *testing.T) {
	cases := []struct {
		name string
		g    gateCall
		want policy.Decision
	}{
		{"open read runs", gateCall{Access: policy.Open, Effect: policy.Read}, policy.Allow},
		{"guarded read runs (AC-5)", gateCall{Access: policy.Guarded, Effect: policy.Read}, policy.Allow},
		{"guarded write asks", gateCall{Access: policy.Guarded, Effect: policy.Write}, policy.AskHuman},
		{"locked denies", gateCall{Access: policy.Locked, Effect: policy.Read}, policy.Deny},
		{"secret ref asks at open (AC-7)", gateCall{Access: policy.Open, Effect: policy.Read, Refs: []string{"X"}}, policy.AskHuman},
		{"secret ref asks at guarded (AC-7)", gateCall{Access: policy.Guarded, Effect: policy.Read, Refs: []string{"X"}}, policy.AskHuman},
		{"teapot-placed secret runs at full (AC-8)", gateCall{Access: policy.Full, Effect: policy.Write, Refs: []string{"SUDO_PASSWORD"}}, policy.Allow},
		{"agent-placed secret asks even at full (AC-8)", gateCall{Access: policy.Full, Effect: policy.Read, Refs: []string{"X"}, AgentRefs: []string{"X"}}, policy.AskHuman},
		{"credential read asks below full", gateCall{Access: policy.Open, Effect: policy.Read, TouchesCreds: true}, policy.AskHuman},
		{"credential read runs at full", gateCall{Access: policy.Full, Effect: policy.Read, TouchesCreds: true}, policy.Allow},
		{"alwaysAsk asks below full", gateCall{Access: policy.Open, Effect: policy.Read, AlwaysAsk: true}, policy.AskHuman},
		{"forceAsk asks at full (AC-9)", gateCall{Access: policy.Full, Effect: policy.Read, ForceAsk: true}, policy.AskHuman},
		{"overrides never loosen deny", gateCall{Access: policy.Locked, Effect: policy.Read, Refs: []string{"X"}}, policy.Deny},
	}
	for _, c := range cases {
		if got := gateDecision(c.g); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// AC-3, AC-6, AC-10, AC-11: deny, hold for the human, one-shot grants bound to
// the exact request.
func TestGateApprove(t *testing.T) {
	ctx := context.Background()
	base := gateCall{Kind: "ssh", Service: "web", Env: "prod", Code: "ssh: rm -rf /tmp/x", Target: "deploy@10.0.0.5:22", What: "command"}

	e := newEngine(t)
	g := base
	g.Access, g.Effect = policy.Locked, policy.Read
	if s := e.gateApprove(ctx, g); s == nil || s.Decision != "deny" || !strings.Contains(s.Message, "forbids this command") {
		t.Fatalf("locked (AC-3): got %+v", s)
	}

	g.Access, g.Effect = policy.Open, policy.Read
	if s := e.gateApprove(ctx, g); s != nil {
		t.Fatalf("open read should run, got %+v", s)
	}

	// Ask with no wait configured: held as a pending approval, agent told "ask".
	g.Access, g.Effect = policy.Guarded, policy.Write
	s := e.gateApprove(ctx, g)
	if s == nil || s.Decision != "ask" || s.PendingID == 0 {
		t.Fatalf("guarded write (AC-6): got %+v", s)
	}
	p := e.Pendings()
	if len(p) != 1 || p[0].Method != "SSH" || p[0].URL != "ssh://deploy@10.0.0.5:22" || p[0].Host != base.Target {
		t.Fatalf("pending (AC-6): %+v", p)
	}
	// The same request again: the same pending entry, not a second one.
	if s2 := e.gateApprove(ctx, g); s2 == nil || s2.PendingID != s.PendingID || len(e.Pendings()) != 1 {
		t.Fatalf("duplicate ask must reuse the pending entry: %+v %+v", s2, e.Pendings())
	}

	// The human approves once: the same call now runs, then asks again (AC-10).
	if !e.Approve(s.PendingID, "once", 0) {
		t.Fatal("approve failed")
	}
	other := g
	other.Code = "ssh: rm -rf /tmp/y"
	if s := e.gateApprove(ctx, other); s == nil || s.Decision != "ask" {
		t.Fatalf("a different request must ask again (AC-11), got %+v", s)
	}
	if s := e.gateApprove(ctx, g); s != nil {
		t.Fatalf("approved call should run (AC-10), got %+v", s)
	}
	if s := e.gateApprove(ctx, g); s == nil || s.Decision != "ask" {
		t.Fatalf("once grant must be consumed (AC-10), got %+v", s)
	}
}

// AC-12, AC-13: missing secrets open the window; a decline refuses at once and
// lasts 30 minutes.
func TestGateSecrets(t *testing.T) {
	ctx := context.Background()
	g := gateCall{Service: "web", Env: "prod", Code: "ssh: x"}

	e := newEngine(t)
	clock := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	e.now = func() time.Time { return clock }
	if s := e.gateSecrets(ctx, g, func() []string { return nil }); s != nil {
		t.Fatalf("nothing missing should pass, got %+v", s)
	}

	missing := func() []string { return []string{"DB_PASS"} }
	s := e.gateSecrets(ctx, g, missing)
	if s == nil || s.Decision != "deny" || !strings.Contains(s.Message, "DB_PASS") || !strings.Contains(s.Message, "retry after") {
		t.Fatalf("missing (AC-12): got %+v", s)
	}
	if n := e.Needs(); len(n) != 1 || n[0].Kind != "secret" || n[0].Secret != "DB_PASS" || n[0].Code != g.Code {
		t.Fatalf("needs (AC-12): %+v", n)
	}

	e.DeclineNeed(Need{Kind: "secret", Service: "web", Env: "prod", Secret: "DB_PASS"})
	s = e.gateSecrets(ctx, g, missing)
	if s == nil || s.Decision != "deny" || !strings.Contains(s.Message, "declined") || len(e.Needs()) != 0 {
		t.Fatalf("declined (AC-13): got %+v, needs %+v", s, e.Needs())
	}

	clock = clock.Add(31 * time.Minute) // the decline has lapsed: ask the human again
	s = e.gateSecrets(ctx, g, missing)
	if s == nil || !strings.Contains(s.Message, "retry after") || len(e.Needs()) != 1 {
		t.Fatalf("after 30 min (AC-13): got %+v, needs %+v", s, e.Needs())
	}
}

// Setup wait: ready passes and dismisses, not ready reports setup and keeps the
// need, a decline refuses naming the target.
func TestGateSetup(t *testing.T) {
	ctx := context.Background()
	need := Need{Kind: "ssh", Service: "10.0.0.5", Env: "default", Host: "root@10.0.0.5"}

	e := newEngine(t)
	if s := e.gateSetup(ctx, need, "server root@10.0.0.5", func() bool { return true }, "not ready"); s != nil {
		t.Fatalf("ready target should pass, got %+v", s)
	}
	if len(e.Needs()) != 0 {
		t.Fatalf("an answered need must be dismissed: %+v", e.Needs())
	}

	s := e.gateSetup(ctx, need, "server root@10.0.0.5", func() bool { return false }, "not ready")
	if s == nil || s.Decision != "setup" || s.Message != "not ready" {
		t.Fatalf("not ready: got %+v", s)
	}
	if len(e.Needs()) != 1 {
		t.Fatalf("a timed-out need stays for the user to finish: %+v", e.Needs())
	}

	e.DeclineNeed(need)
	s = e.gateSetup(ctx, need, "server root@10.0.0.5", func() bool { return false }, "not ready")
	if s == nil || s.Decision != "deny" || !strings.Contains(s.Message, "server root@10.0.0.5") {
		t.Fatalf("declined: got %+v", s)
	}
}

// AC-14, AC-15, AC-16: capture before masking; nothing secret comes back.
func TestGateOutputCapturesThenMasks(t *testing.T) {
	e := newEngine(t)
	if err := e.SetSecret("web", "prod", "DB_PASS", "hunter2hunter2"); err != nil {
		t.Fatal(err)
	}
	caps, err := compileCaptures([]Capture{{Name: "NEW_TOKEN", From: `regex:token=(\S+)`}})
	if err != nil {
		t.Fatal(err)
	}
	pem := "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAB3NzaC1yc2EAAAADAQABAAABAQ\n-----END OPENSSH PRIVATE KEY-----"
	stdout := []byte("token=abc123secretvalue pw=hunter2hunter2\n" + pem)

	o := e.gateOutput("web", "prod", caps, stdout, []byte("err hunter2hunter2"))

	for _, leak := range []string{"abc123secretvalue", "hunter2hunter2", "AAAAB3NzaC1yc2EAAAADAQABAAABAQ"} {
		if strings.Contains(o.Stdout, leak) || strings.Contains(o.Stderr, leak) {
			t.Fatalf("leaked %q (AC-14): stdout=%q stderr=%q", leak, o.Stdout, o.Stderr)
		}
	}
	if !strings.Contains(o.Stderr, "[REDACTED]") {
		t.Fatalf("mask text (AC-14): %q", o.Stderr)
	}
	if len(o.Captured) != 2 || o.Captured[0] != "NEW_TOKEN" || !strings.HasPrefix(o.Captured[1], "CAPTURED_") {
		t.Fatalf("captured (AC-15): %v", o.Captured)
	}
	if v, ok := e.vault.Get("web", "prod", "NEW_TOKEN"); !ok || v != "abc123secretvalue" {
		t.Fatalf("NEW_TOKEN stored as %q (%v)", v, ok)
	}
	// The same key again reuses its name (AC-15).
	o2 := e.gateOutput("web", "prod", nil, []byte(pem), nil)
	if len(o2.Captured) != 1 || o2.Captured[0] != o.Captured[1] {
		t.Fatalf("same key must reuse its name (AC-15): %v vs %v", o2.Captured, o.Captured)
	}

	// A capture never overwrites an existing secret: reported, not stored (AC-16).
	o = e.gateOutput("web", "prod", caps, []byte("token=other"), nil)
	if len(o.Errs) != 1 || !strings.Contains(o.Errs[0], "already exists") {
		t.Fatalf("errs (AC-16): %v", o.Errs)
	}
	// Reserved credential names are refused up front (AC-16).
	if _, err := compileCaptures([]Capture{{Name: SSHPasswordName, From: "regex:x"}}); err == nil {
		t.Fatal("reserved capture name must be refused (AC-16)")
	}
}
