package engine

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
)

// closedAddr is a 127.0.0.1 port nothing listens on.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// waitClosed fails if any server still has an open client connection.
func waitClosed(t *testing.T, srvs ...*sshtest.Server) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		n := 0
		for _, s := range srvs {
			n += s.Open()
		}
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d connections left open", n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// tunnelEngine: bastion/ops (A, ask) → inner/ops (B, guarded) → app/deploy (T, open).
func tunnelEngine(t *testing.T) (e *Engine, a, b, tgt *sshtest.Server) {
	t.Helper()
	e = newEngine(t)
	a, b, tgt = sshtest.New(t, "a-pw", nil), sshtest.New(t, "b-pw", nil), sshtest.New(t, "t-pw", nil)
	for _, err := range []error{
		setupHop(t, e, a, "bastion", "ops", "a-pw", "ask", nil),
		setupHop(t, e, b, "inner", "ops", "b-pw", "guarded", ref("bastion", "ops")),
		setupHop(t, e, tgt, "app", "deploy", "t-pw", "open", ref("inner", "ops")),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return e, a, b, tgt
}

func runApp(t *testing.T, e *Engine) *SSHResult {
	t.Helper()
	res, err := e.SSHExec(context.Background(), SSHRequest{Service: "app", Env: "deploy", Command: "uptime"})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// AC-19, AC-23b: the call is carried through both hops, and only the target's
// access level (open) decides: the ask-level jump host asks nothing.
func TestSSHThroughTwoHops(t *testing.T) {
	e, a, b, tgt := tunnelEngine(t)
	res := runApp(t, e)
	if res.Decision != "allow" || res.Stdout != "ran: uptime\n" {
		t.Fatalf("got %+v", res)
	}
	if fa, fb := a.Forwarded(), b.Forwarded(); len(fa) != 1 || fa[0] != b.Addr || len(fb) != 1 || fb[0] != tgt.Addr {
		t.Fatalf("A forwarded %v, B forwarded %v", fa, fb)
	}
	if p := e.Pendings(); len(p) != 0 {
		t.Fatalf("a jump host's access level asked for approval: %+v", p)
	}
	waitClosed(t, a, b, tgt)
}

// AC-20: a changed key on a hop fails with "host key … CHANGED" and the target
// never gets a credential.
func TestSSHThroughChangedHopKey(t *testing.T) {
	e, a, b, tgt := tunnelEngine(t)
	if err := e.SetSSH("inner", "ops", b.Addr, "ops", a.HostKey); err != nil { // pin the wrong key on B
		t.Fatal(err)
	}
	res := runApp(t, e)
	if !strings.Contains(res.Message, "host key") || !strings.Contains(res.Message, "CHANGED") || !strings.Contains(res.Message, "inner/ops") {
		t.Fatalf("message %q", res.Message)
	}
	if res.ExitCode != nil {
		t.Fatal("the command must not have run")
	}
	if n := b.AuthAttempts() + tgt.AuthAttempts(); n != 0 {
		t.Fatalf("%d credential attempts after the changed key, want 0", n)
	}
}

// AC-23: a locked or disabled jump host refuses the call; nothing is dialed.
func TestSSHThroughLockedOrDisabledHop(t *testing.T) {
	e, a, _, _ := tunnelEngine(t)
	e.SetAccess("bastion", "ops", policy.Locked)
	if res := runApp(t, e); res.Decision != "deny" || !strings.Contains(res.Message, "jump host bastion/ops is locked") {
		t.Fatalf("locked: %+v", res)
	}
	e.SetAccess("bastion", "ops", policy.Ask)
	e.SetEnvEnabled("inner", "ops", false)
	if res := runApp(t, e); res.Decision != "deny" || !strings.Contains(res.Message, "jump host inner/ops is disabled") {
		t.Fatalf("disabled: %+v", res)
	}
	if n := a.AuthAttempts(); n != 0 {
		t.Fatalf("bastion was dialed %d times", n)
	}
}

// AC-23a: a hop's missing credential opens a secret need for THAT hop; the call
// is refused naming it, and the target gets nothing.
func TestSSHThroughHopMissingSecret(t *testing.T) {
	e, _, _, tgt := tunnelEngine(t)
	e.vault.Delete("inner", "ops", SSHPasswordName)
	res := runApp(t, e)
	if res.Decision != "deny" || !strings.Contains(res.Message, SSHPasswordName) || !strings.Contains(res.Message, "inner/ops") {
		t.Fatalf("got %+v", res)
	}
	found := false
	for _, n := range e.Needs() {
		if n.Kind == "secret" && n.Service == "inner" && n.Env == "ops" {
			found = true
		}
		if n.Service == "app" {
			t.Fatalf("need recorded for the target: %+v", n)
		}
	}
	if !found {
		t.Fatalf("no secret need for inner/ops: %+v", e.Needs())
	}
	if n := tgt.AuthAttempts(); n != 0 {
		t.Fatalf("target got %d credential attempts", n)
	}
}

// AC-21 at call time: a chain that grew past 3 hops after setup is refused.
func TestSSHThroughTooLongChainAtCallTime(t *testing.T) {
	e, _, _, _ := tunnelEngine(t)
	srv := sshtest.New(t, "pw", nil)
	if err := setupHop(t, e, srv, "edge", "ops", "pw", "ask", nil); err != nil {
		t.Fatal(err)
	}
	if err := setupHop(t, e, srv, "outer", "ops", "pw", "ask", ref("edge", "ops")); err != nil {
		t.Fatal(err)
	}
	if err := setupHop(t, e, srv, "bastion", "ops", "a-pw", "ask", ref("outer", "ops")); err != nil { // app is now 4 hops out
		t.Fatal(err)
	}
	if res := runApp(t, e); res.Decision != "deny" || !strings.Contains(res.Message, "too many hops") {
		t.Fatalf("got %+v", res)
	}
}

// Failure cases "Dependency down" and "Partial failure": a hop that can't be
// reached or refuses the login, or a target a hop can't reach, is reported as
// connection failed (decision allow, logged, nothing retried), and every
// connection opened on the way is closed again.
func TestSSHThroughHopFailures(t *testing.T) {
	cases := []struct {
		name    string
		breakIt func(t *testing.T, e *Engine)
		want    string
	}{
		{"hop unreachable", func(t *testing.T, e *Engine) {
			en, _ := e.store.GetEnv("bastion", "ops")
			en.SSH.Addr = closedAddr(t)
			e.store.UpsertEnv("bastion", en)
		}, "jump host bastion/ops"},
		{"wrong hop password", func(t *testing.T, e *Engine) {
			e.SetSecret("inner", "ops", SSHPasswordName, "wrong")
		}, "jump host inner/ops"},
		{"target down", func(t *testing.T, e *Engine) {
			en, _ := e.store.GetEnv("app", "deploy")
			en.SSH.Addr = closedAddr(t)
			e.store.UpsertEnv("app", en)
		}, "could not reach"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, a, b, tgt := tunnelEngine(t)
			c.breakIt(t, e)
			res := runApp(t, e)
			if res.Decision != "allow" || !strings.HasPrefix(res.Message, "connection failed: ") || !strings.Contains(res.Message, c.want) {
				t.Fatalf("got %+v", res)
			}
			if res.ActivityID == 0 || res.ExitCode != nil {
				t.Fatalf("want a logged call that didn't run: %+v", res)
			}
			waitClosed(t, a, b, tgt)
		})
	}
}

// AC-23: a hop locked while the call waits for approval is not used.
func TestSSHHopLockedDuringApprovalWait(t *testing.T) {
	e, a, _, _ := tunnelEngine(t)
	e.SetAccess("app", "deploy", policy.Ask) // the target asks, so the call waits
	e.wait = 5 * time.Second
	go func() {
		for i := 0; i < 200; i++ {
			if p := e.Pendings(); len(p) > 0 {
				e.SetAccess("bastion", "ops", policy.Locked) // locked mid-wait…
				e.Approve(p[0].ID, "once", 0)                // …then the human approves
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	res := runApp(t, e)
	if res.Decision != "deny" || !strings.Contains(res.Message, "jump host bastion/ops is locked") {
		t.Fatalf("got %+v", res)
	}
	if n := a.AuthAttempts(); n != 0 {
		t.Fatalf("locked hop got %d logins", n)
	}
}
