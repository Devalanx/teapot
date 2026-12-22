# Shared Gate Implementation Plan (Phase 1, plan 1 of 5)

> **For agentic workers:** Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan.

**Goal:** Pull the protocol-independent gate (setup wait, policy + approval, missing-secret wait, capture + masking) out of `Engine.SSHExec` into reusable helpers, with SSH behaviour unchanged, so SQL, WinRM and add-ons reuse one gate.

**Architecture:** A new `internal/engine/gate.go` holds `gateCall` (what a connector tells the gate about one call), `gateStop` (why the gate refused to run it) and five helpers. `SSHExec` keeps its SSH-specific parts (target resolution, credential loading, sudo/cwd wrapping, binary output, paging) and calls the helpers for everything else. The existing `ssh_test.go` suite is the safety net and must pass unchanged. Task 0 first makes the module build on Windows, because today it doesn't.

**Tech Stack:** Go 1.25+, `golang.org/x/sys/windows` (already an indirect dependency).

**Spec:** `.decibel/specs/2026-12-22-connectors-design.md`, Phase 1 §1.

**Deliberate deviation from the spec:** the `Connector` interface is **not** introduced here. It lands in plan 3 (SQL), when a second real implementer exists to prove its shape. This plan builds the pipeline the interface will sit on.

**Follow-on plans (separate documents):** 2 SSH tunnels/`Dialer` · 3 SQL + `Connector` interface · 4 WinRM · 5 HTTP auth modes + GraphQL (independent of 1–4).

---

## Acceptance criteria covered

Every test carries its AC number(s) in a comment.

| AC | Test |
|---|---|
| AC-1 | Task 0 Step 6 and Task 7 (`go build ./... && go test ./...` on Windows) |
| AC-2 | `TestLockBlocksOtherProcess` (two real processes) |
| AC-3 | `TestGateApprove` (locked), existing `TestSSHLockedAndNotTarget` |
| AC-4 | `TestSSHDisabledEnvRefused` (new, Task 6) |
| AC-5, AC-7, AC-8, AC-9 | `TestGateDecision` |
| AC-6, AC-10, AC-11 | `TestGateApprove` |
| AC-12, AC-13 | `TestGateSecrets` (incl. decline expiring after 30 min) |
| AC-14, AC-15, AC-16 | `TestGateOutputCapturesThenMasks`; AC-16's new reserved names (`WINRM_*`, `DB_*`) are added with plans 3–4 |
| AC-17 | existing `TestSSHPagingCwdAndFiles` |
| AC-18 | Task 6 Steps 1 and 5 (SSH suite before/after) |

## File structure

| File | Responsibility |
|---|---|
| Create `internal/flock/flock_unix.go` | `Lock(path)`: exclusive advisory lock with `flock` (non-Windows). |
| Create `internal/flock/flock_windows.go` | Same via `LockFileEx`. |
| Create `internal/flock/flock_test.go` | Lock/unlock/relock test, both platforms. |
| Modify `internal/vault/persist.go:37-48` | `FilePersister.Lock` uses `flock.Lock`. |
| Modify `internal/store/file.go:169-180` | `lockFile` uses `flock.Lock`. |
| Create `internal/engine/gate.go` | `gateCall`, `gateStop`, `gateDecision`, `gateApprove`, `gateSecrets`, `gateSetup`, `gateOutput`. |
| Create `internal/engine/gate_test.go` | Unit tests for each helper. |
| Modify `internal/engine/ssh.go:138-372` | `SSHExec` calls the helpers. |

---

### Task 0: Build on Windows (cross-platform file lock)

**Files:**
- Create: `internal/flock/flock_unix.go`, `internal/flock/flock_windows.go`, `internal/flock/flock_test.go`
- Modify: `internal/vault/persist.go:1-6,37-48`, `internal/store/file.go:169-180` (+ its `syscall` import)

- [ ] **Step 1: Confirm the failure**

Run: `go build ./...`
Expected on Windows: `internal\vault\persist.go:47:58: undefined: syscall.LOCK_UN`

- [ ] **Step 2: Write the failing test**

`internal/flock/flock_test.go`:

The two-process test re-runs the test binary as a helper that tries to take the
same lock; it must not get it until the parent releases.

```go
package flock

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// AC-2: a second process blocks until the first releases.
func TestLockBlocksOtherProcess(t *testing.T) {
	if p := os.Getenv("FLOCK_HELPER"); p != "" {
		unlock, err := Lock(p)
		if err != nil {
			os.Exit(2)
		}
		os.Stdout.WriteString("locked\n")
		unlock()
		os.Exit(0)
	}
	p := filepath.Join(t.TempDir(), "x.lock")
	unlock, err := Lock(p)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockBlocksOtherProcess$")
	cmd.Env = append(os.Environ(), "FLOCK_HELPER="+p)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	got := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "locked" {
				close(got)
				return
			}
		}
	}()
	select {
	case <-got:
		t.Fatal("helper took the lock while this process held it")
	case <-time.After(700 * time.Millisecond):
	}
	unlock()
	select {
	case <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("helper never got the lock after release")
	}
	_ = cmd.Wait()
}

func TestLockUnlockRelock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.lock")
	unlock, err := Lock(p)
	if err != nil {
		t.Fatalf("lock: %v", err)
	}
	unlock()
	unlock2, err := Lock(p) // released: can be taken again
	if err != nil {
		t.Fatalf("relock: %v", err)
	}
	unlock2()
}
```

- [ ] **Step 3: Run it to make sure it fails**

Run: `go test ./internal/flock/`
Expected: FAIL, `undefined: Lock`

- [ ] **Step 4: Implement both platforms**

`internal/flock/flock_unix.go`:

```go
//go:build !windows

// Package flock takes an exclusive cross-process advisory lock on a file.
package flock

import (
	"os"
	"syscall"
)

// Lock blocks until it holds an exclusive lock on path (created 0600 if missing)
// and returns the function that releases it.
func Lock(path string) (func(), error) {
	lf, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		lf.Close()
		return nil, err
	}
	return func() { _ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN); lf.Close() }, nil
}
```

`internal/flock/flock_windows.go`:

```go
//go:build windows

// Package flock takes an exclusive cross-process advisory lock on a file.
package flock

import (
	"os"

	"golang.org/x/sys/windows"
)

// Lock blocks until it holds an exclusive lock on path (created if missing) and
// returns the function that releases it.
func Lock(path string) (func(), error) {
	lf, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	h := windows.Handle(lf.Fd())
	ol := new(windows.Overlapped)
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, ol); err != nil {
		lf.Close()
		return nil, err
	}
	return func() { _ = windows.UnlockFileEx(h, 0, 1, 0, ol); lf.Close() }, nil
}
```

Make `golang.org/x/sys` a direct dependency:

Run: `go get golang.org/x/sys@v0.36.0`

- [ ] **Step 5: Use it in the vault and the store**

`internal/vault/persist.go`: replace the `syscall` import with `"github.com/elitesoft/teapot/internal/flock"` and the `Lock` method with:

```go
// Lock takes an exclusive cross-process lock for a read-modify-write.
func (f FilePersister) Lock() (func(), error) { return flock.Lock(f.Path + ".lock") }
```

`internal/store/file.go`: drop the `syscall` import, add `"github.com/elitesoft/teapot/internal/flock"`, and replace `lockFile` with:

```go
// lockFile takes an exclusive advisory lock on path.
func lockFile(path string) (func(), error) { return flock.Lock(path) }
```

- [ ] **Step 6: Run the whole suite**

Run: `go build ./... && go test ./...`
Expected: every package `ok`. Note any test that fails only on Windows (path separators, file modes) and fix it in this task before moving on. This is the baseline every later task relies on.

- [ ] **Step 7: Commit**

```bash
git add internal/flock internal/vault/persist.go internal/store/file.go go.mod go.sum
git commit -m "Build on Windows: cross-platform file lock"
```

---

### Task 1: `gateDecision`: policy plus the secret and credential overrides

**Files:**
- Create: `internal/engine/gate.go`, `internal/engine/gate_test.go`

- [ ] **Step 1: Write the failing test**

`internal/engine/gate_test.go`:

```go
package engine

import (
	"testing"

	"github.com/elitesoft/teapot/internal/policy"
)

func TestGateDecision(t *testing.T) {
	cases := []struct {
		name string
		g    gateCall
		want policy.Decision
	}{
		{"open read runs", gateCall{Access: policy.Open, Effect: policy.Read}, policy.Allow},
		{"guarded write asks", gateCall{Access: policy.Guarded, Effect: policy.Write}, policy.AskHuman},
		{"locked denies", gateCall{Access: policy.Locked, Effect: policy.Read}, policy.Deny},
		{"secret ref asks below full", gateCall{Access: policy.Open, Effect: policy.Read, Refs: []string{"X"}}, policy.AskHuman},
		{"teapot-placed secret runs at full", gateCall{Access: policy.Full, Effect: policy.Write, Refs: []string{"SUDO_PASSWORD"}}, policy.Allow},
		{"agent-placed secret asks even at full", gateCall{Access: policy.Full, Effect: policy.Read, Refs: []string{"X"}, AgentRefs: []string{"X"}}, policy.AskHuman},
		{"credential read asks below full", gateCall{Access: policy.Open, Effect: policy.Read, TouchesCreds: true}, policy.AskHuman},
		{"credential read runs at full", gateCall{Access: policy.Full, Effect: policy.Read, TouchesCreds: true}, policy.Allow},
		{"alwaysAsk asks below full", gateCall{Access: policy.Open, Effect: policy.Read, AlwaysAsk: true}, policy.AskHuman},
		{"forceAsk asks at full", gateCall{Access: policy.Full, Effect: policy.Read, ForceAsk: true}, policy.AskHuman},
		{"overrides never loosen deny", gateCall{Access: policy.Locked, Effect: policy.Read, Refs: []string{"X"}}, policy.Deny},
	}
	for _, c := range cases {
		if got := gateDecision(c.g); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
```

- [ ] **Step 2: Run it to make sure it fails**

Run: `go test ./internal/engine/ -run TestGateDecision`
Expected: FAIL, `undefined: gateCall`

- [ ] **Step 3: Implement**

`internal/engine/gate.go`:

```go
package engine

import (
	"github.com/elitesoft/teapot/internal/policy"
)

// gateCall is what a connector tells the shared gate about one agent call,
// whatever its protocol. The gate decides, waits for the human and audits; the
// connector only executes.
type gateCall struct {
	Kind    string // "ssh" | "winrm" | "sql" | …: method/URL scheme in approvals
	Service string
	Env     string
	Code    string // masked exact-request key: approvals and activity
	Target  string // user@addr or host, shown to the human
	What    string // noun for agent messages: "command", "query"
	Access  policy.Access
	Effect  policy.Effect
	// Refs are all secrets the call resolves; AgentRefs is the subset the AGENT
	// placed (the remote can echo those back transformed, so they always ask).
	Refs, AgentRefs []string
	TouchesCreds    bool // names credential material: asks below Full
	AlwaysAsk       bool // never auto-run below Full
	ForceAsk        bool // never auto-run, not even at Full
}

// gateStop is why the gate did not run a call: the decision reported to the agent
// (deny | ask | setup), its message, and the pending approval id for "ask".
type gateStop struct {
	Decision  string
	Message   string
	PendingID int64
}

// gateDecision is policy.Decide plus the overrides every connector shares. A call
// carrying any secret, naming credential material, or marked AlwaysAsk is never
// auto-run below Full: once a secret reaches the remote it can be transformed and
// printed in ways masking can't catch. Agent-placed secrets and ForceAsk ask even
// at Full. Overrides only ever tighten: Deny stays Deny.
func gateDecision(g gateCall) policy.Decision {
	d := policy.Decide(g.Access, g.Effect)
	if (len(g.Refs) > 0 || g.AlwaysAsk || g.TouchesCreds) && d == policy.Allow && g.Access != policy.Full {
		d = policy.AskHuman
	}
	if (len(g.AgentRefs) > 0 || g.ForceAsk) && d == policy.Allow {
		d = policy.AskHuman
	}
	return d
}
```

- [ ] **Step 4: Run it to make sure it passes**

Run: `go test ./internal/engine/ -run TestGateDecision`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/engine/gate.go internal/engine/gate_test.go
git commit -m "engine: shared gate decision with secret/credential overrides"
```

---

### Task 2: `gateApprove`: deny, or hold for the human and wait

**Files:**
- Modify: `internal/engine/gate.go`, `internal/engine/gate_test.go`

- [ ] **Step 1: Write the failing test**

Append to `internal/engine/gate_test.go` (add `"context"` and `"strings"` to its imports):

```go
func TestGateApprove(t *testing.T) {
	ctx := context.Background()
	base := gateCall{Kind: "ssh", Service: "web", Env: "prod", Code: "ssh: rm -rf /tmp/x", Target: "deploy@10.0.0.5:22", What: "command"}

	e := newEngine(t)
	g := base
	g.Access, g.Effect = policy.Locked, policy.Read
	if s := e.gateApprove(ctx, g); s == nil || s.Decision != "deny" || !strings.Contains(s.Message, "forbids this command") {
		t.Fatalf("locked: got %+v", s)
	}

	g.Access, g.Effect = policy.Open, policy.Read
	if s := e.gateApprove(ctx, g); s != nil {
		t.Fatalf("open read should run, got %+v", s)
	}

	// Ask with no wait configured: held as a pending approval, agent told "ask".
	g.Access, g.Effect = policy.Guarded, policy.Write
	s := e.gateApprove(ctx, g)
	if s == nil || s.Decision != "ask" || s.PendingID == 0 {
		t.Fatalf("guarded write: got %+v", s)
	}
	p := e.Pendings()
	if len(p) != 1 || p[0].Method != "SSH" || p[0].URL != "ssh://deploy@10.0.0.5:22" || p[0].Host != base.Target {
		t.Fatalf("pending: %+v", p)
	}

	// The human approves once: the same call now runs, then asks again.
	if !e.Approve(s.PendingID, "once", 0) {
		t.Fatal("approve failed")
	}
	if s := e.gateApprove(ctx, g); s != nil {
		t.Fatalf("approved call should run, got %+v", s)
	}
	if s := e.gateApprove(ctx, g); s == nil || s.Decision != "ask" {
		t.Fatalf("once grant must be consumed, got %+v", s)
	}
}
```

- [ ] **Step 2: Run it to make sure it fails**

Run: `go test ./internal/engine/ -run TestGateApprove`
Expected: FAIL, `e.gateApprove undefined`

- [ ] **Step 3: Implement**

Append to `internal/engine/gate.go` (add `"context"` and `"strings"` to its imports):

```go
// gateApprove applies gateDecision. Deny stops the call; Ask uses a standing grant
// if there is one, else holds the call for the human and waits (Config.Wait).
// nil means: run it.
func (e *Engine) gateApprove(ctx context.Context, g gateCall) *gateStop {
	switch gateDecision(g) {
	case policy.Deny:
		return &gateStop{Decision: "deny", Message: "the environment's access level forbids this " + g.What}
	case policy.AskHuman:
		if e.consumeApproval(g.Service, g.Env, g.Code) {
			return nil
		}
		cr := CallRequest{Code: g.Code, Service: g.Service, Env: g.Env, Method: strings.ToUpper(g.Kind), URL: g.Kind + "://" + g.Target}
		pid := e.recordPending(cr, g.Target, g.Code) // the code IS the exact request
		approved, denied := e.waitApproval(ctx, g.Service, g.Env, g.Code, pid)
		if denied {
			return &gateStop{Decision: "deny", Message: "the user denied this " + g.What}
		}
		if !approved {
			return &gateStop{Decision: "ask", PendingID: pid,
				Message: "the user didn't approve this " + g.What + " in time — tell them; retry the same " + g.What + " to ask again"}
		}
	}
	return nil
}
```

- [ ] **Step 4: Run it to make sure it passes**

Run: `go test ./internal/engine/ -run TestGateApprove`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/engine/gate.go internal/engine/gate_test.go
git commit -m "engine: shared gate approval step"
```

---

### Task 3: `gateSecrets`: wait for missing secrets

**Files:**
- Modify: `internal/engine/gate.go`, `internal/engine/gate_test.go`

- [ ] **Step 1: Write the failing test**

Append to `internal/engine/gate_test.go`:

```go
func TestGateSecrets(t *testing.T) {
	ctx := context.Background()
	g := gateCall{Service: "web", Env: "prod", Code: "ssh: x"}

	e := newEngine(t)
	if s := e.gateSecrets(ctx, g, func() []string { return nil }); s != nil {
		t.Fatalf("nothing missing should pass, got %+v", s)
	}

	// Missing with no wait: the human is asked (a need is recorded), the agent is told.
	s := e.gateSecrets(ctx, g, func() []string { return []string{"DB_PASS"} })
	if s == nil || s.Decision != "deny" || !strings.Contains(s.Message, "DB_PASS") || !strings.Contains(s.Message, "retry after") {
		t.Fatalf("missing: got %+v", s)
	}
	if n := e.Needs(); len(n) != 1 || n[0].Kind != "secret" || n[0].Secret != "DB_PASS" || n[0].Code != g.Code {
		t.Fatalf("needs: %+v", n)
	}

	// The user declines: an immediate refusal telling the agent not to push.
	e.DeclineNeed(Need{Kind: "secret", Service: "web", Env: "prod", Secret: "DB_PASS"})
	s = e.gateSecrets(ctx, g, func() []string { return []string{"DB_PASS"} })
	if s == nil || s.Decision != "deny" || !strings.Contains(s.Message, "declined") {
		t.Fatalf("declined: got %+v", s)
	}
}
```

- [ ] **Step 2: Run it to make sure it fails**

Run: `go test ./internal/engine/ -run TestGateSecrets`
Expected: FAIL, `e.gateSecrets undefined`

- [ ] **Step 3: Implement**

Append to `internal/engine/gate.go` (add `"fmt"` to its imports):

```go
// gateSecrets makes sure every secret the call needs is set. missing lists the
// ones that aren't (it is re-polled while waiting). Each opens the Teapot window
// for the human; a decline ends the wait at once.
func (e *Engine) gateSecrets(ctx context.Context, g gateCall, missing func() []string) *gateStop {
	miss := missing()
	if len(miss) == 0 {
		return nil
	}
	asked := make([]Need, 0, len(miss))
	for _, m := range miss {
		asked = append(asked, Need{Kind: "secret", Service: g.Service, Env: g.Env, Secret: m, Code: g.Code})
	}
	declined := func() string {
		for _, n := range asked {
			if e.Declined(n) {
				return n.Secret
			}
		}
		return ""
	}
	refuse := func(d string) *gateStop {
		return &gateStop{Decision: "deny", Message: declinedMsg(d + " for " + g.Service + "/" + g.Env)}
	}
	if d := declined(); d != "" {
		return refuse(d)
	}
	for _, n := range asked {
		e.recordNeed(n)
	}
	ok := e.waitFor(ctx, func() bool { return declined() != "" || len(missing()) == 0 })
	if d := declined(); d != "" {
		return refuse(d)
	}
	if !ok {
		return &gateStop{Decision: "deny",
			Message: fmt.Sprintf("secret(s) %v not set for %s/%s — the user was asked to enter them in Teapot; retry after they do", miss, g.Service, g.Env)}
	}
	return nil
}
```

- [ ] **Step 4: Run it to make sure it passes**

Run: `go test ./internal/engine/ -run TestGateSecrets`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/engine/gate.go internal/engine/gate_test.go
git commit -m "engine: shared gate missing-secret step"
```

---

### Task 4: `gateSetup`: wait for the human to set up an unknown target

**Files:**
- Modify: `internal/engine/gate.go`, `internal/engine/gate_test.go`

- [ ] **Step 1: Write the failing test**

Append to `internal/engine/gate_test.go`:

```go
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
```

- [ ] **Step 2: Run it to make sure it fails**

Run: `go test ./internal/engine/ -run TestGateSetup`
Expected: FAIL, `e.gateSetup undefined`

- [ ] **Step 3: Implement**

Append to `internal/engine/gate.go`:

```go
// gateSetup opens the setup form for need and waits until ready reports the target
// fully configured. label names the target in a refusal ("server root@host");
// notReady is the agent's message when the human hasn't finished in time. An
// answered need is dismissed; a timed-out one stays so the user can finish it.
func (e *Engine) gateSetup(ctx context.Context, need Need, label string, ready func() bool, notReady string) *gateStop {
	if e.Declined(need) {
		return &gateStop{Decision: "deny", Message: declinedMsg(label)}
	}
	e.recordNeed(need)
	if !e.waitFor(ctx, func() bool { return e.Declined(need) || ready() }) {
		return &gateStop{Decision: "setup", Message: notReady}
	}
	if e.Declined(need) {
		return &gateStop{Decision: "deny", Message: declinedMsg(label)}
	}
	e.DismissNeed(need)
	return nil
}
```

- [ ] **Step 4: Run it to make sure it passes**

Run: `go test ./internal/engine/ -run TestGateSetup`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/engine/gate.go internal/engine/gate_test.go
git commit -m "engine: shared gate setup-wait step"
```

---

### Task 5: `gateOutput`: capture, then mask

**Files:**
- Modify: `internal/engine/gate.go`, `internal/engine/gate_test.go`

- [ ] **Step 1: Write the failing test**

Append to `internal/engine/gate_test.go`:

```go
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
			t.Fatalf("leaked %q: stdout=%q stderr=%q", leak, o.Stdout, o.Stderr)
		}
	}
	if len(o.Captured) != 2 || o.Captured[0] != "NEW_TOKEN" || !strings.HasPrefix(o.Captured[1], "CAPTURED_") {
		t.Fatalf("captured: %v", o.Captured)
	}
	if v, ok := e.vault.Get("web", "prod", "NEW_TOKEN"); !ok || v != "abc123secretvalue" {
		t.Fatalf("NEW_TOKEN stored as %q (%v)", v, ok)
	}

	// A capture never overwrites an existing secret: reported, not stored.
	o = e.gateOutput("web", "prod", caps, []byte("token=other"), nil)
	if len(o.Errs) != 1 || !strings.Contains(o.Errs[0], "already exists") {
		t.Fatalf("errs: %v", o.Errs)
	}
}
```

- [ ] **Step 2: Run it to make sure it fails**

Run: `go test ./internal/engine/ -run TestGateOutput`
Expected: FAIL, `e.gateOutput undefined`

- [ ] **Step 3: Implement**

Append to `internal/engine/gate.go`:

```go
// gateOut is a call's output after the gate: masked text, the secret names stored
// from it, and capture errors for the agent's message.
type gateOut struct {
	Stdout, Stderr string
	Captured       []string
	Errs           []string
}

// gateOutput stores requested captures and any PEM private keys from the raw
// output BEFORE masking — stored values register with the redactor, so the text
// returned here already has them masked.
func (e *Engine) gateOutput(service, env string, caps []compiledCapture, stdout, stderr []byte) gateOut {
	var o gateOut
	for _, c := range caps {
		m := c.re.FindStringSubmatch(string(stdout))
		if m == nil {
			continue
		}
		val := m[0]
		if len(m) > 1 {
			val = m[1]
		}
		if err := e.storeCaptured(service, env, c.name, val); err != nil {
			o.Errs = append(o.Errs, err.Error())
			continue
		}
		o.Captured = append(o.Captured, c.name)
	}
	for _, blob := range [][]byte{stdout, stderr} {
		for _, pk := range privateKeyPEM.FindAllString(string(blob), -1) {
			if name, err := e.storeAuto(service, env, pk); err == nil {
				o.Captured = append(o.Captured, name)
			}
		}
	}
	o.Stdout = e.red.Mask(string(stdout))
	o.Stderr = e.red.Mask(string(stderr))
	return o
}
```

- [ ] **Step 4: Run it to make sure it passes**

Run: `go test ./internal/engine/ -run TestGateOutput`
Expected: PASS. If the PEM body is not masked, check that `vault.Set` registers values with the redactor (it does for `SetSecret`; `storeAuto` uses `vault.Set` too).

- [ ] **Step 5: Commit**

```bash
git add internal/engine/gate.go internal/engine/gate_test.go
git commit -m "engine: shared gate capture-and-mask step"
```

---

### Task 6: Rebuild `SSHExec` on the gate

**Files:**
- Modify: `internal/engine/ssh.go:180-202` (setup), `:209-288` (policy, approval, secrets), `:333-358` (capture + mask)

- [ ] **Step 1: Record the baseline**

Run: `go test ./internal/engine/ -run 'SSH|Sudo|Approval|Capture|Private|Full' -count=1 -v 2>&1 | Select-String -Pattern '^(--- |ok|FAIL)'`
Expected: all `--- PASS`. Save the list; it must be identical after this task.

- [ ] **Step 2: Replace the setup block (`ssh.go:180-202`)**

Replace from `need := Need{Kind: "ssh", …` through `env, _ = e.store.GetEnv(r.Service, r.Env)` (keep the `host` computation above it) with:

```go
		need := Need{Kind: "ssh", Service: r.Service, Env: r.Env, Host: host, Code: e.sshCode(r)}
		ready := func() bool {
			nr, ok := e.sshReady(orig)
			if ok {
				r.Service, r.Env = nr.Service, nr.Env
			}
			return ok
		}
		if s := e.gateSetup(ctx, need, "server "+host, ready, fmt.Sprintf(
			"%s/%s is not set up yet. Teapot opened its window for the user to add this server (host, user, key or password). "+
				"Tell the user, and call again with the same arguments once they've saved it.", r.Service, r.Env)); s != nil {
			return e.sshLog(r, "", &SSHResult{Decision: s.Decision, Message: s.Message}), nil
		}
		env, _ = e.store.GetEnv(r.Service, r.Env)
```

- [ ] **Step 3: Replace policy, approval and secrets (`ssh.go:209-288`)**

Replace from the `// Policy.` comment through the closing `}` of the `if len(missing) > 0 {` block with:

```go
	// Policy, approval and secrets: the shared gate (gate.go). Sudo's password line
	// is Teapot's (Refs only); secrets the agent put in stdin are AgentRefs.
	sudoLine := ""
	if r.Sudo { // password line first; -k makes sudo always read it (no cached timestamp)
		sudoLine = "{{secret." + e.sudoSecretName(r.Service, r.Env) + "}}\n"
	}
	refs := refNames(sudoLine)
	var stdinRefs []string
	if !r.rawStdin {
		stdinRefs = refNames(r.Stdin)
		refs = append(refs, stdinRefs...)
	}
	effect := policy.ClassifyCommand(r.Command, env.SSH.ReadOnly)
	if r.effect != nil {
		effect = *r.effect
	}
	g := gateCall{
		Kind: "ssh", Service: r.Service, Env: r.Env, Code: e.sshCode(r), Target: target, What: "command",
		Access: env.Access, Effect: effect, Refs: refs, AgentRefs: stdinRefs,
		TouchesCreds: policy.TouchesCredentials(r.Command), AlwaysAsk: r.alwaysAsk, ForceAsk: r.forceAsk,
	}
	stop := func(s *gateStop) *SSHResult {
		return e.sshLog(r, target, &SSHResult{Decision: s.Decision, Target: target, PendingID: s.PendingID, Message: s.Message})
	}
	if s := e.gateApprove(ctx, g); s != nil {
		return stop(s), nil
	}
	if s := e.gateSecrets(ctx, g, func() []string { return e.sshMissing(r.Service, r.Env, refs) }); s != nil {
		return stop(s), nil
	}
```

- [ ] **Step 4: Replace capture + mask (`ssh.go:333-364`)**

Replace from `// Capture BEFORE masking:` through `res.Stderr, res.StderrHandle = e.page(…)` with:

```go
	exit := out.ExitCode
	res := &SSHResult{Decision: "allow", Target: target, ExitCode: &exit, Truncated: out.Truncated, Untrusted: true}
	o := e.gateOutput(r.Service, r.Env, caps, out.Stdout, out.Stderr)
	for _, m := range o.Errs {
		res.Message = joinMsg(res.Message, m)
	}
	res.Captured = o.Captured
	stdout := o.Stdout
	if r.binaryOut && !utf8.ValidString(stdout) {
		stdout, res.Encoding = base64.StdEncoding.EncodeToString([]byte(stdout)), "base64"
	}
	res.Stdout, res.StdoutHandle = e.page(stdout)
	res.Stderr, res.StderrHandle = e.page(o.Stderr)
```

Leave the two `res.Message = joinMsg(…)` lines after it (paging hint, captured names) as they are.

- [ ] **Step 5: Build and run the SSH suite**

Run: `go vet ./internal/engine/ && go test ./internal/engine/ -count=1`
Expected: `ok`. Compare with the Step 1 list: same tests, all PASS. Any difference in a message string means the refactor changed behaviour. Fix the helper, not the test.

- [ ] **Step 6: Commit**

```bash
git add internal/engine/ssh.go
git commit -m "engine: run SSHExec through the shared gate"
```

---

### Task 7: Full verification

- [ ] **Step 1: The whole suite, with the race detector where it's available**

Run: `go test ./... -count=1`
Then, where cgo/`gcc` is available (the race detector needs it on Windows): `go test -race ./...`
Expected: every package `ok`.

- [ ] **Step 2: Fuzz smoke for the classifier the gate depends on**

Run: `go test ./internal/policy/ -run XXX -fuzz . -fuzztime 20s` (only if `policy` already has a fuzz target; otherwise skip)
Expected: no new failures.

- [ ] **Step 3: Check the size of the change**

Run: `git diff --stat main...HEAD`
Expected: `ssh.go` shrinks; `gate.go` ~150 lines; no files outside this plan's table.
