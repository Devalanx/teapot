package engine

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/redact"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/vault"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func idleEngine(t *testing.T) (*Engine, *fakeClock, *[]Need) {
	t.Helper()
	red := redact.New()
	v, err := vault.Open(&vault.MemPersister{}, "pw", red)
	if err != nil {
		t.Fatal(err)
	}
	clk := &fakeClock{t: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)}
	var mu sync.Mutex
	needs := &[]Need{}
	e := New(Config{Store: store.NewMemory(), Vault: v, Redactor: red, Executor: httpexec.New(), Now: clk.Now,
		OnNeed: func(n Need) { mu.Lock(); *needs = append(*needs, n); mu.Unlock() }})
	e.SetIdleLock(12 * time.Hour)
	return e, clk, needs
}

func TestIdleLockLocksAndAgentGetsLockedNeed(t *testing.T) {
	e, clk, needs := idleEngine(t)
	if err := e.SetSecret("jira", "prod", "API_TOKEN", "tok-123456789"); err != nil {
		t.Fatal(err)
	}
	clk.Add(11 * time.Hour)
	if e.CheckIdle() {
		t.Fatal("locked before the idle time")
	}
	e.Touch() // a console action postpones it
	clk.Add(11 * time.Hour)
	if e.CheckIdle() {
		t.Fatal("locked although the human was active 11h ago")
	}
	clk.Add(time.Hour)
	if !e.CheckIdle() || !e.Locked() {
		t.Fatal("not locked after 12h idle")
	}
	if _, ok := e.RevealSecret("jira", "prod", "API_TOKEN"); ok {
		t.Fatal("a locked vault still hands out a secret")
	}
	if err := e.SetSecret("jira", "prod", "OTHER", "x-123456789012"); err == nil {
		t.Fatal("a locked vault accepted a write")
	}

	end, msg := e.AgentBegin(context.Background())
	end()
	if msg != LockedMsg {
		t.Fatalf("agent call on a locked vault: msg %q", msg)
	}
	if got := e.Needs(); len(got) != 1 || got[0].Kind != NeedUnlock {
		t.Fatalf("needs = %+v, want one unlock need", got)
	}
	if len(*needs) != 1 || (*needs)[0].Kind != NeedUnlock {
		t.Fatalf("OnNeed = %+v, want the window opened for unlock", *needs)
	}

	if err := e.Unlock("wrong"); err == nil || !e.Locked() {
		t.Fatal("wrong passphrase unlocked")
	}
	if err := e.Unlock("pw"); err != nil || e.Locked() {
		t.Fatalf("unlock: %v", err)
	}
	if v, ok := e.RevealSecret("jira", "prod", "API_TOKEN"); !ok || v != "tok-123456789" {
		t.Fatal("secret not back after unlock")
	}
	if len(e.Needs()) != 0 {
		t.Fatal("unlock need still pending after unlock")
	}
	end, msg = e.AgentBegin(context.Background())
	end()
	if msg != "" {
		t.Fatalf("agent call after unlock: %q", msg)
	}
}

// A call that is running when the idle time passes finishes; the lock comes after.
func TestIdleLockWaitsForInFlight(t *testing.T) {
	e, clk, _ := idleEngine(t)
	end, msg := e.AgentBegin(context.Background())
	if msg != "" {
		t.Fatal(msg)
	}
	clk.Add(13 * time.Hour)
	if e.CheckIdle() {
		t.Fatal("locked under a running call")
	}
	end()
	if e.CheckIdle() {
		t.Fatal("locked right after the call finished (it counts as activity)")
	}
	clk.Add(12 * time.Hour)
	if !e.CheckIdle() {
		t.Fatal("not locked 12h after the last call")
	}
}

func TestIdleLockDisabled(t *testing.T) {
	e, clk, _ := idleEngine(t)
	e.SetIdleLock(0)
	clk.Add(1000 * time.Hour)
	if e.CheckIdle() {
		t.Fatal("locked with the idle lock off")
	}
}

// A locked agent call waits (up to Wait) and runs once the human unlocks.
func TestAgentBeginWaitsForUnlock(t *testing.T) {
	e, _, _ := idleEngine(t)
	e.wait = 5 * time.Second
	e.Lock()
	go func() {
		for len(e.Needs()) == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		_ = e.Unlock("pw")
	}()
	end, msg := e.AgentBegin(context.Background())
	defer end()
	if msg != "" {
		t.Fatalf("call didn't resume after unlock: %q", msg)
	}
}
