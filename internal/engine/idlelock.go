package engine

import (
	"context"
	"sync"
	"time"
)

// Idle lock (PLAN_PHASE6 D2): after a stretch with no human console action and no
// agent call, the engine forgets the vault key. Calls already running finish; new
// agent calls get a "vault locked" setup need until the human unlocks.

// DefaultIdleLock is how long Teapot stays unlocked with nothing happening.
const DefaultIdleLock = 12 * time.Hour

// NeedUnlock is the Need.Kind raised while the vault is locked.
const NeedUnlock = "unlock"

// LockedMsg is what an agent is told while the vault is locked.
const LockedMsg = "Teapot is locked (idle too long): the user must unlock it in Teapot's window. Tell them, then retry the same call."

type idleState struct {
	mu       sync.Mutex
	after    time.Duration // 0 = never lock
	last     time.Time     // last activity
	inflight int           // agent calls running now
}

// SetIdleLock sets the idle duration (0 disables) and counts now as activity.
func (e *Engine) SetIdleLock(d time.Duration) {
	e.idle.mu.Lock()
	e.idle.after, e.idle.last = d, e.now()
	e.idle.mu.Unlock()
}

// Touch records human activity (a console action), postponing the idle lock.
func (e *Engine) Touch() {
	e.idle.mu.Lock()
	e.idle.last = e.now()
	e.idle.mu.Unlock()
}

// Locked reports whether the vault key is forgotten.
func (e *Engine) Locked() bool { return e.vault.Locked() }

// Lock forgets the vault key now.
func (e *Engine) Lock() { e.vault.Lock() }

// Unlock re-opens the vault with passphrase and clears the unlock need.
func (e *Engine) Unlock(passphrase string) error {
	if err := e.vault.Unlock(passphrase); err != nil {
		return err
	}
	e.Touch()
	e.DismissNeed(Need{Kind: NeedUnlock})
	return nil
}

// VerifyPassphrase reports whether passphrase opens the vault (no state change).
func (e *Engine) VerifyPassphrase(passphrase string) bool { return e.vault.Verify(passphrase) }

// CheckIdle locks the vault when the idle time has passed and no agent call is
// running. It reports whether the vault is locked afterwards.
func (e *Engine) CheckIdle() bool {
	e.idle.mu.Lock()
	defer e.idle.mu.Unlock()
	e.checkIdleLocked()
	return e.vault.Locked()
}

func (e *Engine) checkIdleLocked() {
	if e.idle.after > 0 && e.idle.inflight == 0 && !e.vault.Locked() && e.now().Sub(e.idle.last) >= e.idle.after {
		e.vault.Lock()
	}
}

// StartIdleLock runs CheckIdle periodically until ctx ends.
func (e *Engine) StartIdleLock(ctx context.Context, every time.Duration) {
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				e.CheckIdle()
			}
		}
	}()
}

// AgentBegin marks the start of an agent call. While the vault is locked it raises
// the unlock need (the window comes up), waits up to the engine's Wait for the
// human to unlock, and if still locked returns LockedMsg — the caller answers the
// agent with decision "setup" and must not run the call. Otherwise end must be
// called when the call finishes; until then the idle lock holds off.
func (e *Engine) AgentBegin(ctx context.Context) (end func(), locked string) {
	e.idle.mu.Lock()
	e.checkIdleLocked()
	isLocked := e.vault.Locked()
	e.idle.mu.Unlock()
	if isLocked {
		e.recordNeed(Need{Kind: NeedUnlock})
		if e.wait > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, e.wait)
			defer cancel()
		}
		if !e.waitFor(ctx, func() bool { return !e.vault.Locked() }) {
			return func() {}, LockedMsg
		}
	}
	e.idle.mu.Lock()
	e.idle.inflight++
	e.idle.last = e.now()
	e.idle.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			e.idle.mu.Lock()
			e.idle.inflight--
			e.idle.last = e.now()
			e.idle.mu.Unlock()
		})
	}, ""
}
