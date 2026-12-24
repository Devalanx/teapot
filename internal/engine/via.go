package engine

import (
	"fmt"
	"slices"
	"sort"

	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
)

// maxHops is the most jump hosts a chain may have (spec decision 2026-12-22).
const maxHops = 3

// viaHop is one jump host of a chain.
type viaHop struct {
	ref store.ViaRef
	env store.Env
}

// walkVia follows via from self (the env it belongs to) out to the first jump
// host. It rejects loops, chains of more than maxHops, and hops that aren't
// set-up SSH servers. The result is in dial order: the hop to dial first comes
// first. Checked at setup and again at every call: editing a hop later can make
// a dependent chain too long.
func (e *Engine) walkVia(self store.ViaRef, via *store.ViaRef) ([]viaHop, error) {
	seen := map[store.ViaRef]bool{self: true}
	var chain []viaHop
	for cur := via; cur != nil; {
		if seen[*cur] {
			return nil, fmt.Errorf("tunnel loop: %s is already in the chain", cur)
		}
		seen[*cur] = true
		if len(chain) == maxHops {
			return nil, fmt.Errorf("too many hops: at most %d jump hosts", maxHops)
		}
		en, ok := e.store.GetEnv(cur.Service, cur.Env)
		if !ok || en.SSH == nil || en.SSH.Addr == "" || en.SSH.HostKey == "" {
			return nil, fmt.Errorf("jump host %s is not a set-up SSH server", cur)
		}
		chain = append(chain, viaHop{ref: *cur, env: en})
		cur = en.SSH.Via
	}
	slices.Reverse(chain)
	return chain, nil
}

// checkVia validates a jump host chosen for service/env (setup time).
func (e *Engine) checkVia(service, env string, via *store.ViaRef) error {
	_, err := e.walkVia(store.ViaRef{Service: service, Env: env}, via)
	return err
}

// hopsUnavailable: a jump host obeys its own env's availability (AC-23). Only the
// target's access level decides approval (AC-23b); a hop's level matters only
// when it is locked — or when the user stopped agents in the hop's environment
// (stopping prod also stops dev targets reached through a prod jump host).
func (e *Engine) hopsUnavailable(chain []viaHop) string {
	for _, h := range chain {
		g, _ := e.globalEnv(h.ref.Service, h.ref.Env)
		switch {
		case g.Stopped:
			return fmt.Sprintf("jump host %s is in %s, where the user stopped agents — ask them to resume", h.ref, g.Name)
		case h.env.Disabled:
			return fmt.Sprintf("jump host %s is disabled — enable it in Teapot to use it", h.ref)
		case h.env.Access == policy.Locked:
			return fmt.Sprintf("jump host %s is locked — calls through it are refused", h.ref)
		}
	}
	return ""
}

// viaUsers lists the envs ("service/env") that go through service/env.
func (e *Engine) viaUsers(service, env string) []string {
	want := store.ViaRef{Service: service, Env: env}
	var out []string
	for _, s := range e.store.ListServices() {
		for name, en := range s.Envs {
			if (en.SSH != nil && en.SSH.Via != nil && *en.SSH.Via == want) || (en.DB != nil && en.DB.Via != nil && *en.DB.Via == want) ||
				(en.WinRM != nil && en.WinRM.Via != nil && *en.WinRM.Via == want) ||
				(en.API != nil && en.API.Via != nil && *en.API.Via == want) {
				out = append(out, s.Name+"/"+name)
			}
		}
	}
	sort.Strings(out)
	return out
}

func sameVia(a, b *store.ViaRef) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

// SSHVia is the jump host of service/env (nil = direct).
func (e *Engine) SSHVia(service, env string) *store.ViaRef {
	if en, ok := e.store.GetEnv(service, env); ok && en.SSH != nil {
		return en.SSH.Via
	}
	return nil
}
