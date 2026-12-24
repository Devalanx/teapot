package engine

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/elitesoft/teapot/internal/audit"
	"github.com/elitesoft/teapot/internal/store"
)

// defaultRateLimit is agent calls per minute per service/env when the global
// environment sets none.
const defaultRateLimit = 120

// auditRec appends one record to the audit log (a no-op without one). The summary
// is masked here, so a secret value never reaches the file; callers pass names.
func (e *Engine) auditRec(kind, service, env, actor, decision, summary string) {
	if e.audit == nil {
		return
	}
	_ = e.audit.Append(audit.Record{At: e.now(), Kind: kind, Service: service, Env: env,
		Actor: actor, Decision: decision, Summary: e.red.Mask(summary)})
}

// auditOK records a human change that succeeded and passes err through.
func (e *Engine) auditOK(err error, kind, service, env, summary string) error {
	if err == nil {
		e.auditRec(kind, service, env, audit.Human, "ok", summary)
	}
	return err
}

// AuditVerify checks the audit log: the number of good records, and an error
// naming the first bad seq or a truncation.
func (e *Engine) AuditVerify() (int64, error) {
	if e.audit == nil {
		return 0, errors.New("no audit log")
	}
	return e.audit.Verify()
}

// AuditExport writes the audit log (JSONL) to w.
func (e *Engine) AuditExport(w io.Writer) error {
	if e.audit == nil {
		return errors.New("no audit log")
	}
	return e.audit.Export(w)
}

// globalEnv is the global environment a service/env call falls under: the env's
// own name (APIs), else the environment the server is tagged with (logins).
func (e *Engine) globalEnv(service, env string) (store.GlobalEnv, bool) {
	gs := e.store.GlobalEnvs()
	if i := slices.IndexFunc(gs, func(g store.GlobalEnv) bool { return g.Name == env }); i >= 0 {
		return gs[i], true
	}
	if s, ok := e.store.GetService(service); ok && s.Environment != "" {
		if i := slices.IndexFunc(gs, func(g store.GlobalEnv) bool { return g.Name == s.Environment }); i >= 0 {
			return gs[i], true
		}
	}
	return store.GlobalEnv{}, false
}

// agentGuard runs before anything an agent call does in service/env: the user's
// stop switch, then the rate limit. A non-empty answer is the refusal.
func (e *Engine) agentGuard(service, env string) string {
	g, _ := e.globalEnv(service, env)
	if g.Stopped {
		return "the user stopped agents in " + g.Name + " — ask them to resume"
	}
	limit := g.RateLimit
	if limit <= 0 {
		limit = defaultRateLimit
	}
	if !e.takeToken(service+"\x00"+env, limit) {
		return "rate limited — slow down"
	}
	return ""
}

// bucket is a token bucket: limit tokens, refilled at limit per minute.
type bucket struct {
	tokens float64
	last   time.Time
}

const maxBuckets = 4096

func (e *Engine) takeToken(key string, limit int) bool {
	e.rateMu.Lock()
	defer e.rateMu.Unlock()
	now := e.now()
	if _, ok := e.buckets[key]; !ok && len(e.buckets) >= maxBuckets {
		// Service/env names come from the agent: bound the map. Names past the cap
		// share one bucket, so spraying new names neither grows memory nor resets
		// anyone's limit.
		key = "\x00overflow"
	}
	b, ok := e.buckets[key]
	if !ok {
		b = &bucket{tokens: float64(limit), last: now}
		e.buckets[key] = b
	}
	b.tokens = min(float64(limit), b.tokens+now.Sub(b.last).Minutes()*float64(limit))
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// StopEnv is the user's stop switch for a global environment: while stopped,
// every agent call into it is refused, on every service and kind.
func (e *Engine) StopEnv(name string, stopped bool) error {
	gs := e.store.GlobalEnvs()
	i := slices.IndexFunc(gs, func(g store.GlobalEnv) bool { return g.Name == name })
	if i < 0 {
		return fmt.Errorf("no environment %q", name)
	}
	gs[i].Stopped = stopped
	decision := "resumed"
	if stopped {
		decision = "stopped"
	}
	if err := e.store.SetGlobalEnvs(gs); err != nil {
		return err
	}
	e.auditRec("env_stop", "", name, audit.Human, decision, "agents "+decision+" in "+name)
	return nil
}
