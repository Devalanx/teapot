// Package engine is the orchestration core. It exposes the human admin operations
// (ensure a service, set an env's allowlist/access, store a secret) and the single
// agent operation, Call, which injects a secret into an agent-supplied request,
// enforces the domain allowlist and access policy, sends it, redacts the response,
// and logs the activity keyed by the stable code.
package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/elitesoft/teapot/internal/audit"
	"github.com/elitesoft/teapot/internal/dbexec"
	"github.com/elitesoft/teapot/internal/guard"
	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/redact"
	"github.com/elitesoft/teapot/internal/sshexec"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/vault"
	"github.com/elitesoft/teapot/internal/winrmexec"
)

// Config wires the engine's collaborators. Store, Vault and Redactor are required.
type Config struct {
	Store      store.Store
	Vault      *vault.Vault
	Redactor   *redact.Redactor
	Executor   *httpexec.Executor
	Now        func() time.Time
	MaxPreview int // response-body cap in the result/log (bytes); default 8192
	// OnNeed is called when a call is blocked because the human must set something up
	// (a missing secret or an un-allowed host). A front end uses it to open the UI.
	OnNeed func(Need)
	// Wait is how long a call blocks for the human to approve it or enter a missing
	// secret before returning ask/deny. 0 = don't wait (tests, CLI).
	Wait time.Duration
	// SQL runs database queries; nil = the real drivers (dbexec.Drivers).
	SQL SQLRunner
	// WinRM runs PowerShell on Windows servers; nil = the real client (winrmexec.Client).
	WinRM WinRMRunner
	// Audit is the tamper-evident audit log; nil = none (tests).
	Audit *audit.Log
}

// Need is a human setup action a blocked call is waiting on. Kind is "secret" (the
// human must add Secret for Service/Env) or "host" (must allow Host for Service/Env).
type Need struct {
	Kind    string `json:"kind"`
	Service string `json:"service"`
	Env     string `json:"env"`
	Secret  string `json:"secret,omitempty"`
	Host    string `json:"host,omitempty"`
	Code    string `json:"code,omitempty"`
	// Secrets: for a host need, the secrets this call would send to that host,
	// so the human sees exactly what "allow" lets out.
	Secrets []string `json:"secrets,omitempty"`
	// Prefill for a "sql" need's setup form (AC-58).
	Engine   string `json:"engine,omitempty"`
	Database string `json:"database,omitempty"`
	User     string `json:"user,omitempty"`
	// Auth: for an "api" need, the auth method Teapot preselects in the form.
	Auth *AuthGuess `json:"auth,omitempty"`
}

// Engine ties the collaborators together.
type Engine struct {
	store      store.Store
	vault      *vault.Vault
	red        *redact.Redactor
	exec       *httpexec.Executor
	now        func() time.Time
	maxPreview int
	onNeed     func(Need)
	wait       time.Duration
	keyDir     string // where LocalKeys looks; "" = ~/.ssh
	sql        SQLRunner
	winrm      WinRMRunner
	audit      *audit.Log

	rateMu  sync.Mutex
	buckets map[string]*bucket // agent rate limit per service\x00env (audit.go)

	resMu   sync.Mutex
	results map[string]result // paged outputs, see results.go

	outMu   sync.Mutex
	outRing string // recent output returned to the agent, see outring.go

	needMu     sync.Mutex
	needs      []Need
	declined   map[string]time.Time // need key → until when the user's "no" stands
	apiAnswers map[string][2]string // api need key → service/env the user set it up as

	pendMu     sync.Mutex
	pendings   []Pending
	pendNextID int64
	approved   map[string]grant // in-memory approvals, keyed service\x00env\x00code

	// authMu single-flights token minting: concurrent target calls that need a token
	// trigger ONE auth call, not N. authExp holds each cached token's expiry.
	// ponytail: one global lock covers all services; split per-service if auth-flow
	// throughput ever matters.
	authMu  sync.Mutex
	authExp map[string]time.Time // key service\x00env

	idle idleState // idle lock, see idlelock.go
}

// authTokenName is the reserved vault secret holding a service's auto-minted token.
// It is stored write-only like any secret (so the redactor masks it everywhere) and
// injected as a bearer on calls for a service that has an AuthFlow.
const authTokenName = "__token"

const (
	defaultTokenField   = "access_token"
	defaultExpiresField = "expires_in"
	defaultTokenTTL     = 55 * time.Minute // when the response carries no expires_in
	tokenSkew           = 60 * time.Second // refresh this long before actual expiry
)

// New builds an Engine, filling defaults.
func New(cfg Config) *Engine {
	if cfg.Executor == nil {
		cfg.Executor = httpexec.New()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MaxPreview <= 0 {
		cfg.MaxPreview = 8192
	}
	if cfg.SQL == nil {
		cfg.SQL = dbexec.Drivers{}
	}
	if cfg.WinRM == nil {
		cfg.WinRM = winrmexec.Client{}
	}
	return &Engine{
		sql:   cfg.SQL,
		winrm: cfg.WinRM,
		audit: cfg.Audit, buckets: map[string]*bucket{},
		store: cfg.Store, vault: cfg.Vault, red: cfg.Redactor,
		exec: cfg.Executor, now: cfg.Now, maxPreview: cfg.MaxPreview,
		onNeed: cfg.OnNeed, wait: cfg.Wait, approved: map[string]grant{},
		authExp: map[string]time.Time{}, results: map[string]result{},
	}
}

// DismissNeed removes one pending need (its waiting call then times out / the
// agent gets a setup/deny answer). Matching ignores Code.
// declineFor is how long a declined request stays declined: the agent's retries
// get an immediate "the user declined" instead of re-opening the window.
const declineFor = 30 * time.Minute

func needKey(n Need) string {
	return n.Kind + "\x00" + n.Service + "\x00" + n.Env + "\x00" + n.Host + "\x00" + n.Secret
}

// DeclineNeed is the user's "no": the request leaves the window, the agent's waiting
// call ends at once with a refusal, and the same request is refused for a while.
func (e *Engine) DeclineNeed(n Need) {
	e.DismissNeed(n)
	e.needMu.Lock()
	if e.declined == nil {
		e.declined = map[string]time.Time{}
	}
	e.declined[needKey(n)] = e.now().Add(declineFor)
	e.needMu.Unlock()
}

// Declined reports whether the user declined this request recently.
func (e *Engine) Declined(n Need) bool {
	e.needMu.Lock()
	defer e.needMu.Unlock()
	until, ok := e.declined[needKey(n)]
	if ok && !e.now().Before(until) {
		delete(e.declined, needKey(n))
		return false
	}
	return ok
}

// declinedMsg tells the agent not to push.
func declinedMsg(what string) string {
	return "The user declined to give access (" + what + "). Don't retry or work around it — ask the user if you think it's needed."
}

func (e *Engine) DismissNeed(n Need) {
	e.needMu.Lock()
	defer e.needMu.Unlock()
	out := e.needs[:0]
	for _, x := range e.needs {
		if !(x.Kind == n.Kind && x.Service == n.Service && x.Env == n.Env && x.Host == n.Host && x.Secret == n.Secret) {
			out = append(out, x)
		}
	}
	e.needs = out
}

// recordNeed stores a pending setup need (deduped) and notifies the front end.
func (e *Engine) recordNeed(n Need) {
	if e.Declined(n) {
		return // the user said no: don't bring the window up again
	}
	// Same question (ignoring which command asked it) = one form, and the window
	// is only brought up the first time — a retrying agent must not keep popping it.
	e.needMu.Lock()
	dup := false
	for _, x := range e.needs {
		if x.Kind == n.Kind && x.Service == n.Service && x.Env == n.Env && x.Host == n.Host && x.Secret == n.Secret {
			dup = true
			break
		}
	}
	if !dup {
		e.needs = append(e.needs, n)
	}
	e.needMu.Unlock()
	if !dup && e.onNeed != nil {
		e.onNeed(n)
	}
}

// Needs returns the pending setup needs (for the UI).
func (e *Engine) Needs() []Need {
	e.needMu.Lock()
	defer e.needMu.Unlock()
	return append([]Need(nil), e.needs...)
}

// ClearNeeds drops all pending needs (e.g. after the human finishes setup).
func (e *Engine) ClearNeeds() {
	e.needMu.Lock()
	e.needs = nil
	e.needMu.Unlock()
}

// ---- human admin surface (ungated) ----

// EnsureService creates a service with the recommended local/dev/stg/prod
// environments if it does not already exist, and returns it.
func (e *Engine) EnsureService(name string) (*store.Service, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("service name required")
	}
	if s, ok := e.store.GetService(name); ok {
		return s, nil
	}
	if _, err := e.store.UpsertService(name); err != nil {
		return nil, err
	}
	for _, g := range e.store.GlobalEnvs() { // a new API gets every global environment, at its API default
		if err := e.store.UpsertEnv(name, store.Env{Name: g.Name, Hosts: []string{}, Access: g.AccessFor(KindAPI)}); err != nil {
			return nil, err
		}
	}
	s, _ := e.store.GetService(name)
	return s, nil
}

// SetEnv upserts an environment's allowlist and access level.
func (e *Engine) SetEnv(service, env string, hosts []string, access policy.Access) error {
	if _, err := e.EnsureService(service); err != nil {
		return err
	}
	cur, _ := e.store.GetEnv(service, env) // keep SSH endpoint / disabled flag
	cur.Name, cur.Hosts, cur.Access = env, hosts, access
	return e.auditOK(e.store.UpsertEnv(service, cur), "access", service, env, fmt.Sprintf("access %s, hosts %v", access, hosts))
}

// AllowHost appends a host to an env's allowlist (idempotent), keeping existing
// hosts and access. Used by the UI's "allow this host" action.
func (e *Engine) AllowHost(service, env, host string) error {
	if _, err := e.EnsureService(service); err != nil {
		return err
	}
	cur, _ := e.store.GetEnv(service, env)
	cur.Name = env
	for _, h := range cur.Hosts {
		if h == host {
			return nil
		}
	}
	cur.Hosts = append(cur.Hosts, host)
	return e.auditOK(e.store.UpsertEnv(service, cur), "host_allow", service, env, host)
}

// RemoveHost drops a host from an env's allowlist (no error if absent).
func (e *Engine) RemoveHost(service, env, host string) error {
	cur, ok := e.store.GetEnv(service, env)
	if !ok {
		return nil
	}
	out := cur.Hosts[:0:0]
	for _, h := range cur.Hosts {
		if h != host {
			out = append(out, h)
		}
	}
	cur.Name, cur.Hosts = env, out
	return e.auditOK(e.store.UpsertEnv(service, cur), "host_remove", service, env, host)
}

// DeleteSecret removes a secret entirely — its value in every environment and its
// disabled flags. (The service auth may still reference the name; a call then blocks
// as a missing secret until the human re-adds it.)
func (e *Engine) DeleteSecret(service, name string) error {
	svc, ok := e.store.GetService(service)
	if !ok {
		return nil
	}
	for env := range svc.Envs {
		_ = e.store.SetSecretDisabled(service, env, name, false)
		_ = e.store.SetSecretHosts(service, env, name, nil)
		_ = e.vault.Delete(service, env, name)
	}
	return e.auditOK(nil, "secret_delete", service, "", name)
}

// DeleteService removes a service entirely: its config, default auth, and every
// secret value in every environment. The activity log is kept as history.
func (e *Engine) DeleteService(name string) error {
	if svc, ok := e.store.GetService(name); ok { // a jump host in use stays: users in this service go with it
		for env := range svc.Envs {
			var others []string
			for _, u := range e.viaUsers(name, env) {
				if !strings.HasPrefix(u, name+"/") {
					others = append(others, u)
				}
			}
			if len(others) > 0 {
				return fmt.Errorf("%s/%s is the jump host for %s — change those first", name, env, strings.Join(others, ", "))
			}
		}
	}
	if svc, ok := e.store.GetService(name); ok {
		for env := range svc.Envs {
			for _, n := range e.vault.Names(name, env) {
				_ = e.vault.Delete(name, env, n)
			}
		}
	}
	e.authMu.Lock()
	for k := range e.authExp {
		if strings.HasPrefix(k, name+"\x00") {
			delete(e.authExp, k)
		}
	}
	e.authMu.Unlock()
	return e.auditOK(e.store.DeleteService(name), "service_delete", name, "", name)
}

// DeleteActivity removes one logged call from history.
func (e *Engine) DeleteActivity(id int64) error { return e.store.DeleteActivity(id) }

// RunActivity re-executes a past call by id through the full gate (allowlist, policy,
// injection, redaction) — the console's "run again". Returns the redacted result.
func (e *Engine) RunActivity(ctx context.Context, id int64) (*CallResult, error) {
	a, ok := e.store.GetActivity(id)
	if !ok {
		return nil, fmt.Errorf("no activity %d", id)
	}
	switch {
	case a.Method == "SSH":
		return nil, errors.New("re-running an SSH command from history is not supported yet")
	case connectorMethod(a.Method):
		return nil, fmt.Errorf("re-running a %s call from history is not supported yet", a.Method)
	}
	injs := make([]store.Injection, 0, len(a.Injections))
	for _, in := range a.Injections {
		if !userOnlyMode(in.Mode) { // the service's own auth: callOnce applies it again
			injs = append(injs, in)
		}
	}
	return e.Call(ctx, CallRequest{
		Code: a.Code, Service: a.Service, Env: a.Env, Method: a.Method,
		URL: a.URL, Headers: a.ReqHeaders, Body: a.ReqBody, Injections: injs,
	})
}

// SetAccess changes an env's access level, keeping its allowlist.
func (e *Engine) SetAccess(service, env string, access policy.Access) error {
	if _, err := e.EnsureService(service); err != nil {
		return err
	}
	cur, _ := e.store.GetEnv(service, env)
	cur.Name, cur.Access = env, access
	return e.auditOK(e.store.UpsertEnv(service, cur), "access", service, env, "access "+access.String())
}

// SetEnvEnabled enables/disables an environment, keeping its allowlist and access.
// A disabled env rejects all agent calls.
func (e *Engine) SetEnvEnabled(service, env string, enabled bool) error {
	if _, err := e.EnsureService(service); err != nil {
		return err
	}
	cur, _ := e.store.GetEnv(service, env)
	cur.Name, cur.Disabled = env, !enabled
	what := "env_enable"
	if !enabled {
		what = "env_disable"
	}
	return e.auditOK(e.store.UpsertEnv(service, cur), what, service, env, what)
}

// SetSecretEnabled enables/disables a secret. A disabled secret is treated as unset
// at injection time (the call is blocked as if it were missing).
func (e *Engine) SetSecretEnabled(service, env, name string, enabled bool) error {
	return e.store.SetSecretDisabled(service, env, name, !enabled)
}

// SecretDisabled reports whether a secret is disabled (for the console).
func (e *Engine) SecretDisabled(service, env, name string) bool {
	return e.store.IsSecretDisabled(service, env, name)
}

// SetSecretHosts binds a secret to the hosts it may be sent to in service/env
// (human-only, console). Each host must already be allowed for the env; empty
// hosts unbinds it. Teapot-minted tokens follow the env's allowlist instead.
func (e *Engine) SetSecretHosts(service, env, name string, hosts []string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("secret name is empty")
	}
	if minted(name) {
		return fmt.Errorf("%s is minted by Teapot and goes to the API's allowed hosts", name)
	}
	en, ok := e.store.GetEnv(service, env)
	if !ok {
		return fmt.Errorf("environment %q not found for service %q", env, service)
	}
	var out []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || slices.Contains(out, h) {
			continue
		}
		if err := store.CheckHost(h); err != nil {
			return err
		}
		if !slices.Contains(en.Hosts, h) {
			return fmt.Errorf("%s isn't an allowed host of %s/%s — allow it first", h, service, env)
		}
		out = append(out, h)
	}
	return e.store.SetSecretHosts(service, env, name, out)
}

// RevealSecret returns a secret's value for the HUMAN console (loopback, token-
// gated). The agent never gets this; the human is the trust root. ok=false if unset.
func (e *Engine) RevealSecret(service, env, name string) (string, bool) {
	if name == SSHKeyName || name == SSHKeyPassName || name == HTTPClientKeyName {
		return "", false // private keys are used, never shown
	}
	return e.vault.Get(service, env, name)
}

// UnsetSecret removes a secret's value for one service+env (and clears its disabled
// flag). "If you can set it, you can unset it."
func (e *Engine) UnsetSecret(service, env, name string) error {
	_ = e.store.SetSecretDisabled(service, env, name, false)
	_ = e.store.SetSecretHosts(service, env, name, nil)
	return e.auditOK(e.vault.Delete(service, env, name), "secret_delete", service, env, name)
}

// RenameSecret renames a secret across all of a service's environments, carrying
// its values and disabled flags, and updating the service auth if it referenced the
// old name. Rejects an empty or colliding new name.
func (e *Engine) RenameSecret(service, oldName, newName string) error {
	newName = strings.TrimSpace(newName)
	if newName == "" {
		return errors.New("new secret name is empty")
	}
	if newName == oldName {
		return nil
	}
	svc, ok := e.store.GetService(service)
	if !ok {
		return fmt.Errorf("service %q not found", service)
	}
	for env := range svc.Envs {
		if e.vault.Has(service, env, newName) {
			return fmt.Errorf("a secret named %q already exists in %s/%s", newName, service, env)
		}
	}
	for env := range svc.Envs {
		if v, has := e.vault.Get(service, env, oldName); has {
			if err := e.vault.Set(service, env, newName, v); err != nil {
				return err
			}
			if e.store.IsSecretDisabled(service, env, oldName) {
				_ = e.store.SetSecretDisabled(service, env, newName, true)
				_ = e.store.SetSecretDisabled(service, env, oldName, false)
			}
			_ = e.vault.Delete(service, env, oldName)
		}
		if hosts := svc.Envs[env].SecretHosts[oldName]; len(hosts) > 0 {
			if err := e.store.SetSecretHosts(service, env, newName, hosts); err != nil {
				return err
			}
			_ = e.store.SetSecretHosts(service, env, oldName, nil)
		}
	}
	if svc.Auth != nil && svc.Auth.Secret == oldName {
		a := *svc.Auth
		a.Secret = newName
		_ = e.store.SetServiceAuth(service, &a)
	}
	return e.auditOK(nil, "secret_rename", service, "", oldName+" → "+newName)
}

// SetAuth configures a service's default credential shape (applied to every call
// so the agent never passes injections). Mode ∈ {bearer, basic, header, query};
// key is the basic username / header name / query key; secret is the secret NAME
// (its value is set per env via SetSecret). A nil auth clears it.
func (e *Engine) SetAuth(service, mode, key, secret string) error {
	if _, err := e.EnsureService(service); err != nil {
		return err
	}
	return e.store.SetServiceAuth(service, &store.Injection{Mode: mode, Key: key, Secret: secret})
}

// takeAPIAnswer returns (once) where the user put the API an "api" need asked for.
func (e *Engine) takeAPIAnswer(n Need) ([2]string, bool) {
	e.needMu.Lock()
	defer e.needMu.Unlock()
	to, ok := e.apiAnswers[needKey(n)]
	delete(e.apiAnswers, needKey(n))
	return to, ok
}

// ClearAuth removes a service's default auth.
func (e *Engine) ClearAuth(service string) error { return e.store.SetServiceAuth(service, nil) }

// SetSecret stores a secret value for a service+env (write-only).
func (e *Engine) SetSecret(service, env, name, value string) error {
	return e.auditOK(e.setSecret(service, env, name, value), "secret_set", service, env, name)
}

func (e *Engine) setSecret(service, env, name, value string) error {
	if _, err := e.EnsureService(service); err != nil {
		return err
	}
	if name == SSHKeyName && !sshexec.NeedsPassphrase([]byte(value)) {
		if err := sshexec.ValidateKey([]byte(value), ""); err != nil {
			return fmt.Errorf("SSH_KEY is not a valid private key (paste the whole PEM, newlines included): %w", err)
		}
	}
	return e.vault.Set(service, env, name, value)
}

// SecretNames lists which secret names are set for a service+env (never values).
func (e *Engine) SecretNames(service, env string) []string { return e.vault.Names(service, env) }

// RevealForExport returns a secret's real value for a HUMAN-authorized export
// (e.g. "copy curl with secrets"). This is the only read path for a value and must
// never be wired to the agent surface. ok is false when unset.
func (e *Engine) RevealForExport(service, env, name string) (string, bool) {
	return e.vault.Get(service, env, name)
}

// Services / Activity passthroughs for the human surface.
func (e *Engine) Services() []*store.Service                       { return e.store.ListServices() }
func (e *Engine) Activity(f store.ActivityFilter) []store.Activity { return e.store.ListActivity(f) }
func (e *Engine) GetActivity(id int64) (store.Activity, bool)      { return e.store.GetActivity(id) }
func (e *Engine) LatestSuccess(code string) (store.Activity, bool) {
	return e.store.LatestSuccess(code)
}

// Canonical returns the latest successful activity for each distinct code — the
// derived catalog used for Postman export. One entry per code, newest-code-first.
func (e *Engine) Canonical() []store.Activity {
	seen := map[string]bool{}
	var out []store.Activity
	for _, a := range e.store.ListActivity(store.ActivityFilter{}) { // newest-first
		if a.Code == "" || connectorMethod(a.Method) || seen[a.Code] { // SSH/SQL rows aren't HTTP requests
			continue
		}
		seen[a.Code] = true
		if latest, ok := e.store.LatestSuccess(a.Code); ok {
			out = append(out, latest)
		}
	}
	return out
}

// ---- agent surface (gated) ----

// CallRequest is what the agent brings: a stable code, the target service/env, the
// HTTP request, and zero or more secret injections (by name, never value).
type CallRequest struct {
	Code       string
	Service    string
	Env        string
	Method     string
	URL        string
	Headers    map[string]string
	Body       string
	Injections []store.Injection
	// AuthHint is the agent's note on how a NEW API authenticates (bearer, basic,
	// header:<name>, query:<param>, none): it preselects the method in the setup form.
	AuthHint string
	// IsAuth marks this request as the service's token-minting auth call: Teapot runs
	// it, captures the token from the response (TokenField / ExpiresField, defaulting
	// to access_token / expires_in), stores it write-only, remembers this request as
	// the service's AuthFlow, and returns NO token to the agent. Later non-auth calls
	// for the service then auto-apply the token.
	IsAuth       bool
	TokenField   string
	ExpiresField string
	// Reason is the agent's note for the human, shown on an approval card. It is
	// not part of the approval key.
	Reason string
}

// httpRequestText is the whole request as the human sees it on an approval card:
// method, full URL, headers, where each secret is injected (by name), and body. Masked.
func (e *Engine) httpRequestText(r CallRequest) string {
	var b strings.Builder
	b.WriteString(strings.ToUpper(r.Method) + " " + r.URL + "\n")
	keys := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString(k + ": " + r.Headers[k] + "\n")
	}
	for _, in := range r.Injections {
		fmt.Fprintf(&b, "[Teapot adds secret %s as %s %s]\n", in.Secret, in.Mode, in.Key)
	}
	if r.Body != "" {
		b.WriteString("\n" + r.Body)
	}
	return e.red.Mask(strings.TrimRight(b.String(), "\n"))
}

// CallResult is the redacted outcome. Decision is allow/ask/deny; on allow the call
// ran and Status/Body are set, otherwise Message explains why.
type CallResult struct {
	Decision   string            `json:"decision"`
	Status     int               `json:"status,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	Host       string            `json:"host,omitempty"`
	ActivityID int64             `json:"activity_id,omitempty"`
	PendingID  int64             `json:"pending_id,omitempty"`
	Message    string            `json:"message,omitempty"`
}

// Call runs an agent request through the full gate. It never returns a secret
// value; the body is redacted and capped. When the human must set something up
// (the API itself, a host, a secret), Teapot's window opens and the call waits for
// them, then runs; a decline ends it with a refusal.
func (e *Engine) Call(ctx context.Context, r CallRequest) (*CallResult, error) {
	if e.wait > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, e.wait) // one budget for every prompt this call raises
		defer cancel()
	}
	r.Injections = append([]store.Injection(nil), r.Injections...) // callOnce may append; don't touch the caller's slice
	moved := e.identify(&r)                                        // the names Teapot (or the user) uses for this API, when they differ from the agent's
	for {
		res, needs, err := e.callOnce(ctx, r)
		if err != nil || len(needs) == 0 {
			if res != nil && moved != "" {
				res.Message = strings.TrimSpace(moved + " " + res.Message)
			}
			return res, err
		}
		pending := func() bool {
			for _, n := range needs {
				if e.hasNeed(n) && !e.Declined(n) {
					return true
				}
			}
			return false
		}
		if !e.waitFor(ctx, func() bool { return !pending() }) {
			return e.logged(r, res.Host, res, false), nil // still waiting on the human
		}
		for _, n := range needs {
			if e.Declined(n) {
				what := n.Host
				if n.Kind == "secret" {
					what = n.Secret
				}
				return e.logged(r, res.Host, &CallResult{Decision: "deny", Host: res.Host,
					Message: declinedMsg(what + " for " + r.Service + "/" + r.Env)}, false), nil
			}
		}
		for _, n := range needs { // answered: run again with what the human set up
			if n.Kind != "api" {
				continue
			}
			if to, ok := e.takeAPIAnswer(n); ok && (to[0] != r.Service || to[1] != r.Env) {
				r.Service, r.Env = to[0], to[1]
				moved = fmt.Sprintf("The user set this API up as service %q, env %q — use those from now on.", r.Service, r.Env)
				if note := e.identify(&r); note != "" {
					moved += " " + note
				}
			}
		}
	}
}

// hasNeed reports whether n is still waiting in the window.
func (e *Engine) hasNeed(n Need) bool {
	e.needMu.Lock()
	defer e.needMu.Unlock()
	for _, x := range e.needs {
		if needKey(x) == needKey(n) {
			return true
		}
	}
	return false
}

// unconfigured: nothing tells Teapot how to reach or authenticate this API yet.
func unconfigured(svc *store.Service, env store.Env, r CallRequest) bool {
	return len(env.Hosts) == 0 && len(r.Injections) == 0 && (svc == nil || (svc.Auth == nil && svc.Flow == nil))
}

// flowFor is the service's login flow if it belongs to env (a flow recorded in one
// environment is never replayed with another's secrets). Legacy flows have no Env.
func flowFor(svc *store.Service, env string) *store.AuthFlow {
	if svc == nil || svc.Flow == nil || (svc.Flow.Env != "" && svc.Flow.Env != env) {
		return nil
	}
	return svc.Flow
}

// minted: secrets Teapot creates itself (login and OAuth2 tokens) — never placed by
// an agent's injection, only by the flow that minted them.
func minted(name string) bool { return name == authTokenName || name == oauthTokenName }

func sameInjection(a, b store.Injection) bool {
	return strings.EqualFold(a.Mode, b.Mode) && a.Key == b.Key && a.Secret == b.Secret
}

// callOnce is one pass through the gate. Needs, when returned, are what the human
// must answer before the call can go on; res is then the not-yet-logged answer for
// the agent if they don't.
func (e *Engine) callOnce(ctx context.Context, r CallRequest) (*CallResult, []Need, error) {
	if strings.TrimSpace(r.Code) == "" {
		return nil, nil, errors.New("code is required")
	}
	if strings.TrimSpace(r.URL) == "" {
		return nil, nil, errors.New("url is required")
	}
	if _, err := e.EnsureService(r.Service); err != nil {
		return nil, nil, err
	}
	svc, _ := e.store.GetService(r.Service)
	env, ok := e.store.GetEnv(r.Service, r.Env)
	// A missing env has no access level (its zero value would read as Open): only a
	// brand-new API may name one, and then only to open the setup window.
	if !ok && (r.IsAuth || !unconfigured(svc, env, r)) {
		return nil, nil, fmt.Errorf("environment %q not found for service %q", r.Env, r.Service)
	}
	if env.Disabled {
		return e.deny(r, fmt.Sprintf("environment %s/%s is disabled — enable it in Teapot to use it", r.Service, r.Env)), nil, nil
	}
	if msg := e.agentGuard(r.Service, r.Env); msg != "" {
		return e.deny(r, msg), nil, nil
	}

	// oauth2_cc and sigv4 are the human's to set up (AC-27a): an agent passing one
	// could point a client secret at a token URL of its choosing.
	for _, in := range r.Injections {
		if userOnlyMode(in.Mode) {
			return e.deny(r, fmt.Sprintf("%s auth is set up by the user in Teapot's window, not per call — call without injections and Teapot applies the service's auth", in.Mode)), nil, nil
		}
		// The agent chooses where an injected secret goes (any header, query or form
		// field). Once the user has set the service's auth, that is the only way its
		// secrets are sent; and Teapot-minted tokens are never agent-placed.
		if minted(in.Secret) {
			return e.deny(r, fmt.Sprintf("secret %q is minted by Teapot and only sent by the service's own auth", in.Secret)), nil, nil
		}
		if svc != nil && svc.Auth != nil && !sameInjection(in, *svc.Auth) {
			return e.deny(r, "this service's auth is set up in Teapot — call without injections and Teapot applies it"), nil, nil
		}
	}

	// Auto-auth: if the agent didn't pass injections, apply the service's configured
	// default auth. This is what lets the agent call without ever handling a secret.
	if len(r.Injections) == 0 && svc != nil && svc.Auth != nil {
		r.Injections = []store.Injection{*svc.Auth}
	}

	// Through a jump host Teapot reaches only the allowed hosts (decision 11).
	via := env.API != nil && env.API.Via != nil
	if via && len(env.Hosts) == 0 {
		return e.deny(r, errViaNeedsHosts.Error()), nil, nil
	}

	// Exfil guard, scaled by access level: an "open" env trusts the agent to any host
	// (handy for local/dev), while guarded/ask/locked envs enforce the allowlist — the
	// stricter the level, the tighter the leash on where a secret may go.
	// Exception: whenever a secret will be injected, the allowlist applies at every
	// level — access decides approval, never where a secret may be sent.
	host, _ := guard.HostAllowed(r.URL, nil) // parse the target host (for logging/needs)

	// A new API: nothing says where it lives or how it authenticates. Teapot's window
	// asks the human for both (host, auth, token) and the call waits.
	if unconfigured(svc, env, r) && !r.IsAuth {
		g := guessAuth(r, host)
		n := Need{Kind: "api", Service: r.Service, Env: r.Env, Host: host, Code: r.Code, Auth: &g}
		if e.Declined(n) {
			return e.deny(r, declinedMsg("API "+host+" for "+r.Service+"/"+r.Env)), nil, nil
		}
		e.recordNeed(n)
		return &CallResult{Decision: "setup", Host: host,
				Message: fmt.Sprintf("%s/%s isn't set up yet. Teapot opened its window for the user to add it (host, auth, token). Tell them, then retry the same call.", r.Service, r.Env)},
			[]Need{n}, nil
	}

	flow := flowFor(svc, r.Env)
	usesSecret := len(r.Injections) > 0 || (!r.IsAuth && flow != nil) || (env.API != nil && env.API.ClientCert)
	if (env.Access != policy.Open && env.Access != policy.Full) || usesSecret || via {
		if len(env.Hosts) == 0 {
			var sent []string
			for _, in := range r.Injections {
				sent = append(sent, in.Secret)
			}
			hn := Need{Kind: "host", Service: r.Service, Env: r.Env, Host: host, Code: r.Code, Secrets: sent}
			if e.Declined(hn) {
				return e.deny(r, declinedMsg("host "+host+" for "+r.Service+"/"+r.Env)), nil, nil
			}
			e.recordNeed(hn)
			return &CallResult{Decision: "setup", Host: host,
					Message: fmt.Sprintf("no allowed host configured for %s/%s — the user was asked to allow %q in Teapot; retry after they do", r.Service, r.Env, host)},
				[]Need{hn}, nil
		}
		if _, ok := guard.HostAllowed(r.URL, env.Hosts); !ok {
			return e.deny(r, fmt.Sprintf("host %q is not allowed for %s/%s", host, r.Service, r.Env)), nil, nil
		}
	}
	// A secret bound to hosts goes only there, whatever else the env allows.
	if err := bindingErr(env.SecretHosts, r.Injections, r.URL); err != nil {
		return e.deny(r, err.Error()), nil, nil
	}

	// oauth2_cc: the token URL's host must be allowed too (AC-29), before any
	// request, so a client secret never goes to a host the user didn't allow.
	oauth, useOAuth := findMode(r.Injections, "oauth2_cc")
	if useOAuth {
		if th, ok := guard.HostAllowed(oauth.TokenURL, env.Hosts); !ok || len(env.Hosts) == 0 {
			hn := Need{Kind: "host", Service: r.Service, Env: r.Env, Host: th, Code: r.Code, Secrets: []string{oauth.Secret}}
			if e.Declined(hn) {
				return e.deny(r, declinedMsg("host "+th+" for "+r.Service+"/"+r.Env)), nil, nil
			}
			e.recordNeed(hn)
			return &CallResult{Decision: "setup", Host: host,
					Message: fmt.Sprintf("the token URL's host %q is not allowed for %s/%s — the user was asked to allow it in Teapot; retry after they do", th, r.Service, r.Env)},
				[]Need{hn}, nil
		}
	}

	// Policy gate. An "ask" call is held as a pending approval unless the human has
	// already approved this exact call (code+env), which is consumed one-shot.
	effect, refuse := httpEffect(r, env)
	if refuse != "" {
		return e.logged(r, host, &CallResult{Decision: "deny", Host: host, Message: refuse}, false), nil, nil
	}
	decision := policy.Decide(env.Access, effect)
	// A login call (is_auth) becomes what Teapot replays with this env's secrets on
	// every token refresh, so the human approves it below Full.
	if r.IsAuth && decision == policy.Allow && env.Access != policy.Full {
		decision = policy.AskHuman
	}
	switch decision {
	case policy.Deny:
		return e.logged(r, host, &CallResult{Decision: "deny", Host: host, Message: "the environment's access level forbids this call"}, false), nil, nil
	case policy.AskHuman:
		key := httpApprovalCode(r)
		if !e.consumeApproval(r.Service, r.Env, key) {
			text := e.httpRequestText(r)
			if msg := tooBigToApprove(text); msg != "" {
				return e.logged(r, host, &CallResult{Decision: "deny", Host: host, Message: msg}, false), nil, nil
			}
			pid := e.recordPending(Pending{Code: r.Code, Service: r.Service, Env: r.Env, Method: r.Method, URL: r.URL,
				Host: host, Reason: r.Reason, Request: text, key: key})
			approved, denied := e.waitApproval(ctx, r.Service, r.Env, key, pid)
			if denied {
				return e.logged(r, host, &CallResult{Decision: "deny", Host: host, Message: "the user denied this call"}, false), nil, nil
			}
			if !approved {
				return e.logged(r, host, &CallResult{Decision: "ask", Host: host, PendingID: pid,
					Message: "the user didn't approve this call in time — tell them; retry the same call to ask again"}, false), nil, nil
			}
		}
		// approved → fall through and run it
	}

	// Auth flow: a service configured as self-authenticating mints/refreshes its token
	// internally (single-flight) and injects it as a bearer. The agent never calls the
	// auth request and never sees the token. Done after the policy gate so a denied or
	// held call doesn't trigger a login.
	usedFlow := false
	if !r.IsAuth && flow != nil {
		if err := e.ensureToken(ctx, r.Service, r.Env, flow); err != nil {
			// Generic message + a need so the UI opens for the human to fix credentials.
			e.recordNeed(Need{Kind: "secret", Service: r.Service, Env: r.Env, Secret: authTokenName, Code: r.Code})
			return e.logged(r, host, &CallResult{Decision: "deny", Host: host,
				Message: fmt.Sprintf("auth failed for %s — check its credentials in Teapot, then retry", r.Service)}, false), nil, nil
		}
		r.Injections = append(r.Injections, store.Injection{Mode: "bearer", Secret: authTokenName})
		usedFlow = true
	}

	// A jump host's login is checked like the SSH connector's (AC-23a): a missing
	// one opens Teapot's window and the call waits for it.
	if via {
		chain, err := e.walkVia(store.ViaRef{Service: r.Service, Env: r.Env}, env.API.Via)
		if err == nil {
			if msg := e.hopsUnavailable(chain); msg != "" {
				err = errors.New(msg)
			}
		}
		if err != nil {
			return e.logged(r, host, &CallResult{Decision: "deny", Host: host, Message: err.Error()}, false), nil, nil
		}
		for _, h := range chain {
			g := gateCall{Kind: "ssh", Service: h.ref.Service, Env: h.ref.Env, Code: r.Code, What: "call"}
			if st := e.gateSecrets(ctx, g, func() []string { return e.sshMissing(h.ref.Service, h.ref.Env, nil) }); st != nil {
				return e.logged(r, host, &CallResult{Decision: st.Decision, Host: host, Message: st.Message}, false), nil, nil
			}
		}
	}

	// Missing-secret check: record a need (so the UI can open) and return a clean
	// deny with guidance, rather than erroring. The agent tells the human to add it.
	var names []string
	for _, in := range r.Injections {
		names = append(names, requiredSecrets(in)...)
	}
	if env.API != nil && env.API.ClientCert {
		names = append(names, HTTPClientCertName, HTTPClientKeyName)
	}
	var missing []string
	var asked []Need
	for _, name := range names {
		if slices.Contains(missing, name) || (e.vault.Has(r.Service, r.Env, name) && !e.store.IsSecretDisabled(r.Service, r.Env, name)) {
			continue
		}
		n := Need{Kind: "secret", Service: r.Service, Env: r.Env, Secret: name, Code: r.Code}
		if e.Declined(n) {
			return e.logged(r, host, &CallResult{Decision: "deny", Host: host, Message: declinedMsg(name + " for " + r.Service + "/" + r.Env)}, false), nil, nil
		}
		missing = append(missing, name)
		asked = append(asked, n)
		e.recordNeed(n)
	}
	if len(missing) > 0 {
		return &CallResult{Decision: "setup", Host: host,
				Message: fmt.Sprintf("secret(s) %v not set for %s/%s — the user was asked to enter them in Teapot; retry after they do", missing, r.Service, r.Env)},
			asked, nil
	}

	if useOAuth {
		if err := e.ensureClientToken(ctx, r.Service, r.Env, env, oauth); err != nil { // AC-28a: no need, no retry
			return e.logged(r, host, &CallResult{Decision: "deny", Host: host, Message: e.red.Mask("token request failed: " + err.Error())}, false), nil, nil
		}
	}

	get := e.vaultGet(r.Service, r.Env)
	rt, err := e.routeFor(r.Service, r.Env, env, r.URL, get)
	if err != nil {
		return e.logged(r, host, &CallResult{Decision: "deny", Host: host, Message: e.red.Mask(err.Error())}, false), nil, nil
	}

	// Build + inject + send. Factored into a closure so an auth-flow 401 can re-mint
	// the token and retry once with the fresh value (inject re-reads the vault).
	send := func() (*httpexec.Response, error) {
		out := httpexec.Request{Method: r.Method, URL: r.URL, Body: r.Body, Headers: map[string]string{}, TLS: rt.tls, Dial: rt.dial}
		for k, v := range r.Headers {
			out.Headers[k] = v
		}
		if err := e.inject(&out, r.Service, r.Env, r.Injections); err != nil {
			return nil, err
		}
		if aws, ok := findMode(r.Injections, "sigv4"); ok {
			if err := signAWS(&out, aws, get, e.now()); err != nil {
				return nil, err
			}
		}
		return e.exec.Do(ctx, out)
	}

	resp, err := send()
	if err != nil {
		return e.logged(r, host, &CallResult{Decision: "allow", Host: host, Message: e.transportMsg(err, rt)}, false), nil, nil
	}

	// A 401 on an auto-authenticated call means the cached token went stale. Drop it,
	// re-mint, and retry once.
	if usedFlow && resp.Status == 401 {
		e.invalidateToken(r.Service, r.Env)
		if err := e.ensureToken(ctx, r.Service, r.Env, flow); err == nil {
			if resp2, err2 := send(); err2 == nil {
				resp = resp2
			}
		}
	}

	// AC-28: a 401 means the token went stale: fetch one new one and retry once.
	if useOAuth && resp.Status == 401 {
		e.invalidateClientToken(r.Service, r.Env)
		if err := e.ensureClientToken(ctx, r.Service, r.Env, env, oauth); err == nil {
			if resp2, err2 := send(); err2 == nil {
				resp = resp2
			}
		}
	}

	success := resp.Status >= 200 && resp.Status < 300

	// An is_auth call captures its token into the vault and returns NOTHING sensitive.
	if r.IsAuth {
		return e.captureAuthToken(r, host, resp, success), nil, nil
	}

	body := e.red.Mask(string(resp.Body))
	if len(body) > e.maxPreview {
		body = body[:e.maxPreview]
	}
	e.remember(body)
	res := &CallResult{
		Decision: "allow", Status: resp.Status, Host: host,
		Headers: e.maskHeaders(resp.Headers), Body: body,
	}
	return e.logged(r, host, res, success), nil, nil
}

// ensureToken makes sure a live token is cached for service/env, minting one by
// replaying the auth request (the latest successful activity for the flow's Code)
// when the cache is empty or expired. Single-flight via authMu. The minted token is
// stored write-only (so the redactor masks it) and never surfaced to the agent.
func (e *Engine) ensureToken(ctx context.Context, service, env string, flow *store.AuthFlow) error {
	key := service + "\x00" + env
	e.authMu.Lock()
	defer e.authMu.Unlock()
	if exp, ok := e.authExp[key]; ok && e.now().Before(exp) && e.vault.Has(service, env, authTokenName) {
		return nil // still fresh
	}
	// Replay exactly the login the human approved for this env. Legacy flows (no
	// stored request) fall back to the latest success, but only from this env.
	act := store.Activity{Method: flow.Method, URL: flow.URL, ReqHeaders: flow.Headers, ReqBody: flow.Body, Injections: flow.Injections}
	if flow.URL == "" {
		var ok bool
		act, ok = e.store.LatestSuccess(flow.Code)
		if !ok || act.Service != service || act.Env != env {
			return fmt.Errorf("no login recorded for %s/%s — run the login call (is_auth) again", service, env)
		}
	}
	// The allowlist is checked now, not only when the auth call was first captured:
	// a host the human has since removed must never receive the credentials again.
	en, ok := e.store.GetEnv(service, env)
	if !ok {
		return fmt.Errorf("environment %q not found for service %q", env, service)
	}
	if _, allowed := guard.HostAllowed(act.URL, en.Hosts); !allowed || len(en.Hosts) == 0 {
		host, _ := guard.HostAllowed(act.URL, nil)
		return fmt.Errorf("auth endpoint host %q is no longer allowed for %s/%s — allow it again in Teapot to refresh the token", host, service, env)
	}
	out := httpexec.Request{Method: act.Method, URL: act.URL, Body: act.ReqBody, Headers: map[string]string{}}
	for k, v := range act.ReqHeaders {
		out.Headers[k] = v
	}
	rt, err := e.routeFor(service, env, en, act.URL, e.vaultGet(service, env))
	if err != nil {
		return err
	}
	out.TLS, out.Dial = rt.tls, rt.dial
	if err := e.inject(&out, service, env, act.Injections); err != nil {
		return err
	}
	resp, err := e.exec.Do(ctx, out)
	if err != nil {
		return err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return fmt.Errorf("auth call returned status %d", resp.Status)
	}
	tok, exp := harvestToken(resp.Body, flow.TokenField, flow.ExpiresField, e.now())
	if tok == "" {
		return fmt.Errorf("no %q field in auth response", fieldOr(flow.TokenField, defaultTokenField))
	}
	if err := e.vault.Set(service, env, authTokenName, tok); err != nil {
		return err
	}
	e.authExp[key] = exp
	return nil
}

func (e *Engine) invalidateToken(service, env string) {
	e.authMu.Lock()
	delete(e.authExp, service+"\x00"+env)
	e.authMu.Unlock()
	_ = e.vault.Delete(service, env, authTokenName)
}

// captureAuthToken stores an is_auth call's token, remembers the request as the
// service's AuthFlow, and returns a masked result (status only, no token).
func (e *Engine) captureAuthToken(r CallRequest, host string, resp *httpexec.Response, success bool) *CallResult {
	if !success {
		return e.logged(r, host, &CallResult{Decision: "allow", Status: resp.Status, Host: host,
			Message: "auth call did not succeed — token not captured"}, false)
	}
	tok, exp := harvestToken(resp.Body, r.TokenField, r.ExpiresField, e.now())
	if tok == "" {
		return e.logged(r, host, &CallResult{Decision: "allow", Status: resp.Status, Host: host,
			Message: fmt.Sprintf("no %q field in auth response — token not captured", fieldOr(r.TokenField, defaultTokenField))}, false)
	}
	_ = e.vault.Set(r.Service, r.Env, authTokenName, tok)
	e.authMu.Lock()
	e.authExp[r.Service+"\x00"+r.Env] = exp
	e.authMu.Unlock()
	_ = e.store.SetServiceAuthFlow(r.Service, &store.AuthFlow{Code: r.Code, TokenField: r.TokenField, ExpiresField: r.ExpiresField,
		Env: r.Env, Method: r.Method, URL: r.URL, Headers: r.Headers, Body: r.Body, Injections: r.Injections})
	return e.logged(r, host, &CallResult{Decision: "allow", Status: resp.Status, Host: host,
		Message: "token captured and stored — Teapot applies it automatically; it is not returned to the agent"}, true)
}

// harvestToken pulls the token + expiry from a JSON auth response. Missing/zero
// expires_in falls back to a default TTL; a positive one is honored minus skew.
func harvestToken(body []byte, tokenField, expiresField string, now time.Time) (string, time.Time) {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return "", time.Time{}
	}
	tok, _ := m[fieldOr(tokenField, defaultTokenField)].(string)
	exp := now.Add(defaultTokenTTL)
	if v, ok := m[fieldOr(expiresField, defaultExpiresField)].(float64); ok && v > 0 {
		exp = now.Add(time.Duration(v)*time.Second - tokenSkew)
	}
	return tok, exp
}

func fieldOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// inject resolves each secret by name for this service+env and places it.
// loginOnly: login credentials (SSH, database, WinRM) never leave through HTTP (a
// user approving "allow this host" can't tell which secret would ride along).
func loginOnly(name string) bool { return slices.Contains(reservedSecretNames, name) }

func (e *Engine) inject(out *httpexec.Request, service, env string, injs []store.Injection) error {
	en, _ := e.store.GetEnv(service, env)
	return e.injectWith(out, injs, en.SecretHosts, e.vaultGet(service, env), service+"/"+env)
}

// injectWith places each injection's secret, read through get: the vault, or a
// setup form's values for Test connection. oauth2_cc sends the minted token;
// sigv4 is signed last (signAWS), once everything else is in place. bound is the
// env's secret→hosts binding, checked against the request's host first.
func (e *Engine) injectWith(out *httpexec.Request, injs []store.Injection, bound map[string][]string, get func(string) (string, bool), where string) error {
	if err := bindingErr(bound, injs, out.URL); err != nil {
		return err
	}
	for _, in := range injs {
		switch strings.ToLower(in.Mode) {
		case "sigv4":
			continue
		case "oauth2_cc":
			tok, ok := get(oauthTokenName)
			if !ok {
				return errors.New("no OAuth2 token yet")
			}
			out.Headers["Authorization"] = "Bearer " + tok
			continue
		}
		switch {
		case in.Secret == SSHKeyName || in.Secret == SSHKeyPassName || in.Secret == SSHPasswordName || in.Secret == SudoPasswordName:
			return fmt.Errorf("secret %q is an SSH login credential — it is only ever used to log in over SSH, never sent in an HTTP call", in.Secret)
		case loginOnly(in.Secret):
			return fmt.Errorf("secret %q is a login credential and is only sent by its own connector, never in an HTTP call", in.Secret)
		}
		val, ok := get(in.Secret)
		if !ok {
			return fmt.Errorf("secret %q is not set for %s", in.Secret, where)
		}
		switch strings.ToLower(in.Mode) {
		case "bearer":
			out.Headers["Authorization"] = "Bearer " + val
		case "basic":
			// The injected credential is base64(user:pass), which the redactor doesn't
			// know from the raw secret alone — register it so an echoed Authorization
			// header is masked on the way back.
			// No key = the secret is a token sent as the username with an empty
			// password (SonarQube, GitLab and others: curl -u TOKEN:).
			cred := in.Key + ":" + val
			if in.Key == "" {
				cred = val + ":"
			}
			blob := base64.StdEncoding.EncodeToString([]byte(cred))
			e.red.Add(blob)
			out.Headers["Authorization"] = "Basic " + blob
		case "header":
			if in.Key == "" {
				return errors.New("header injection needs a key")
			}
			out.Headers[in.Key] = val
		case "query":
			if in.Key == "" {
				return errors.New("query injection needs a key")
			}
			u, err := url.Parse(out.URL)
			if err != nil {
				return err
			}
			q := u.Query()
			q.Set(in.Key, val)
			u.RawQuery = q.Encode()
			out.URL = u.String()
			if esc := url.QueryEscape(val); esc != val {
				e.red.Add(esc) // the URL carries the escaped form; a transport error quotes it
			}
		case "form":
			// Append an x-www-form-urlencoded field from the vault — for OAuth2
			// password/client-credentials grants and form logins, whose secrets live
			// in the body. Safe because the vault already registered val with the
			// redactor, so any echo is masked; the raw value never reaches the agent.
			if in.Key == "" {
				return errors.New("form injection needs a key")
			}
			if out.Body != "" {
				out.Body += "&"
			}
			out.Body += in.Key + "=" + url.QueryEscape(val)
			if out.Headers["Content-Type"] == "" {
				out.Headers["Content-Type"] = "application/x-www-form-urlencoded"
			}
		default:
			return fmt.Errorf("unknown injection mode %q", in.Mode)
		}
	}
	return nil
}

// bindingErr refuses a request that would send a secret to a host it isn't bound
// to. An oauth2_cc client secret goes to its token URL; the minted tokens follow
// the env's allowlist and are never bound. An unbound secret passes.
func bindingErr(bound map[string][]string, injs []store.Injection, rawURL string) error {
	for _, in := range injs {
		target := rawURL
		if strings.EqualFold(in.Mode, "oauth2_cc") {
			target = in.TokenURL
		}
		for _, name := range requiredSecrets(in) {
			if err := hostBound(bound, name, target); err != nil {
				return err
			}
		}
	}
	return nil
}

// hostBound checks one secret against its bound hosts (guard.HostAllowed rules).
func hostBound(bound map[string][]string, name, rawURL string) error {
	hosts := bound[name]
	if len(hosts) == 0 || minted(name) {
		return nil
	}
	if h, ok := guard.HostAllowed(rawURL, hosts); !ok {
		return fmt.Errorf("secret %q is bound to %s and is never sent to %q — add the host to the secret in Teapot if it belongs there", name, strings.Join(hosts, ", "), h)
	}
	return nil
}

func (e *Engine) maskHeaders(h map[string]string) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[k] = e.red.Mask(v)
	}
	return out
}

func (e *Engine) deny(r CallRequest, msg string) *CallResult {
	host, _ := guard.HostAllowed(r.URL, nil)
	return e.logged(r, host, &CallResult{Decision: "deny", Host: host, Message: msg}, false)
}

// logged appends an activity row for the call and returns res with ActivityID set.
// Request headers are stored as given (no secret values live there — injections are
// recorded symbolically); the response body is already redacted.
func (e *Engine) logged(r CallRequest, host string, res *CallResult, success bool) *CallResult {
	id, _ := e.store.AppendActivity(store.Activity{
		Code: r.Code, Service: r.Service, Env: r.Env,
		Method: r.Method, URL: r.URL, ReqHeaders: r.Headers, ReqBody: e.red.Mask(r.Body),
		Injections: r.Injections, Decision: res.Decision, Status: res.Status, Success: success,
		RespBody: res.Body, At: e.now(),
	})
	res.ActivityID = id
	e.auditRec("call", r.Service, r.Env, audit.Agent, res.Decision, r.Method+" "+r.URL)
	return res
}

// UIPrefs and SetUIPref keep the console's view state (theme, selection, filters)
// in the store, so it survives reloads and the console's changing port.
func (e *Engine) UIPrefs() map[string]string { return e.store.UIPrefs() }
func (e *Engine) SetUIPref(key, value string) error {
	return e.store.SetUIPref(key, value)
}
