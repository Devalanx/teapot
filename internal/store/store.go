package store

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Store is the persistence boundary. Implementations must be safe for concurrent
// use. No method ever handles a secret value.
type Store interface {
	// Services and environments.
	UpsertService(name string) (*Service, error)
	GetService(name string) (*Service, bool)
	ListServices() []*Service
	DeleteService(name string) error
	SetServiceAuth(service string, auth *Injection) error
	SetServiceAuthFlow(service string, flow *AuthFlow) error
	UpsertEnv(service string, env Env) error
	DeleteEnv(service, env string) error
	SetServiceEnvironment(service, environment string) error
	// Global environments (names) shared by all services.
	GlobalEnvs() []GlobalEnv
	SetGlobalEnvs(envs []GlobalEnv) error
	// UI preferences the console remembers across reloads (theme, selection…).
	UIPrefs() map[string]string
	SetUIPref(key, value string) error
	// MoveAlwaysApproved re-keys persisted approvals when an env is renamed.
	MoveAlwaysApproved(service, oldEnv, newEnv string) error
	GetEnv(service, env string) (Env, bool)
	SetSecretDisabled(service, env, name string, disabled bool) error
	IsSecretDisabled(service, env, name string) bool
	// SetSecretHosts binds a secret to hosts in one env; empty hosts unbinds it.
	SetSecretHosts(service, env, name string, hosts []string) error

	// Activity log.
	AppendActivity(a Activity) (int64, error)
	GetActivity(id int64) (Activity, bool)
	ListActivity(f ActivityFilter) []Activity
	DeleteActivity(id int64) error
	// LatestSuccess returns the newest successful activity for a code — that code's
	// canonical definition. ok is false if none succeeded yet.
	LatestSuccess(code string) (Activity, bool)

	// Persisted "always" approvals, keyed service\x00env\x00code.
	SetAlwaysApproved(key string, on bool) error
	IsAlwaysApproved(key string) bool
	AlwaysApprovedKeys() []string
	// Approval history (newest first; service "" = all).
	AddApprovalRecord(r ApprovalRecord) error
	ListApprovalRecords(service string) []ApprovalRecord
}

// ActivityFilter narrows ListActivity. Zero value matches everything. Results are
// newest-first; Limit 0 means no limit.
type ActivityFilter struct {
	Service string
	Env     string
	Code    string
	Limit   int
}

// Memory is an in-memory Store for tests and ephemeral runs.
type Memory struct {
	mu         sync.RWMutex
	services   map[string]*Service
	acts       []Activity
	nextID     int64
	disabledSc map[string]bool // keyed service\x00env\x00name
	alwaysOK   map[string]bool // persisted "always" approvals, keyed service\x00env\x00code
	approvals  []ApprovalRecord
	approvalID int64
	globalEnvs []GlobalEnv // nil = DefaultGlobalEnvs
	uiPrefs    map[string]string
	refresh    func() // File: reload from disk if another process changed it
}

// sync runs before every read so a File-backed store sees other processes' writes.
func (m *Memory) sync() {
	if m.refresh != nil {
		m.refresh()
	}
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{services: map[string]*Service{}, disabledSc: map[string]bool{}, alwaysOK: map[string]bool{}}
}

func secKey(service, env, name string) string { return service + "\x00" + env + "\x00" + name }

func (m *Memory) SetSecretDisabled(service, env, name string, disabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if disabled {
		m.disabledSc[secKey(service, env, name)] = true
	} else {
		delete(m.disabledSc, secKey(service, env, name))
	}
	return nil
}

func (m *Memory) IsSecretDisabled(service, env, name string) bool {
	m.sync()
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.disabledSc[secKey(service, env, name)]
}

func (m *Memory) UpsertService(name string) (*Service, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.services[name]; ok {
		return s, nil
	}
	if err := CheckName("service", name); err != nil {
		return nil, err
	}
	s := &Service{Name: name, Envs: map[string]Env{}}
	m.services[name] = s
	return s, nil
}

func (m *Memory) GetService(name string) (*Service, bool) {
	m.sync()
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.services[name]
	if !ok {
		return nil, false
	}
	return cloneService(s), true
}

func (m *Memory) ListServices() []*Service {
	m.sync()
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Service, 0, len(m.services))
	for _, s := range m.services {
		out = append(out, cloneService(s))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (m *Memory) UpsertEnv(service string, env Env) error {
	kinds := 0
	for _, set := range []bool{env.SSH != nil, env.DB != nil, env.WinRM != nil} {
		if set {
			kinds++
		}
	}
	if kinds > 1 {
		return fmt.Errorf("environment %q: an environment holds one kind of endpoint (SSH, WinRM or database), not two", env.Name)
	}
	if err := CheckName("environment", env.Name); err != nil {
		return err
	}
	for _, h := range env.Hosts {
		if err := CheckHost(h); err != nil {
			return err
		}
	}
	if err := checkSecretHosts(env.SecretHosts); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.services[service]
	if !ok {
		if err := CheckName("service", service); err != nil {
			return err
		}
		s = &Service{Name: service, Envs: map[string]Env{}}
		m.services[service] = s
	}
	if env.Hosts == nil {
		env.Hosts = []string{}
	}
	env.SSH, env.DB, env.WinRM = copySSH(env.SSH), copyDB(env.DB), copyWinRM(env.WinRM) // the caller keeps its own copy
	env.API = copyAPI(env.API)
	env.SecretHosts = copySecretHosts(env.SecretHosts)
	s.Envs[env.Name] = env
	return nil
}

// SetSecretHosts binds name to hosts in service/env (empty hosts = unbound). A
// missing env is left alone: there is nothing to bind there.
func (m *Memory) SetSecretHosts(service, env, name string, hosts []string) error {
	if err := checkSecretHosts(map[string][]string{name: hosts}); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.services[service]
	if !ok {
		return nil
	}
	e, ok := s.Envs[env]
	if !ok {
		return nil
	}
	e.SecretHosts = copySecretHosts(e.SecretHosts)
	if len(hosts) == 0 {
		delete(e.SecretHosts, name)
	} else {
		if e.SecretHosts == nil {
			e.SecretHosts = map[string][]string{}
		}
		e.SecretHosts[name] = append([]string(nil), hosts...)
	}
	if len(e.SecretHosts) == 0 {
		e.SecretHosts = nil
	}
	s.Envs[env] = e
	return nil
}

// checkSecretHosts validates bindings like the allowlist: plain hosts only.
func checkSecretHosts(b map[string][]string) error {
	for name, hosts := range b {
		if strings.TrimSpace(name) == "" {
			return errors.New("secret binding without a secret name")
		}
		for _, h := range hosts {
			if err := CheckHost(h); err != nil {
				return err
			}
		}
	}
	return nil
}

// copySecretHosts deep-copies a binding map (nil stays nil).
func copySecretHosts(b map[string][]string) map[string][]string {
	if b == nil {
		return nil
	}
	out := make(map[string][]string, len(b))
	for k, v := range b {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func (m *Memory) DeleteEnv(service, env string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.services[service]; ok {
		delete(s.Envs, env)
	}
	for k := range m.disabledSc {
		if strings.HasPrefix(k, service+"\x00"+env+"\x00") {
			delete(m.disabledSc, k)
		}
	}
	return nil
}

func (m *Memory) SetServiceEnvironment(service, environment string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.services[service]
	if !ok {
		s = &Service{Name: service, Envs: map[string]Env{}}
		m.services[service] = s
	}
	s.Environment = environment
	return nil
}

func (m *Memory) GlobalEnvs() []GlobalEnv {
	m.sync()
	m.mu.RLock()
	defer m.mu.RUnlock()
	src := m.globalEnvs
	if src == nil {
		src = DefaultGlobalEnvs
	}
	out := make([]GlobalEnv, len(src))
	for i, g := range src {
		out[i] = g
		if g.ByKind != nil {
			out[i].ByKind = map[string]string{}
			for k, v := range g.ByKind {
				out[i].ByKind[k] = v
			}
		}
	}
	return out
}

func (m *Memory) UIPrefs() map[string]string {
	m.sync()
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]string, len(m.uiPrefs))
	for k, v := range m.uiPrefs {
		out[k] = v
	}
	return out
}

// SetUIPref stores one console preference; an empty value removes it.
// ponytail: capped at 100 keys of 4 KB, plenty for view state.
func (m *Memory) SetUIPref(key, value string) error {
	if key == "" || len(key) > 64 || len(value) > 4096 {
		return fmt.Errorf("bad preference")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if value == "" {
		delete(m.uiPrefs, key)
		return nil
	}
	if m.uiPrefs == nil {
		m.uiPrefs = map[string]string{}
	}
	if _, ok := m.uiPrefs[key]; !ok && len(m.uiPrefs) >= 100 {
		return fmt.Errorf("too many preferences")
	}
	m.uiPrefs[key] = value
	return nil
}

func (m *Memory) SetGlobalEnvs(envs []GlobalEnv) error {
	for _, g := range envs {
		if err := CheckName("environment", g.Name); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.globalEnvs = append([]GlobalEnv{}, envs...)
	return nil
}

func (m *Memory) MoveAlwaysApproved(service, oldEnv, newEnv string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	pre := service + "\x00" + oldEnv + "\x00"
	for k, v := range m.alwaysOK {
		if strings.HasPrefix(k, pre) {
			delete(m.alwaysOK, k)
			m.alwaysOK[service+"\x00"+newEnv+"\x00"+strings.TrimPrefix(k, pre)] = v
		}
	}
	return nil
}

func (m *Memory) SetServiceAuth(service string, auth *Injection) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.services[service]
	if !ok {
		s = &Service{Name: service, Envs: map[string]Env{}}
		m.services[service] = s
	}
	s.Auth = auth
	return nil
}

func (m *Memory) SetServiceAuthFlow(service string, flow *AuthFlow) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.services[service]
	if !ok {
		s = &Service{Name: service, Envs: map[string]Env{}}
		m.services[service] = s
	}
	s.Flow = flow
	return nil
}

func (m *Memory) DeleteService(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.services, name)
	for k := range m.disabledSc {
		if strings.HasPrefix(k, name+"\x00") {
			delete(m.disabledSc, k)
		}
	}
	return nil
}

func (m *Memory) DeleteActivity(id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, a := range m.acts {
		if a.ID == id {
			m.acts = append(m.acts[:i], m.acts[i+1:]...)
			return nil
		}
	}
	return nil
}

func (m *Memory) SetAlwaysApproved(key string, on bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if on {
		m.alwaysOK[key] = true
	} else {
		delete(m.alwaysOK, key)
	}
	return nil
}

func (m *Memory) AlwaysApprovedKeys() []string {
	m.sync()
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.alwaysOK))
	for k, on := range m.alwaysOK {
		if on {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func (m *Memory) AddApprovalRecord(r ApprovalRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.approvalID++
	r.ID = m.approvalID
	m.approvals = append(m.approvals, r)
	if n := len(m.approvals) - maxApprovalRecords; n > 0 {
		m.approvals = append([]ApprovalRecord(nil), m.approvals[n:]...)
	}
	return nil
}

func (m *Memory) ListApprovalRecords(service string) []ApprovalRecord {
	m.sync()
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []ApprovalRecord
	for i := len(m.approvals) - 1; i >= 0; i-- {
		if service == "" || m.approvals[i].Service == service {
			out = append(out, m.approvals[i])
		}
	}
	return out
}

func (m *Memory) IsAlwaysApproved(key string) bool {
	m.sync()
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.alwaysOK[key]
}

func (m *Memory) GetEnv(service, env string) (Env, bool) {
	m.sync()
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.services[service]
	if !ok {
		return Env{}, false
	}
	e, ok := s.Envs[env]
	e.SSH, e.DB, e.WinRM = copySSH(e.SSH), copyDB(e.DB), copyWinRM(e.WinRM) // don't hand out a pointer into the store
	e.API = copyAPI(e.API)
	e.SecretHosts = copySecretHosts(e.SecretHosts)
	return e, ok
}

// copySSH deep-copies an endpoint, so the store and its callers never share one.
func copySSH(p *SSHEndpoint) *SSHEndpoint {
	if p == nil {
		return nil
	}
	ssh := *p
	ssh.ReadOnly = append([]string(nil), ssh.ReadOnly...)
	if ssh.Via != nil {
		via := *ssh.Via
		ssh.Via = &via
	}
	return &ssh
}

// copyDB deep-copies a DB endpoint, like copySSH.
func copyDB(p *DBEndpoint) *DBEndpoint {
	if p == nil {
		return nil
	}
	db := *p
	db.ReadOnly = append([]string(nil), db.ReadOnly...)
	if db.Via != nil {
		via := *db.Via
		db.Via = &via
	}
	return &db
}

// copyWinRM deep-copies a WinRM endpoint, like copySSH.
func copyWinRM(p *WinRMEndpoint) *WinRMEndpoint {
	if p == nil {
		return nil
	}
	w := *p
	w.ReadOnly = append([]string(nil), w.ReadOnly...)
	if w.Via != nil {
		via := *w.Via
		w.Via = &via
	}
	return &w
}

// copyAPI deep-copies an API env's HTTP settings, like copySSH.
func copyAPI(p *APIOptions) *APIOptions {
	if p == nil {
		return nil
	}
	a := *p
	if p.Pins != nil {
		a.Pins = make(map[string]string, len(p.Pins))
		for k, v := range p.Pins {
			a.Pins[k] = v
		}
	}
	if p.Via != nil {
		v := *p.Via
		a.Via = &v
	}
	a.ReadPaths = append([]string(nil), p.ReadPaths...)
	a.GraphQLPaths = append([]string(nil), p.GraphQLPaths...)
	return &a
}

func (m *Memory) AppendActivity(a Activity) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	a.ID = m.nextID
	m.acts = append(m.acts, a)
	return a.ID, nil
}

func (m *Memory) GetActivity(id int64) (Activity, bool) {
	m.sync()
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, a := range m.acts {
		if a.ID == id {
			return a, true
		}
	}
	return Activity{}, false
}

func (m *Memory) ListActivity(f ActivityFilter) []Activity {
	m.sync()
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Activity, 0)
	for i := len(m.acts) - 1; i >= 0; i-- { // newest-first
		a := m.acts[i]
		if f.Service != "" && a.Service != f.Service {
			continue
		}
		if f.Env != "" && a.Env != f.Env {
			continue
		}
		if f.Code != "" && a.Code != f.Code {
			continue
		}
		out = append(out, a)
		if f.Limit > 0 && len(out) >= f.Limit {
			break
		}
	}
	return out
}

func (m *Memory) LatestSuccess(code string) (Activity, bool) {
	m.sync()
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i := len(m.acts) - 1; i >= 0; i-- {
		if m.acts[i].Code == code && m.acts[i].Success {
			return m.acts[i], true
		}
	}
	return Activity{}, false
}

func cloneService(s *Service) *Service {
	cp := &Service{Name: s.Name, Environment: s.Environment, Envs: make(map[string]Env, len(s.Envs))}
	if s.Auth != nil {
		a := *s.Auth
		cp.Auth = &a
	}
	if s.Flow != nil {
		f := *s.Flow
		cp.Flow = &f
	}
	for k, v := range s.Envs {
		hosts := append([]string(nil), v.Hosts...)
		v.Hosts = hosts
		v.SSH, v.DB, v.WinRM = copySSH(v.SSH), copyDB(v.DB), copyWinRM(v.WinRM)
		v.API = copyAPI(v.API)
		v.SecretHosts = copySecretHosts(v.SecretHosts)
		cp.Envs[k] = v
	}
	return cp
}

var _ Store = (*Memory)(nil)
