package store

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/elitesoft/teapot/internal/flock"
)

// BackupTag names the copy of store.json kept for rolling back to an older
// release, which would drop fields it doesn't know (db, via) on its next save.
const BackupTag = "phase1"

// snapshot is the serializable form of the whole store.
type snapshot struct {
	Services   map[string]*Service `json:"services"`
	Acts       []Activity          `json:"activities"`
	NextID     int64               `json:"next_id"`
	DisabledSc map[string]bool     `json:"disabled_secrets,omitempty"`
	AlwaysOK   map[string]bool     `json:"always_approved,omitempty"`
	Approvals  []ApprovalRecord    `json:"approvals,omitempty"`
	ApprovalID int64               `json:"approval_next_id,omitempty"`
	GlobalEnvs []GlobalEnv         `json:"environments,omitempty"`
	UIPrefs    map[string]string   `json:"ui_prefs,omitempty"`
}

func (m *Memory) snapshot() snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	svc := make(map[string]*Service, len(m.services))
	for k, v := range m.services {
		svc[k] = cloneService(v)
	}
	ds := make(map[string]bool, len(m.disabledSc))
	for k, v := range m.disabledSc {
		ds[k] = v
	}
	ok := make(map[string]bool, len(m.alwaysOK))
	for k, v := range m.alwaysOK {
		ok[k] = v
	}
	ui := make(map[string]string, len(m.uiPrefs))
	for k, v := range m.uiPrefs {
		ui[k] = v
	}
	return snapshot{UIPrefs: ui, Services: svc, Acts: append([]Activity(nil), m.acts...), NextID: m.nextID, DisabledSc: ds, AlwaysOK: ok, GlobalEnvs: m.globalEnvs,
		Approvals: append([]ApprovalRecord(nil), m.approvals...), ApprovalID: m.approvalID}
}

func (m *Memory) restore(s snapshot) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.Services != nil {
		m.services = s.Services
	}
	for _, sv := range m.services {
		if sv.Envs == nil {
			sv.Envs = map[string]Env{}
		}
	}
	m.acts = s.Acts
	m.nextID = s.NextID
	if s.DisabledSc != nil {
		m.disabledSc = s.DisabledSc
	}
	if s.AlwaysOK != nil {
		m.alwaysOK = s.AlwaysOK
	}
	m.globalEnvs = s.GlobalEnvs
	m.uiPrefs = s.UIPrefs
	m.approvals, m.approvalID = s.Approvals, s.ApprovalID
}

// File is a JSON-file-backed Store: an in-memory Memory persisted to disk.
//
// Several Teapot processes (one per agent session, plus the desktop app) share
// the same file. So every read first reloads the file if another process changed
// it, and every write is read-modify-write under an exclusive file lock with an
// atomic rename — no process can overwrite another's changes with a stale copy.
// ponytail: whole-file reload; fine for the small store, SQLite if it grows.
type File struct {
	*Memory
	path  string
	wmu   sync.Mutex // serializes this process's writers
	smu   sync.Mutex // guards the stamp
	stamp fileStamp  // what we last loaded or wrote
}

type fileStamp struct {
	mod  time.Time
	size int64
}

// OpenFile loads the store at path (an absent file starts empty).
func OpenFile(path string) (*File, error) {
	if b, err := os.ReadFile(path); err == nil {
		bak := path + ".bak-" + BackupTag
		if _, err := os.Stat(bak); os.IsNotExist(err) {
			if err := os.WriteFile(bak, b, 0o600); err != nil {
				return nil, fmt.Errorf("keep rollback copy: %w", err)
			}
		}
	}
	f := &File{Memory: NewMemory(), path: path}
	if err := f.reload(true); err != nil {
		return nil, err
	}
	f.Memory.refresh = func() { _ = f.reload(false) }
	return f, nil
}

// reload re-reads the file when it changed on disk since we last saw it.
func (f *File) reload(force bool) error {
	st, err := os.Stat(f.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	cur := fileStamp{st.ModTime(), st.Size()}
	f.smu.Lock()
	same := !force && cur == f.stamp
	f.smu.Unlock()
	if same {
		return nil
	}
	b, err := os.ReadFile(f.path)
	if err != nil {
		return err
	}
	if len(b) > 0 {
		var s snapshot
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		f.Memory.restore(s)
	}
	f.smu.Lock()
	f.stamp = cur
	f.smu.Unlock()
	return nil
}

// mutate applies fn to the latest on-disk state and saves it, holding an
// exclusive lock across processes for the whole read-modify-write.
func (f *File) mutate(fn func() error) error {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	unlock, err := lockFile(f.path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	if err := f.reload(false); err != nil {
		return err
	}
	if err := fn(); err != nil {
		return err
	}
	return f.persist()
}

// persist writes atomically (temp file + rename) and records the new stamp.
// Caller holds the locks.
func (f *File) persist() error {
	b, err := json.MarshalIndent(f.Memory.snapshot(), "", "  ")
	if err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, f.path); err != nil {
		return err
	}
	if st, err := os.Stat(f.path); err == nil {
		f.smu.Lock()
		f.stamp = fileStamp{st.ModTime(), st.Size()}
		f.smu.Unlock()
	}
	return nil
}

// lockFile takes an exclusive advisory lock on path.
func lockFile(path string) (func(), error) { return flock.Lock(path) }

func (f *File) UpsertService(name string) (svc *Service, err error) {
	err = f.mutate(func() error { svc, err = f.Memory.UpsertService(name); return err })
	return svc, err
}

func (f *File) AppendActivity(a Activity) (id int64, err error) {
	err = f.mutate(func() error { id, err = f.Memory.AppendActivity(a); return err })
	return id, err
}

func (f *File) SetServiceAuth(service string, auth *Injection) error {
	return f.mutate(func() error { return f.Memory.SetServiceAuth(service, auth) })
}
func (f *File) SetServiceAuthFlow(service string, flow *AuthFlow) error {
	return f.mutate(func() error { return f.Memory.SetServiceAuthFlow(service, flow) })
}
func (f *File) DeleteService(name string) error {
	return f.mutate(func() error { return f.Memory.DeleteService(name) })
}
func (f *File) DeleteActivity(id int64) error {
	return f.mutate(func() error { return f.Memory.DeleteActivity(id) })
}
func (f *File) AddApprovalRecord(r ApprovalRecord) error {
	return f.mutate(func() error { return f.Memory.AddApprovalRecord(r) })
}
func (f *File) SetAlwaysApproved(key string, on bool) error {
	return f.mutate(func() error { return f.Memory.SetAlwaysApproved(key, on) })
}
func (f *File) SetSecretDisabled(service, env, name string, disabled bool) error {
	return f.mutate(func() error { return f.Memory.SetSecretDisabled(service, env, name, disabled) })
}
func (f *File) SetSecretHosts(service, env, name string, hosts []string) error {
	return f.mutate(func() error { return f.Memory.SetSecretHosts(service, env, name, hosts) })
}
func (f *File) DeleteEnv(service, env string) error {
	return f.mutate(func() error { return f.Memory.DeleteEnv(service, env) })
}
func (f *File) SetServiceEnvironment(service, environment string) error {
	return f.mutate(func() error { return f.Memory.SetServiceEnvironment(service, environment) })
}
func (f *File) MoveAlwaysApproved(service, oldEnv, newEnv string) error {
	return f.mutate(func() error { return f.Memory.MoveAlwaysApproved(service, oldEnv, newEnv) })
}
func (f *File) SetUIPref(key, value string) error {
	return f.mutate(func() error { return f.Memory.SetUIPref(key, value) })
}
func (f *File) SetGlobalEnvs(envs []GlobalEnv) error {
	return f.mutate(func() error { return f.Memory.SetGlobalEnvs(envs) })
}
func (f *File) UpsertEnv(service string, env Env) error {
	return f.mutate(func() error { return f.Memory.UpsertEnv(service, env) })
}

var _ Store = (*File)(nil)
