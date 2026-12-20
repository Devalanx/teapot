package store

import (
	"encoding/json"
	"os"
	"sync"
)

// snapshot is the serializable form of the whole store.
type snapshot struct {
	Services   map[string]*Service `json:"services"`
	Acts       []Activity          `json:"activities"`
	NextID     int64               `json:"next_id"`
	DisabledSc map[string]bool     `json:"disabled_secrets,omitempty"`
	AlwaysOK   map[string]bool     `json:"always_approved,omitempty"`
	GlobalEnvs []GlobalEnv         `json:"environments,omitempty"`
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
	return snapshot{Services: svc, Acts: append([]Activity(nil), m.acts...), NextID: m.nextID, DisabledSc: ds, AlwaysOK: ok, GlobalEnvs: m.globalEnvs}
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
}

// File is a JSON-file-backed Store: an in-memory Memory persisted to disk after
// every mutation. Zero dependencies; a drop-in for the SQLite implementation later.
type File struct {
	*Memory
	path string
	wmu  sync.Mutex // serializes disk writes
}

// OpenFile loads the store at path (an absent file starts empty).
func OpenFile(path string) (*File, error) {
	m := NewMemory()
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if len(b) > 0 {
		var s snapshot
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, err
		}
		m.restore(s)
	}
	return &File{Memory: m, path: path}, nil
}

func (f *File) persist() error {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	b, err := json.MarshalIndent(f.Memory.snapshot(), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(f.path, b, 0o600)
}

func (f *File) UpsertService(name string) (*Service, error) {
	s, err := f.Memory.UpsertService(name)
	if err == nil {
		err = f.persist()
	}
	return s, err
}

func (f *File) SetServiceAuth(service string, auth *Injection) error {
	if err := f.Memory.SetServiceAuth(service, auth); err != nil {
		return err
	}
	return f.persist()
}

func (f *File) SetServiceAuthFlow(service string, flow *AuthFlow) error {
	if err := f.Memory.SetServiceAuthFlow(service, flow); err != nil {
		return err
	}
	return f.persist()
}

func (f *File) DeleteService(name string) error {
	if err := f.Memory.DeleteService(name); err != nil {
		return err
	}
	return f.persist()
}

func (f *File) DeleteActivity(id int64) error {
	if err := f.Memory.DeleteActivity(id); err != nil {
		return err
	}
	return f.persist()
}

func (f *File) SetAlwaysApproved(key string, on bool) error {
	if err := f.Memory.SetAlwaysApproved(key, on); err != nil {
		return err
	}
	return f.persist()
}

func (f *File) SetSecretDisabled(service, env, name string, disabled bool) error {
	if err := f.Memory.SetSecretDisabled(service, env, name, disabled); err != nil {
		return err
	}
	return f.persist()
}

func (f *File) DeleteEnv(service, env string) error {
	if err := f.Memory.DeleteEnv(service, env); err != nil {
		return err
	}
	return f.persist()
}

func (f *File) SetServiceEnvironment(service, environment string) error {
	if err := f.Memory.SetServiceEnvironment(service, environment); err != nil {
		return err
	}
	return f.persist()
}

func (f *File) MoveAlwaysApproved(service, oldEnv, newEnv string) error {
	if err := f.Memory.MoveAlwaysApproved(service, oldEnv, newEnv); err != nil {
		return err
	}
	return f.persist()
}

func (f *File) SetGlobalEnvs(envs []GlobalEnv) error {
	if err := f.Memory.SetGlobalEnvs(envs); err != nil {
		return err
	}
	return f.persist()
}

func (f *File) UpsertEnv(service string, env Env) error {
	if err := f.Memory.UpsertEnv(service, env); err != nil {
		return err
	}
	return f.persist()
}

func (f *File) AppendActivity(a Activity) (int64, error) {
	id, err := f.Memory.AppendActivity(a)
	if err == nil {
		err = f.persist()
	}
	return id, err
}

var _ Store = (*File)(nil)
