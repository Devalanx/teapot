// Package vault is the write-only secret store. Secrets are held in memory while
// unlocked and encrypted at rest with a passphrase-derived key (PBKDF2-SHA256 +
// AES-256-GCM, standard library only).
//
// "Write-only" is a usage contract, not a code restriction: the engine reads a
// value solely to inject it into an outgoing request, and no front end (CLI, MCP,
// web) ever exposes Get. Every value set or loaded is registered with the redactor
// so it is masked on the way back.
package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
)

const (
	kdfIters  = 600_000 // PBKDF2 iterations
	keyLen    = 32      // AES-256
	saltLen   = 16
	nonceLen  = 12 // AES-GCM standard nonce
	minSalt   = saltLen
	minHeader = saltLen + nonceLen
)

// Registrar is the subset of the redactor the vault needs: register a value so it
// is masked on egress.
type Registrar interface{ Add(string) }

// Persister loads and saves the opaque encrypted blob. A file-backed and an
// in-memory implementation are provided.
type Persister interface {
	Load() ([]byte, error) // returns (nil, nil) when nothing is stored yet
	Save([]byte) error
}

type record struct {
	Service string `json:"service"`
	Env     string `json:"env"`
	Name    string `json:"name"`
	Value   string `json:"value"`
}

// Vault holds decrypted secrets in memory and persists them encrypted. Safe for
// concurrent use.
type Vault struct {
	mu      sync.RWMutex
	key     []byte
	salt    []byte
	persist Persister
	red     Registrar
	secrets map[string]record // keyed by vkey(service,env,name)
	meta    map[string]string // Teapot's own small values (the audit head): not secrets, never masked
	pass    string            // to re-derive the key if the vault file is replaced
	last    []byte            // blob last loaded or saved — reload when the file differs
	locked  bool              // Lock forgot the key: reads see nothing, writes fail

	mustExist bool // OpenLocked: Unlock never initializes an empty store
}

// ErrLocked is returned when the passphrase does not decrypt the existing vault.
var ErrLocked = errors.New("vault: wrong passphrase or corrupt data")

// ErrSealed is returned by writes while the vault is locked (see Lock).
var ErrSealed = errors.New("vault: locked — unlock Teapot first")

// Open unlocks (or initializes) the vault at persist with passphrase. An empty
// store is created on first use; an existing store is decrypted, and a wrong
// passphrase returns ErrLocked. All loaded values are registered with red.
func Open(persist Persister, passphrase string, red Registrar) (*Vault, error) {
	v := &Vault{persist: persist, red: red}
	if err := v.open(passphrase); err != nil {
		return nil, err
	}
	return v, nil
}

// OpenLocked returns a vault that starts locked (hardened daemon): nothing is read
// until Unlock gets the passphrase. It never creates a vault: with nothing stored,
// Unlock returns ErrNoVault (so whoever logs in first can't pick the passphrase).
func OpenLocked(persist Persister, red Registrar) *Vault {
	return &Vault{persist: persist, red: red, secrets: map[string]record{}, meta: map[string]string{}, locked: true, mustExist: true}
}

// ErrNoVault is Unlock on an OpenLocked vault with nothing stored.
var ErrNoVault = errors.New("vault: none created yet")

// open decrypts (or initializes) the store with passphrase into v. On error v's
// key, secrets and passphrase are left as they were. Caller holds v.mu (or is Open).
func (v *Vault) open(passphrase string) error {
	if passphrase == "" {
		return errors.New("vault: empty passphrase")
	}
	blob, err := v.persist.Load()
	if err != nil {
		return fmt.Errorf("vault: load: %w", err)
	}
	n := &Vault{persist: v.persist, red: v.red, secrets: map[string]record{}, meta: map[string]string{}, pass: passphrase}
	if len(blob) == 0 && v.mustExist {
		return ErrNoVault
	}
	if len(blob) == 0 {
		n.salt = make([]byte, saltLen)
		if _, err := rand.Read(n.salt); err != nil {
			return err
		}
		if n.key, err = deriveKey(passphrase, n.salt); err != nil {
			return err
		}
		if err := n.flush(); err != nil { // write an empty, valid vault
			return err
		}
	} else if err := n.load(blob); err != nil {
		return err
	}
	v.key, v.salt, v.secrets, v.meta, v.pass, v.last, v.locked = n.key, n.salt, n.secrets, n.meta, n.pass, n.last, false
	return nil
}

// Lock forgets the key, the passphrase and every decrypted value (idle lock).
// Until Unlock, reads see no secrets and writes return ErrSealed. Values already
// registered with the redactor stay masked.
func (v *Vault) Lock() {
	v.mu.Lock()
	defer v.mu.Unlock()
	clear(v.key)
	v.key, v.pass, v.secrets, v.meta, v.last, v.locked = nil, "", map[string]record{}, map[string]string{}, nil, true
}

// Unlock re-opens a locked vault with passphrase; a wrong one returns ErrLocked
// and the vault stays locked. Unlocking an unlocked vault just checks passphrase.
func (v *Vault) Unlock(passphrase string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.locked {
		if !v.verify(passphrase) {
			return ErrLocked
		}
		return nil
	}
	return v.open(passphrase)
}

// Locked reports whether Lock forgot the key.
func (v *Vault) Locked() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.locked
}

// Verify reports whether passphrase opens the stored vault, without changing
// anything (works locked or unlocked).
func (v *Vault) Verify(passphrase string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.verify(passphrase)
}

func (v *Vault) verify(passphrase string) bool {
	if passphrase == "" {
		return false
	}
	blob, err := v.persist.Load()
	if err != nil || len(blob) < minHeader {
		return false
	}
	t := &Vault{} // no redactor: nothing to register for a check
	t.pass = passphrase
	return t.load(blob) == nil
}

// load decrypts blob into the in-memory set (replacing it) and registers every
// value with the redactor. Caller holds v.mu (or is Open).
func (v *Vault) load(blob []byte) error {
	if len(blob) < minHeader {
		return ErrLocked
	}
	salt := blob[:saltLen]
	if v.key == nil || !bytes.Equal(salt, v.salt) {
		k, err := deriveKey(v.pass, salt)
		if err != nil {
			return err
		}
		v.key, v.salt = k, append([]byte(nil), salt...)
	}
	gcm, err := newGCM(v.key)
	if err != nil {
		return err
	}
	plain, err := gcm.Open(nil, blob[saltLen:saltLen+nonceLen], blob[saltLen+nonceLen:], nil)
	if err != nil {
		return ErrLocked
	}
	var recs []record
	if err := json.Unmarshal(plain, &recs); err != nil {
		return ErrLocked
	}
	secrets := make(map[string]record, len(recs))
	meta := map[string]string{}
	for _, r := range recs {
		if r.Service == "" { // a meta value (Set refuses an empty service)
			meta[r.Name] = r.Value
			continue
		}
		secrets[vkey(r.Service, r.Env, r.Name)] = r
		if v.red != nil {
			v.red.Add(r.Value)
		}
	}
	v.secrets, v.meta, v.last = secrets, meta, append([]byte(nil), blob...)
	return nil
}

// refresh reloads when another process changed the vault file. Caller holds v.mu.
// ponytail: reads the small vault file on each access; cache by mtime if it grows.
func (v *Vault) refresh() {
	if v.locked {
		return
	}
	blob, err := v.persist.Load()
	if err != nil || len(blob) == 0 || bytes.Equal(blob, v.last) {
		return
	}
	_ = v.load(blob) // a vault we can't open (other passphrase) is left alone
}

// Locker is implemented by persisters that can lock across processes.
type Locker interface{ Lock() (func(), error) }

// write runs fn on the latest vault under the cross-process lock, then saves.
func (v *Vault) write(fn func()) error {
	if v.locked {
		return ErrSealed
	}
	if l, ok := v.persist.(Locker); ok {
		unlock, err := l.Lock()
		if err != nil {
			return err
		}
		defer unlock()
	}
	v.refresh()
	fn()
	return v.flush()
}

// Set stores (or overwrites) a secret and persists. The value is registered with
// the redactor. An empty value is rejected.
func (v *Vault) Set(service, env, name, value string) error {
	if value == "" {
		return errors.New("vault: empty secret value")
	}
	if service == "" || env == "" || name == "" {
		return errors.New("vault: service, env and name are required")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.red != nil { // register before anything can emit it
		v.red.Add(value)
	}
	return v.write(func() { v.secrets[vkey(service, env, name)] = record{service, env, name, value} })
}

// Get returns a secret value for injection. Internal to the engine — never exposed
// on a front end. ok is false when unset.
func (v *Vault) Get(service, env, name string) (string, bool) {
	v.mu.Lock() // refresh may replace the set
	defer v.mu.Unlock()
	v.refresh()
	r, ok := v.secrets[vkey(service, env, name)]
	return r.Value, ok
}

// Has reports whether a secret is set, without touching its value.
func (v *Vault) Has(service, env, name string) bool {
	v.mu.Lock() // refresh may replace the set
	defer v.mu.Unlock()
	v.refresh()
	_, ok := v.secrets[vkey(service, env, name)]
	return ok
}

// Delete removes a secret (no error if absent) and persists.
func (v *Vault) Delete(service, env, name string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.write(func() { delete(v.secrets, vkey(service, env, name)) })
}

// Names lists the secret names set for one service+env (for the grid). Never
// returns values. Sorted.
func (v *Vault) Names(service, env string) []string {
	v.mu.Lock() // refresh may replace the set
	defer v.mu.Unlock()
	v.refresh()
	var out []string
	for _, r := range v.secrets {
		if r.Service == service && r.Env == env {
			out = append(out, r.Name)
		}
	}
	sort.Strings(out)
	return out
}

// SetMeta stores one of Teapot's own values (not a secret: never registered with
// the redactor) and persists. Only the passphrase holder can change it.
func (v *Vault) SetMeta(name, value string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.write(func() { v.meta[name] = value })
}

// Meta returns a value stored with SetMeta.
func (v *Vault) Meta(name string) (string, bool) {
	v.mu.Lock() // refresh may replace the set
	defer v.mu.Unlock()
	v.refresh()
	val, ok := v.meta[name]
	return val, ok
}

// DeriveKey derives a 32-byte key for label from the vault key (HKDF-SHA256): only
// the passphrase holder can compute it (e.g. the audit log's MAC key).
func (v *Vault) DeriveKey(label string) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return hkdf.Key(sha256.New, v.key, nil, label, keyLen)
}

// flush encrypts the whole secret set and persists it. Caller holds the lock.
func (v *Vault) flush() error {
	recs := make([]record, 0, len(v.secrets)+len(v.meta))
	for _, r := range v.secrets {
		recs = append(recs, r)
	}
	for k, val := range v.meta {
		recs = append(recs, record{Name: k, Value: val})
	}
	sort.Slice(recs, func(i, j int) bool { return vless(recs[i], recs[j]) })
	plain, err := json.Marshal(recs)
	if err != nil {
		return err
	}
	gcm, err := newGCM(v.key)
	if err != nil {
		return err
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ct := gcm.Seal(nil, nonce, plain, nil)
	blob := make([]byte, 0, len(v.salt)+len(nonce)+len(ct))
	blob = append(blob, v.salt...)
	blob = append(blob, nonce...)
	blob = append(blob, ct...)
	if err := v.persist.Save(blob); err != nil {
		return err
	}
	v.last = blob
	return nil
}

func deriveKey(passphrase string, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, passphrase, salt, kdfIters, keyLen)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func vkey(service, env, name string) string {
	return service + "\x00" + env + "\x00" + name
}

func vless(a, b record) bool {
	if a.Service != b.Service {
		return a.Service < b.Service
	}
	if a.Env != b.Env {
		return a.Env < b.Env
	}
	return a.Name < b.Name
}
