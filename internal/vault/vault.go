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
	"crypto/aes"
	"crypto/cipher"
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
}

// ErrLocked is returned when the passphrase does not decrypt the existing vault.
var ErrLocked = errors.New("vault: wrong passphrase or corrupt data")

// Open unlocks (or initializes) the vault at persist with passphrase. An empty
// store is created on first use; an existing store is decrypted, and a wrong
// passphrase returns ErrLocked. All loaded values are registered with red.
func Open(persist Persister, passphrase string, red Registrar) (*Vault, error) {
	if passphrase == "" {
		return nil, errors.New("vault: empty passphrase")
	}
	blob, err := persist.Load()
	if err != nil {
		return nil, fmt.Errorf("vault: load: %w", err)
	}
	v := &Vault{persist: persist, red: red, secrets: map[string]record{}}

	if len(blob) == 0 {
		v.salt = make([]byte, saltLen)
		if _, err := rand.Read(v.salt); err != nil {
			return nil, err
		}
		if v.key, err = deriveKey(passphrase, v.salt); err != nil {
			return nil, err
		}
		if err := v.flush(); err != nil { // write an empty, valid vault
			return nil, err
		}
		return v, nil
	}

	if len(blob) < minHeader {
		return nil, ErrLocked
	}
	v.salt = blob[:saltLen]
	nonce := blob[saltLen : saltLen+nonceLen]
	ct := blob[saltLen+nonceLen:]
	if v.key, err = deriveKey(passphrase, v.salt); err != nil {
		return nil, err
	}
	gcm, err := newGCM(v.key)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, ErrLocked
	}
	var recs []record
	if err := json.Unmarshal(plain, &recs); err != nil {
		return nil, ErrLocked
	}
	for _, r := range recs {
		v.secrets[vkey(r.Service, r.Env, r.Name)] = r
		if v.red != nil {
			v.red.Add(r.Value)
		}
	}
	return v, nil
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
	v.secrets[vkey(service, env, name)] = record{service, env, name, value}
	if v.red != nil {
		v.red.Add(value)
	}
	return v.flush()
}

// Get returns a secret value for injection. Internal to the engine — never exposed
// on a front end. ok is false when unset.
func (v *Vault) Get(service, env, name string) (string, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	r, ok := v.secrets[vkey(service, env, name)]
	return r.Value, ok
}

// Has reports whether a secret is set, without touching its value.
func (v *Vault) Has(service, env, name string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	_, ok := v.secrets[vkey(service, env, name)]
	return ok
}

// Delete removes a secret (no error if absent) and persists.
func (v *Vault) Delete(service, env, name string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.secrets, vkey(service, env, name))
	return v.flush()
}

// Names lists the secret names set for one service+env (for the grid). Never
// returns values. Sorted.
func (v *Vault) Names(service, env string) []string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	var out []string
	for _, r := range v.secrets {
		if r.Service == service && r.Env == env {
			out = append(out, r.Name)
		}
	}
	sort.Strings(out)
	return out
}

// flush encrypts the whole secret set and persists it. Caller holds the lock.
func (v *Vault) flush() error {
	recs := make([]record, 0, len(v.secrets))
	for _, r := range v.secrets {
		recs = append(recs, r)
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
	return v.persist.Save(blob)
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
