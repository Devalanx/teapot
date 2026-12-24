// Package keychain keeps the vault passphrase in the OS keychain (Linux Secret
// Service, macOS Keychain, Windows Credential Manager) so `teapot mcp` and the
// desktop app can unlock without a plain-text file. One entry per data dir:
// service "teapot", account = the data dir's absolute path.
package keychain

import (
	"errors"
	"path/filepath"

	"github.com/zalando/go-keyring"
)

// Service is the keychain service name for every Teapot entry.
const Service = "teapot"

// ErrNotFound: no entry for this account.
var ErrNotFound = errors.New("keychain: no stored passphrase")

// Store is the keychain, behind an interface so tests use a fake.
type Store interface {
	Get(account string) (string, error) // ErrNotFound when absent
	Set(account, secret string) error
	Delete(account string) error // ErrNotFound when absent
}

// OS is the real OS keychain.
type OS struct{}

func (OS) Get(account string) (string, error) {
	s, err := keyring.Get(Service, account)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrNotFound
	}
	return s, err
}

func (OS) Set(account, secret string) error { return keyring.Set(Service, account, secret) }

func (OS) Delete(account string) error {
	err := keyring.Delete(Service, account)
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

// Default is the keychain the program uses; tests may replace it.
var Default Store = OS{}

// Account is the entry name for a data dir (its absolute, cleaned path).
func Account(dataDir string) string {
	if a, err := filepath.Abs(dataDir); err == nil {
		return a
	}
	return filepath.Clean(dataDir)
}

// Remember stores secret and reads it back; it fails unless the read-back
// matches, so a caller may then delete any other copy.
func Remember(s Store, account, secret string) error {
	if secret == "" {
		return errors.New("keychain: empty passphrase")
	}
	if err := s.Set(account, secret); err != nil {
		return err
	}
	got, err := s.Get(account)
	if err != nil {
		return err
	}
	if got != secret {
		return errors.New("keychain: stored value did not read back")
	}
	return nil
}

// Has reports whether an entry exists for account.
func Has(s Store, account string) bool {
	v, err := s.Get(account)
	return err == nil && v != ""
}

// Fake is an in-memory Store for tests.
type Fake struct {
	M      map[string]string
	SetErr error  // returned by Set when non-nil
	Mangle string // when set, Get returns this instead (simulates a bad read-back)
}

func (f *Fake) Get(account string) (string, error) {
	v, ok := f.M[account]
	if !ok {
		return "", ErrNotFound
	}
	if f.Mangle != "" {
		return f.Mangle, nil
	}
	return v, nil
}

func (f *Fake) Set(account, secret string) error {
	if f.SetErr != nil {
		return f.SetErr
	}
	if f.M == nil {
		f.M = map[string]string{}
	}
	f.M[account] = secret
	return nil
}

func (f *Fake) Delete(account string) error {
	if _, ok := f.M[account]; !ok {
		return ErrNotFound
	}
	delete(f.M, account)
	return nil
}
