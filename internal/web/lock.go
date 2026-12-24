package web

import (
	"errors"
	"net/http"
	"os"

	"github.com/elitesoft/teapot/internal/keychain"
)

// Unlock is how the console reaches the keychain and the legacy passphrase file
// (PLAN_PHASE6 D1/D2). Zero value: no keychain, no legacy file.
type Unlock struct {
	Keychain   keychain.Store
	Account    string // keychain account (the data dir)
	LegacyFile string // the deprecated plain-text passphrase file
}

// SetUnlock wires the keychain and the legacy file into the console.
func (s *Server) SetUnlock(u Unlock) {
	s.mu.Lock()
	s.unlock = u
	s.mu.Unlock()
}

func (s *Server) unlockCfg() Unlock {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unlock
}

// lockDTO tells the console whether to show the unlock form and the
// plain-file warning.
type lockDTO struct {
	Locked     bool `json:"locked"`
	Keychain   bool `json:"keychain,omitempty"`    // a keychain entry exists (checked only while locked)
	LegacyFile bool `json:"legacy_file,omitempty"` // the passphrase sits in a plain file
}

func (s *Server) lockState() lockDTO {
	u := s.unlockCfg()
	d := lockDTO{Locked: s.eng.Locked()}
	if d.Locked && u.Keychain != nil {
		d.Keychain = keychain.Has(u.Keychain, u.Account)
	}
	if u.LegacyFile != "" {
		_, d.LegacyFile = keychain.ReadLegacy(u.LegacyFile)
	}
	return d
}

// handleUnlock unlocks an idle-locked vault with a typed passphrase, or with the
// keychain entry when Keychain is set (the human clicked "Use keychain").
func (s *Server) handleUnlock(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Passphrase string
		Keychain   bool
	}
	if !decode(w, r, &b) {
		return
	}
	pass := b.Passphrase
	if b.Keychain {
		u := s.unlockCfg()
		if u.Keychain == nil {
			http.Error(w, "no keychain", http.StatusBadRequest)
			return
		}
		p, err := u.Keychain.Get(u.Account)
		if err != nil {
			http.Error(w, "no passphrase in the keychain", http.StatusBadRequest)
			return
		}
		pass = p
	}
	if err := s.eng.Unlock(pass); err != nil {
		http.Error(w, "wrong passphrase", http.StatusUnauthorized)
		return
	}
	ok(w)
}

// handlePassphraseToKeychain moves the plain-file passphrase into the keychain.
// The file is changed only after the passphrase is checked against the vault,
// stored, and read back identical.
func (s *Server) handlePassphraseToKeychain(w http.ResponseWriter, _ *http.Request) {
	if err := s.moveToKeychain(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ok(w)
}

func (s *Server) moveToKeychain() error {
	u := s.unlockCfg()
	if u.Keychain == nil || u.LegacyFile == "" {
		return errors.New("no keychain available")
	}
	pass, found := keychain.ReadLegacy(u.LegacyFile)
	if !found {
		return errors.New("no passphrase file")
	}
	if !s.eng.VerifyPassphrase(pass) {
		return errors.New("the passphrase in the file doesn't open this vault — fix or delete the file by hand")
	}
	if err := keychain.Remember(u.Keychain, u.Account, pass); err != nil {
		return errors.New("couldn't store it in the keychain (the file was kept): " + err.Error())
	}
	if err := keychain.RemoveLegacy(u.LegacyFile); err != nil && !os.IsNotExist(err) {
		return errors.New("stored in the keychain, but couldn't delete the file: " + err.Error())
	}
	return nil
}
