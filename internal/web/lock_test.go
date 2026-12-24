package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/elitesoft/teapot/internal/keychain"
)

func writeLegacy(t *testing.T, pass string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "legacy.env")
	if err := os.WriteFile(p, []byte("TEAPOT_"+"PASSPHRASE="+pass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPassphraseToKeychain(t *testing.T) {
	s, ts, _ := testServer(t)
	file := writeLegacy(t, "pw")
	kc := &keychain.Fake{}
	s.SetUnlock(Unlock{Keychain: kc, Account: "/data", LegacyFile: file})

	// The console warns while the file exists.
	var st struct{ Lock lockDTO }
	r := do(t, ts, s.Token(), "GET", "/api/state", nil)
	_ = json.NewDecoder(r.Body).Decode(&st)
	r.Body.Close()
	if !st.Lock.LegacyFile || st.Lock.Locked {
		t.Fatalf("lock state = %+v, want legacy_file", st.Lock)
	}

	// No token: refused, nothing changes.
	if r := do(t, ts, "", "POST", "/api/passphrase-to-keychain", map[string]any{}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	if _, err := os.Stat(file); err != nil || len(kc.M) != 0 {
		t.Fatal("changed without the token")
	}

	// Keychain store fails: the file stays.
	kc.SetErr = errors.New("no secret service")
	if r := do(t, ts, s.Token(), "POST", "/api/passphrase-to-keychain", map[string]any{}); r.StatusCode == 200 {
		t.Fatal("reported success although the keychain failed")
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal("file deleted although the keychain store failed")
	}

	// Read-back mismatch: the file stays.
	kc.SetErr, kc.Mangle = nil, "something-else"
	if r := do(t, ts, s.Token(), "POST", "/api/passphrase-to-keychain", map[string]any{}); r.StatusCode == 200 {
		t.Fatal("reported success although the read-back differed")
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal("file deleted although the read-back differed")
	}

	// Verified store: the file is gone, the keychain holds the passphrase.
	kc.Mangle = ""
	if r := do(t, ts, s.Token(), "POST", "/api/passphrase-to-keychain", map[string]any{}); r.StatusCode != 200 {
		t.Fatalf("move: %d", r.StatusCode)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("file not deleted after a verified store")
	}
	if kc.M["/data"] != "pw" {
		t.Fatal("keychain doesn't hold the passphrase")
	}
}

// A file whose passphrase doesn't open the vault is never moved.
func TestPassphraseToKeychainWrongPassphrase(t *testing.T) {
	s, ts, _ := testServer(t)
	file := writeLegacy(t, "not-the-vault-pass")
	kc := &keychain.Fake{}
	s.SetUnlock(Unlock{Keychain: kc, Account: "/data", LegacyFile: file})
	if r := do(t, ts, s.Token(), "POST", "/api/passphrase-to-keychain", map[string]any{}); r.StatusCode == 200 {
		t.Fatal("moved a passphrase that doesn't open the vault")
	}
	if _, err := os.Stat(file); err != nil || len(kc.M) != 0 {
		t.Fatal("changed something for a wrong passphrase")
	}
}

func TestConsoleUnlock(t *testing.T) {
	s, ts, eng := testServer(t)
	kc := &keychain.Fake{M: map[string]string{"/data": "pw"}}
	s.SetUnlock(Unlock{Keychain: kc, Account: "/data"})
	eng.Lock()

	var st struct{ Lock lockDTO }
	r := do(t, ts, s.Token(), "GET", "/api/state", nil)
	_ = json.NewDecoder(r.Body).Decode(&st)
	r.Body.Close()
	if !st.Lock.Locked || !st.Lock.Keychain {
		t.Fatalf("lock state = %+v, want locked with a keychain entry", st.Lock)
	}
	if r := do(t, ts, "", "POST", "/api/unlock", map[string]any{"passphrase": "pw"}); r.StatusCode != http.StatusUnauthorized || !eng.Locked() {
		t.Fatal("unlocked without the token")
	}
	if r := do(t, ts, s.Token(), "POST", "/api/unlock", map[string]any{"passphrase": "nope"}); r.StatusCode != http.StatusUnauthorized || !eng.Locked() {
		t.Fatal("unlocked with a wrong passphrase")
	}
	if r := do(t, ts, s.Token(), "POST", "/api/unlock", map[string]any{"keychain": true}); r.StatusCode != 200 || eng.Locked() {
		t.Fatalf("keychain unlock: %d", r.StatusCode)
	}
	eng.Lock()
	if r := do(t, ts, s.Token(), "POST", "/api/unlock", map[string]any{"passphrase": "pw"}); r.StatusCode != 200 || eng.Locked() {
		t.Fatalf("passphrase unlock: %d", r.StatusCode)
	}
}
