package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/engine"
	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/redact"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/vault"
)

// hardenedServer is the daemon's console over a vault that starts locked.
func hardenedServer(t *testing.T) (*Server, *httptest.Server, *engine.Engine, *time.Time) {
	t.Helper()
	p := &vault.MemPersister{}
	if _, err := vault.Open(p, "right horse battery", nil); err != nil {
		t.Fatal(err)
	}
	red := redact.New()
	eng := engine.New(engine.Config{Store: store.NewMemory(), Vault: vault.OpenLocked(p, red), Redactor: red, Executor: httpexec.New()})
	s := NewHardened(eng)
	now := time.Unix(1_800_000_000, 0)
	s.login.now = func() time.Time { return now }
	ts := httptest.NewServer(s.mux)
	t.Cleanup(ts.Close)
	return s, ts, eng, &now
}

func login(t *testing.T, ts *httptest.Server, pass string) (int, string) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"passphrase": pass})
	r, err := http.Post(ts.URL+"/api/login", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var out struct{ Token string }
	if r.StatusCode == 200 {
		_ = json.NewDecoder(r.Body).Decode(&out)
	}
	return r.StatusCode, out.Token
}

func TestHardenedLogin(t *testing.T) {
	s, ts, eng, now := hardenedServer(t)
	if !eng.Locked() {
		t.Fatal("the daemon must start locked")
	}
	if r := do(t, ts, "", "GET", "/api/state", nil); r.StatusCode != 401 {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	var mode struct{ Hardened, Locked bool }
	r := do(t, ts, "", "GET", "/api/mode", nil)
	_ = json.NewDecoder(r.Body).Decode(&mode)
	r.Body.Close()
	if !mode.Hardened || !mode.Locked {
		t.Fatalf("mode = %+v", mode)
	}

	// Not JSON (a cross-site form): refused before any check.
	if r, _ := http.Post(ts.URL+"/api/login", "text/plain", strings.NewReader(`{"passphrase":"x"}`)); r.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain: %d", r.StatusCode)
	}

	// Wrong passphrases: rejected, with growing waits in between and at most 5 a minute.
	step := func(d time.Duration) { *now = now.Add(d) }
	if c, tok := login(t, ts, "wrong"); c != 401 || tok != "" {
		t.Fatalf("wrong: %d %q", c, tok)
	}
	if c, _ := login(t, ts, "right horse battery"); c != 429 {
		t.Fatalf("right one inside the backoff: %d, want 429", c)
	}
	for _, wait := range []time.Duration{1, 2, 4, 8} { // 2^(n-1) s after n failures
		step(wait*time.Second - time.Millisecond)
		if c, _ := login(t, ts, "wrong"); c != 429 {
			t.Fatalf("before the %v backoff ends: %d", wait, c)
		}
		step(time.Millisecond)
		if c, _ := login(t, ts, "wrong"); c != 401 {
			t.Fatalf("after %v: %d", wait, c)
		}
	}
	step(16 * time.Second) // backoff over, but 5 tries already this minute
	if c, _ := login(t, ts, "right horse battery"); c != 429 {
		t.Fatalf("6th try in a minute: %d, want 429", c)
	}
	if !eng.Locked() {
		t.Fatal("unlocked by a refused try")
	}

	step(time.Minute)
	c, tok := login(t, ts, "right horse battery")
	if c != 200 || tok != s.Token() {
		t.Fatalf("right passphrase: %d %q", c, tok)
	}
	if eng.Locked() {
		t.Fatal("login didn't unlock the vault")
	}
	if r := do(t, ts, tok, "GET", "/api/state", nil); r.StatusCode != 200 {
		t.Fatalf("token from login: %d", r.StatusCode)
	}
	// Unlocked: logging in still needs the passphrase.
	if c, _ := login(t, ts, "wrong"); c != 401 {
		t.Fatalf("wrong while unlocked: %d", c)
	}
}

func TestHardenedNoLaunchCodes(t *testing.T) {
	s, ts, _, _ := hardenedServer(t)
	if u := s.LaunchURL(); strings.Contains(u, "c=") {
		t.Fatalf("hardened launch URL carries a code: %q", u)
	}
	if len(s.codes) != 0 {
		t.Fatal("hardened server minted a launch code")
	}
	s.codes["0123456789abcdef0123456789abcdef"] = time.Now().Add(time.Minute) // even a planted one
	r := do(t, ts, "", "POST", "/api/session", map[string]string{"code": "0123456789abcdef0123456789abcdef"})
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("/api/session in hardened mode: %d", r.StatusCode)
	}
}

func TestHardenedLoginNeverCreatesVault(t *testing.T) {
	red := redact.New()
	p := &vault.MemPersister{}
	eng := engine.New(engine.Config{Store: store.NewMemory(), Vault: vault.OpenLocked(p, red), Redactor: red, Executor: httpexec.New()})
	ts := httptest.NewServer(NewHardened(eng).mux)
	defer ts.Close()
	if c, tok := login(t, ts, "first comer picks it"); c != http.StatusConflict || tok != "" {
		t.Fatalf("login with no vault: %d %q", c, tok)
	}
	if b, _ := p.Load(); len(b) != 0 || !eng.Locked() {
		t.Fatal("a login created the vault")
	}
}

func TestNormalModeHasNoPassphraseLogin(t *testing.T) {
	_, ts, _ := testServer(t)
	if c, _ := login(t, ts, "pw"); c != http.StatusNotFound {
		t.Fatalf("/api/login in normal mode: %d", c)
	}
}
