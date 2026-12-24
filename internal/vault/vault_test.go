package vault

import (
	"path/filepath"
	"testing"
)

type recorder struct{ added []string }

func (r *recorder) Add(s string) { r.added = append(r.added, s) }

func TestOpenLocked(t *testing.T) {
	p := &MemPersister{}
	if v, err := Open(p, "pass-phrase", nil); err != nil || v.Set("s", "e", "N", "val") != nil {
		t.Fatal(err)
	}
	v := OpenLocked(p, nil)
	if !v.Locked() || v.Has("s", "e", "N") || v.Set("s", "e", "M", "x") != ErrSealed {
		t.Fatal("a vault opened locked must hide and refuse everything")
	}
	if v.Unlock("wrong") == nil || !v.Locked() {
		t.Fatal("wrong passphrase unlocked it")
	}
	if err := v.Unlock("pass-phrase"); err != nil || !v.Has("s", "e", "N") {
		t.Fatalf("unlock: %v", err)
	}
	empty := &MemPersister{}
	if err := OpenLocked(empty, nil).Unlock("first-comer"); err != ErrNoVault {
		t.Fatalf("unlock with nothing stored: %v, want ErrNoVault", err)
	}
	if b, _ := empty.Load(); len(b) != 0 {
		t.Fatal("OpenLocked created a vault")
	}
}

func TestSetGetHasNamesDelete(t *testing.T) {
	red := &recorder{}
	v, err := Open(&MemPersister{}, "pass-phrase", red)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Set("jira", "prod", "API_TOKEN", "tok-123"); err != nil {
		t.Fatal(err)
	}
	if got, ok := v.Get("jira", "prod", "API_TOKEN"); !ok || got != "tok-123" {
		t.Fatalf("get = %q,%v", got, ok)
	}
	if !v.Has("jira", "prod", "API_TOKEN") {
		t.Fatal("Has should be true")
	}
	if v.Has("jira", "dev", "API_TOKEN") {
		t.Fatal("different env must not share the secret")
	}
	v.Set("jira", "prod", "WEBHOOK", "wh-9")
	if got := v.Names("jira", "prod"); len(got) != 2 || got[0] != "API_TOKEN" || got[1] != "WEBHOOK" {
		t.Fatalf("names = %v", got)
	}
	// every stored value is registered with the redactor
	if len(red.added) < 2 {
		t.Fatalf("values not registered: %v", red.added)
	}
	if err := v.Delete("jira", "prod", "WEBHOOK"); err != nil {
		t.Fatal(err)
	}
	if v.Has("jira", "prod", "WEBHOOK") {
		t.Fatal("delete failed")
	}
}

func TestEmptyRejected(t *testing.T) {
	v, _ := Open(&MemPersister{}, "p", &recorder{})
	if err := v.Set("s", "e", "n", ""); err == nil {
		t.Fatal("empty value must be rejected")
	}
	if err := v.Set("", "e", "n", "x"); err == nil {
		t.Fatal("empty service must be rejected")
	}
}

func TestPersistAcrossReopen(t *testing.T) {
	p := &MemPersister{}
	v, _ := Open(p, "correct horse", &recorder{})
	v.Set("stripe", "dev", "SK", "sk_test_123")

	// reopen with the same passphrase → value survives, still redacted-registered
	red := &recorder{}
	v2, err := Open(p, "correct horse", red)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if got, ok := v2.Get("stripe", "dev", "SK"); !ok || got != "sk_test_123" {
		t.Fatalf("reopened value = %q,%v", got, ok)
	}
	found := false
	for _, a := range red.added {
		if a == "sk_test_123" {
			found = true
		}
	}
	if !found {
		t.Fatal("reopened value not re-registered with redactor")
	}
}

func TestWrongPassphraseFails(t *testing.T) {
	p := &MemPersister{}
	v, _ := Open(p, "right", &recorder{})
	v.Set("s", "e", "n", "v")
	if _, err := Open(p, "wrong", &recorder{}); err != ErrLocked {
		t.Fatalf("wrong passphrase should return ErrLocked, got %v", err)
	}
}

func TestEmptyPassphraseRejected(t *testing.T) {
	if _, err := Open(&MemPersister{}, "", &recorder{}); err == nil {
		t.Fatal("empty passphrase must be rejected")
	}
}

func TestFilePersisterRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.bin")
	v, err := Open(FilePersister{Path: path}, "pw", &recorder{})
	if err != nil {
		t.Fatal(err)
	}
	v.Set("a", "prod", "K", "secret-value")

	v2, err := Open(FilePersister{Path: path}, "pw", &recorder{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := v2.Get("a", "prod", "K"); got != "secret-value" {
		t.Fatalf("file round-trip failed: %q", got)
	}
}

func TestBlobIsEncrypted(t *testing.T) {
	p := &MemPersister{}
	v, _ := Open(p, "pw", &recorder{})
	v.Set("s", "e", "n", "PLAINTEXT_SECRET")
	if b, _ := p.Load(); contains(b, "PLAINTEXT_SECRET") {
		t.Fatal("secret appears in the persisted blob — not encrypted")
	}
}

func contains(hay []byte, needle string) bool {
	return len(needle) > 0 && len(hay) >= len(needle) && indexOf(hay, []byte(needle)) >= 0
}

func indexOf(h, n []byte) int {
	for i := 0; i+len(n) <= len(h); i++ {
		if string(h[i:i+len(n)]) == string(n) {
			return i
		}
	}
	return -1
}

// Two processes share one vault file: secrets set in one are visible to the other
// and never erased by the other's later save.
func TestVaultTwoProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.bin")
	a, err := Open(FilePersister{Path: path}, "pw", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(FilePersister{Path: path}, "pw", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Set("kittu", "root", "SSH_PASSWORD", "from-a"); err != nil {
		t.Fatal(err)
	}
	if err := b.Set("web", "deploy", "SSH_PASSWORD", "from-b"); err != nil {
		t.Fatal(err)
	}
	if v, ok := b.Get("kittu", "root", "SSH_PASSWORD"); !ok || v != "from-a" {
		t.Fatalf("b must see a's secret: %q %v", v, ok)
	}
	if v, ok := a.Get("web", "deploy", "SSH_PASSWORD"); !ok || v != "from-b" {
		t.Fatalf("a must see b's secret: %q %v", v, ok)
	}
	c, _ := Open(FilePersister{Path: path}, "pw", nil)
	if !c.Has("kittu", "root", "SSH_PASSWORD") || !c.Has("web", "deploy", "SSH_PASSWORD") {
		t.Fatal("a secret was clobbered on disk")
	}
}
