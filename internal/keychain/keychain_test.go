package keychain

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestOSWithMock(t *testing.T) {
	keyring.MockInit()
	var s Store = OS{}
	if _, err := s.Get("/d"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty Get: %v", err)
	}
	if err := Remember(s, "/d", "pass-1"); err != nil {
		t.Fatal(err)
	}
	if !Has(s, "/d") || Has(s, "/other") {
		t.Fatal("Has wrong")
	}
	if err := s.Delete("/d"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("/d"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete: %v", err)
	}
}

func TestRememberChecksReadBack(t *testing.T) {
	f := &Fake{Mangle: "other"}
	if err := Remember(f, "/d", "pass"); err == nil {
		t.Fatal("Remember accepted a mismatched read-back")
	}
	if err := Remember(&Fake{}, "/d", ""); err == nil {
		t.Fatal("Remember stored an empty passphrase")
	}
}

func TestLegacyFile(t *testing.T) {
	dir := t.TempDir()
	p := LegacyFile(dir)
	if _, ok := ReadLegacy(p); ok {
		t.Fatal("read a missing file")
	}
	os.WriteFile(p, []byte("OTHER=1\n"+legacyKey+"s3cret\n"), 0o600)
	if v, ok := ReadLegacy(p); !ok || v != "s3cret" {
		t.Fatalf("ReadLegacy = %q %v", v, ok)
	}
	if err := RemoveLegacy(p); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadLegacy(p); ok {
		t.Fatal("passphrase line still there")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("other lines were deleted too")
	}
	os.WriteFile(p, []byte(legacyKey+"s3cret\n"), 0o600)
	if err := RemoveLegacy(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("file with only the passphrase not deleted")
	}
	if a := Account("x"); !filepath.IsAbs(a) {
		t.Fatalf("Account not absolute: %q", a)
	}
}
