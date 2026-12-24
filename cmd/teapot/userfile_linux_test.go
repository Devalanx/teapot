package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenUserFileRefusesSymlinksAndOthersFiles(t *testing.T) {
	dir := t.TempDir()
	own := filepath.Join(dir, "data.bin")
	if err := os.WriteFile(own, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	me := uint32(os.Getuid())
	f, err := openUserFile(own, me)
	if err != nil {
		t.Fatalf("own regular file must open: %v", err)
	}
	f.Close()
	link := filepath.Join(dir, "store.json")
	if err := os.Symlink("/etc/passwd", link); err != nil {
		t.Fatal(err)
	}
	if f, err := openUserFile(link, me); err == nil {
		f.Close()
		t.Fatal("a symlink must be refused")
	}
	if f, err := openUserFile(own, me+1); err == nil {
		f.Close()
		t.Fatal("a file owned by someone else must be refused")
	}
	if f, err := openUserFile(dir, me); err == nil {
		f.Close()
		t.Fatal("a directory must be refused")
	}
}
