package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckLocal(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, d := range []string{".ssh", ".config/teapot", "work"} {
		_ = os.MkdirAll(filepath.Join(home, d), 0o700)
	}
	for _, f := range []string{".ssh/id_ed25519", ".config/teapot/daemon.env", ".bashrc", "work/app.tar"} {
		_ = os.WriteFile(filepath.Join(home, f), []byte("x"), 0o600)
	}
	_ = os.Symlink(filepath.Join(home, ".ssh/id_ed25519"), filepath.Join(home, "work/innocent"))

	bad := []struct {
		p     string
		write bool
	}{
		{".ssh/id_ed25519", false}, {".config/teapot/daemon.env", false}, {"work/innocent", false},
		{".bashrc", true}, {".ssh/authorized_keys", true},
	}
	for _, b := range bad {
		if _, err := checkLocal(filepath.Join(home, b.p), b.write); err == nil {
			t.Errorf("%s (write=%v) must be refused", b.p, b.write)
		}
	}
	if _, err := checkLocal("/usr/local/bin/x", true); err == nil {
		t.Error("writes outside home and /tmp must be refused")
	}
	if _, err := checkLocal(filepath.Join(home, "work/app.tar"), false); err != nil {
		t.Errorf("normal upload refused: %v", err)
	}
	if _, err := checkLocal(filepath.Join(home, "work/new.tar"), true); err != nil {
		t.Errorf("normal download refused: %v", err)
	}
}
