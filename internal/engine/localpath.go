package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// checkLocal guards the local side of ssh_copy. An agent must not be able to ship
// Teapot's own vault or passphrase, SSH keys or cloud credentials to a server (and
// read them there), nor overwrite the agent's settings, binaries or shell startup
// files. Symlinks are resolved first so a link can't smuggle a path past the rules.
// write=true is a download target: it must also sit under $HOME or /tmp.
func checkLocal(path string, write bool) (string, error) {
	real := path
	if write {
		dir, err := filepath.EvalSymlinks(filepath.Dir(path))
		if err != nil {
			return "", err
		}
		real = filepath.Join(dir, filepath.Base(path))
		if fi, err := os.Lstat(real); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%s is a symlink — refusing to write through it", path)
		}
	} else if r, err := filepath.EvalSymlinks(path); err == nil {
		real = r
	} else {
		return "", err
	}

	home, _ := os.UserHomeDir()
	if h, err := filepath.EvalSymlinks(home); err == nil {
		home = h // same normal form as real
	}
	denied := []string{"/proc", "/sys", "/dev", "/etc/shadow", "/etc/sudoers", "/etc/ssh"}
	if d := os.Getenv("TEAPOT_DIR"); d != "" {
		denied = append(denied, d)
	}
	// Compare in fold form where the file system ignores case (Windows), so a
	// differently-cased path can't slip past the rules.
	cmp, cmpHome := foldPath(real), foldPath(home)
	if home != "" {
		// every dotfile/dot-dir directly in $HOME: .ssh, .config (Teapot's vault),
		// .claude, .local/bin, .aws, .kube, .gnupg, .netrc, .bashrc, histories …
		if rel, err := filepath.Rel(cmpHome, cmp); err == nil && rel != "." && !strings.HasPrefix(rel, "..") &&
			strings.HasPrefix(strings.Split(rel, string(filepath.Separator))[0], ".") {
			return "", fmt.Errorf("%s is in a protected location (dotfiles and dot-folders in your home: keys, credentials, settings) — Teapot won't copy it", path)
		}
	}
	for _, d := range denied {
		d = foldPath(d)
		if cmp == d || strings.HasPrefix(cmp, d+string(filepath.Separator)) {
			return "", fmt.Errorf("%s is in a protected location — Teapot won't copy it", path)
		}
	}
	if write {
		ok := real == "/tmp" || strings.HasPrefix(real, "/tmp/")
		if home != "" && strings.HasPrefix(cmp, cmpHome+string(filepath.Separator)) {
			ok = true
		}
		if !ok {
			return "", fmt.Errorf("%s: downloads may only land under your home folder or /tmp", path)
		}
	}
	return real, nil
}

// foldPath is the form paths are compared in: lower-cased on Windows, whose file
// system ignores case; unchanged elsewhere.
func foldPath(p string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(p)
	}
	return p
}
