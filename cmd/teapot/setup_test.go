package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// setup keeps the user's own settings and is safe to re-run (no duplicate hook/rules).
func TestMergeSettingsKeepsAndIsIdempotent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "settings.json")
	os.WriteFile(p, []byte(`{"model":"x","permissions":{"deny":["Read(/a)"]}}`), 0o600)
	for i := 0; i < 2; i++ {
		if err := mergeSettings(p, "python3 ~/.claude/hooks/teapot-guard.py", "/opt/bin/teapot"); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(p)
	var s map[string]any
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if s["model"] != "x" || !strings.Contains(string(b), `"Read(/a)"`) || !strings.Contains(string(b), `"Edit(/opt/bin/teapot)"`) {
		t.Fatalf("user settings lost or binary rule missing: %s", b)
	}
	if n := strings.Count(string(b), "teapot-guard.py\""); n != 1 {
		t.Fatalf("hook added %d times", n)
	}
	if n := strings.Count(string(b), `"Edit(/opt/bin/teapot)"`); n != 1 {
		t.Fatalf("deny rule added %d times", n)
	}
}

func TestStablePathPrefersLinkOnPath(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "Cellar", "teapot")
	if err := os.MkdirAll(filepath.Dir(real), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(real, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(bin, "teapot")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if got := stablePath(real); got != link {
		t.Fatalf("stablePath = %q, want %q", got, link)
	}
	t.Setenv("PATH", t.TempDir())
	if got := stablePath(real); got != real {
		t.Fatalf("no teapot on PATH: stablePath = %q, want %q", got, real)
	}
}

// The menu entry must not point into a package's versioned folder.
func TestDesktopEntryUsesThemeIcon(t *testing.T) {
	home, src := t.TempDir(), filepath.Join(t.TempDir(), "icon.png")
	if err := os.WriteFile(src, []byte("png"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeDesktopEntry(home, "/usr/bin/teapot", src); err != nil {
		t.Fatal(err)
	}
	e, _ := os.ReadFile(filepath.Join(home, ".local/share/applications/teapot.desktop"))
	if !strings.Contains(string(e), "\nIcon=teapot\n") {
		t.Fatalf("entry:\n%s", e)
	}
	if b, err := os.ReadFile(filepath.Join(home, ".local/share/icons/hicolor/512x512/apps/teapot.png")); err != nil || string(b) != "png" {
		t.Fatalf("icon not copied: %v", err)
	}
}
