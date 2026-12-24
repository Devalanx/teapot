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
