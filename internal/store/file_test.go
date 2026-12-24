package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/policy"
)

func TestFilePersistsAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	f, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f.UpsertEnv("jira", Env{Name: "prod", Hosts: []string{"api.x"}, Access: policy.Guarded})
	f.AppendActivity(Activity{Code: "jira.myself", Service: "jira", Env: "prod", Method: "GET", Status: 200, Success: true, At: time.Unix(1, 0)})

	f2, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := f2.GetEnv("jira", "prod")
	if !ok || e.Access != policy.Guarded || len(e.Hosts) != 1 {
		t.Fatalf("env not persisted: %+v ok=%v", e, ok)
	}
	a, ok := f2.LatestSuccess("jira.myself")
	if !ok || a.Status != 200 {
		t.Fatalf("activity not persisted: %+v", a)
	}
	// ids continue (don't collide after reopen)
	id, _ := f2.AppendActivity(Activity{Code: "c", Success: true, At: time.Unix(2, 0)})
	if id != 2 {
		t.Fatalf("nextID not restored: got %d", id)
	}
}

func TestOpenFileAbsentStartsEmpty(t *testing.T) {
	f, err := OpenFile(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.ListServices()) != 0 {
		t.Fatal("absent file should start empty")
	}
}

// Release notes: the first start of this release keeps a copy of store.json for rollback.
func TestOpenFileKeepsRollbackBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")
	first := []byte(`{"services":{}}`)
	if err := os.WriteFile(path, first, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFile(path); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path + ".bak-" + BackupTag)
	if err != nil || string(b) != string(first) {
		t.Fatalf("backup: %q %v", b, err)
	}
	_ = os.WriteFile(path, []byte(`{"services":{"a":{"name":"a","envs":{}}}}`), 0o600)
	if _, err := OpenFile(path); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path + ".bak-" + BackupTag); string(b) != string(first) {
		t.Fatal("the backup is written once and never replaced")
	}
	fresh := filepath.Join(t.TempDir(), "store.json")
	if _, err := OpenFile(fresh); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fresh + ".bak-" + BackupTag); !os.IsNotExist(err) {
		t.Fatal("no backup without a store")
	}
}

func TestUIPrefsSurviveReopen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "store.json")
	f, err := OpenFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.SetUIPref("theme", "light"); err != nil {
		t.Fatal(err)
	}
	if err := f.SetUIPref("cur", "web"); err != nil {
		t.Fatal(err)
	}
	if err := f.SetUIPref("cur", ""); err != nil { // empty removes
		t.Fatal(err)
	}
	g, err := OpenFile(p)
	if err != nil {
		t.Fatal(err)
	}
	got := g.UIPrefs()
	if got["theme"] != "light" || len(got) != 1 {
		t.Fatalf("prefs after reopen = %v", got)
	}
}
