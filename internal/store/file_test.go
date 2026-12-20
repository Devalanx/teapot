package store

import (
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
