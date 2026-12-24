package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/policy"
)

func TestServicesAndEnvs(t *testing.T) {
	m := NewMemory()
	if _, err := m.UpsertService("jira"); err != nil {
		t.Fatal(err)
	}
	for _, e := range DefaultEnvs() {
		if err := m.UpsertEnv("jira", e); err != nil {
			t.Fatal(err)
		}
	}
	e, ok := m.GetEnv("jira", "prod")
	if !ok || e.Access != policy.Ask {
		t.Fatalf("prod env = %+v ok=%v", e, ok)
	}
	// update prod with a host allowlist
	m.UpsertEnv("jira", Env{Name: "prod", Hosts: []string{"elitesoft.atlassian.net"}, Access: policy.Guarded})
	e, _ = m.GetEnv("jira", "prod")
	if len(e.Hosts) != 1 || e.Access != policy.Guarded {
		t.Fatalf("env not updated: %+v", e)
	}
	// seeded local must still be there (upsert of prod doesn't wipe siblings)
	if _, ok := m.GetEnv("jira", "local"); !ok {
		t.Fatal("sibling env lost")
	}
}

func TestGetServiceIsACopy(t *testing.T) {
	m := NewMemory()
	m.UpsertEnv("s", Env{Name: "dev", Hosts: []string{"a"}, Access: policy.Open})
	got, _ := m.GetService("s")
	got.Envs["dev"] = Env{Name: "dev", Hosts: []string{"evil"}} // mutate the copy
	again, _ := m.GetEnv("s", "dev")
	if len(again.Hosts) != 1 || again.Hosts[0] != "a" {
		t.Fatal("GetService returned a live reference — internal state was mutated")
	}
}

func TestActivityAppendAndRecall(t *testing.T) {
	m := NewMemory()
	id, _ := m.AppendActivity(Activity{Code: "jira.myself", Service: "jira", Env: "prod", Method: "GET", Status: 200, Success: true, At: time.Unix(1, 0)})
	got, ok := m.GetActivity(id)
	if !ok || got.Code != "jira.myself" {
		t.Fatalf("recall by id failed: %+v", got)
	}
	m.AppendActivity(Activity{Code: "jira.issues", Service: "jira", Env: "dev", Method: "POST", Status: 201, Success: true, At: time.Unix(2, 0)})
	// newest-first, filtered by service
	list := m.ListActivity(ActivityFilter{Service: "jira"})
	if len(list) != 2 || list[0].Code != "jira.issues" {
		t.Fatalf("list order/filter wrong: %+v", list)
	}
	if got := m.ListActivity(ActivityFilter{Env: "prod"}); len(got) != 1 {
		t.Fatalf("env filter: %d", len(got))
	}
}

func TestLatestSuccessIsCanonical(t *testing.T) {
	m := NewMemory()
	m.AppendActivity(Activity{Code: "c", Method: "GET", URL: "v1", Status: 200, Success: true, At: time.Unix(1, 0)})
	m.AppendActivity(Activity{Code: "c", Method: "GET", URL: "v2", Status: 500, Success: false, At: time.Unix(2, 0)}) // a later failure
	m.AppendActivity(Activity{Code: "c", Method: "GET", URL: "v3", Status: 200, Success: true, At: time.Unix(3, 0)})  // newest success

	a, ok := m.LatestSuccess("c")
	if !ok || a.URL != "v3" {
		t.Fatalf("latest success should be v3, got %+v ok=%v", a, ok)
	}
	if _, ok := m.LatestSuccess("missing"); ok {
		t.Fatal("unknown code should report no success")
	}
}

func TestLatestSuccessIgnoresFailuresOnly(t *testing.T) {
	m := NewMemory()
	m.AppendActivity(Activity{Code: "x", Status: 500, Success: false, At: time.Unix(1, 0)})
	if _, ok := m.LatestSuccess("x"); ok {
		t.Fatal("a code with only failures has no canonical definition")
	}
}

// Two Teapot processes share one store file: neither may wipe the other's changes,
// and each sees the other's writes.
func TestFileTwoProcessesDontClobber(t *testing.T) {
	path := t.TempDir() + "/store.json"
	a, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.UpsertService("kittu"); err != nil {
		t.Fatal(err)
	}
	a.UpsertEnv("kittu", Env{Name: "root", SSH: &SSHEndpoint{Addr: "100.65.9.26:22", User: "root", HostKey: "k"}})
	if _, err := b.UpsertService("other"); err != nil { // b's in-memory copy predates kittu
		t.Fatal(err)
	}
	if _, ok := b.GetService("kittu"); !ok {
		t.Fatal("b must see a's server")
	}
	if _, ok := a.GetService("other"); !ok {
		t.Fatal("a must see b's server")
	}
	c, _ := OpenFile(path) // a fresh process sees both
	if _, ok := c.GetEnv("kittu", "root"); !ok {
		t.Fatal("kittu was clobbered on disk")
	}
	ia, _ := a.AppendActivity(Activity{Code: "x"})
	ib, _ := b.AppendActivity(Activity{Code: "y"})
	if ia == ib {
		t.Fatalf("activity ids collide across processes: %d", ia)
	}
}

// Old store.json (no "via") still loads; a via round-trips (spec AC-49, Via part);
// a returned env never shares Via with the store.
func TestEnvViaJSON(t *testing.T) {
	var old Env
	if err := json.Unmarshal([]byte(`{"name":"ops","hosts":[],"ssh":{"addr":"b:22","user":"ops","host_key":"k"}}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.SSH == nil || old.SSH.Via != nil {
		t.Fatalf("old env: %+v", old.SSH)
	}
	in := Env{Name: "deploy", SSH: &SSHEndpoint{Addr: "t:22", User: "deploy", HostKey: "k", Via: &ViaRef{Service: "bastion", Env: "ops"}}}
	b, _ := json.Marshal(in)
	var out Env
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.SSH.Via == nil || *out.SSH.Via != (ViaRef{Service: "bastion", Env: "ops"}) {
		t.Fatalf("via lost: %s", b)
	}
	if out.SSH.Via.String() != "bastion/ops" {
		t.Fatal(out.SSH.Via.String())
	}

	m := NewMemory()
	m.UpsertService("app")
	m.UpsertEnv("app", in)
	got, _ := m.GetEnv("app", "deploy")
	got.SSH.Via.Service = "changed"
	if again, _ := m.GetEnv("app", "deploy"); again.SSH.Via.Service != "bastion" {
		t.Fatal("a returned env shares Via with the store")
	}
}

// AC-49: a store.json from the current release (no "db") loads; a DB endpoint round-trips.
func TestEnvDBJSON(t *testing.T) {
	var old Env
	if err := json.Unmarshal([]byte(`{"name":"prod","hosts":[]}`), &old); err != nil || old.DB != nil {
		t.Fatalf("old env: %+v %v", old, err)
	}
	in := Env{Name: "app_ro", Hosts: []string{}, DB: &DBEndpoint{Engine: "postgres", Addr: "db:5432", Database: "shop", User: "app_ro",
		TLS: "verify-full", CertPin: "ab", ReadOnly: []string{"CALL r"}, Via: &ViaRef{Service: "bastion", Env: "ops"}}}
	b, _ := json.Marshal(in)
	var out Env
	if err := json.Unmarshal(b, &out); err != nil || out.DB == nil || *out.DB.Via != *in.DB.Via || out.DB.ReadOnly[0] != "CALL r" {
		t.Fatalf("round trip: %s → %+v", b, out.DB)
	}
}

// AC-51: one endpoint kind per env; the store hands out copies.
func TestUpsertEnvOneKind(t *testing.T) {
	m := NewMemory()
	err := m.UpsertEnv("x", Env{Name: "e", SSH: &SSHEndpoint{Addr: "h", User: "u"}, DB: &DBEndpoint{Engine: "postgres", Addr: "h:5432", User: "u"}})
	if err == nil || !strings.Contains(err.Error(), "one kind of endpoint") {
		t.Fatalf("two kinds must be refused: %v", err)
	}
	db := &DBEndpoint{Engine: "postgres", Addr: "h:5432", User: "u", Via: &ViaRef{Service: "b", Env: "o"}}
	if err := m.UpsertEnv("x", Env{Name: "e", DB: db}); err != nil {
		t.Fatal(err)
	}
	db.Via.Env = "changed"
	got, _ := m.GetEnv("x", "e")
	got.DB.ReadOnly = append(got.DB.ReadOnly, "X")
	got.DB.Via.Env = "changed too"
	again, _ := m.GetEnv("x", "e")
	if again.DB.Via.Env != "o" || len(again.DB.ReadOnly) != 0 {
		t.Fatalf("store shares the endpoint: %+v", again.DB)
	}
	s, _ := m.GetService("x")
	s.Envs["e"].DB.Via.Env = "via clone"
	if again, _ = m.GetEnv("x", "e"); again.DB.Via.Env != "o" {
		t.Fatal("GetService shares the endpoint")
	}
	for _, bad := range []Env{
		{Name: "e2", SSH: &SSHEndpoint{Addr: "h", User: "u"}, WinRM: &WinRMEndpoint{Addr: "h:5986", User: "u"}},
		{Name: "e3", DB: &DBEndpoint{Engine: "postgres", Addr: "h:5432", User: "u"}, WinRM: &WinRMEndpoint{Addr: "h:5986", User: "u"}},
	} {
		if err := m.UpsertEnv("x", bad); err == nil || !strings.Contains(err.Error(), "SSH, WinRM or database") {
			t.Fatalf("two kinds must be refused: %v", err)
		}
	}
	w := &WinRMEndpoint{Addr: "h:5986", User: "u", ReadOnly: []string{}, Via: &ViaRef{Service: "b", Env: "o"}}
	if err := m.UpsertEnv("x", Env{Name: "w", WinRM: w}); err != nil {
		t.Fatal(err)
	}
	w.Via.Env = "changed"
	gw, _ := m.GetEnv("x", "w")
	gw.WinRM.Via.Env = "changed too"
	if again, _ := m.GetEnv("x", "w"); again.WinRM.Via.Env != "o" {
		t.Fatalf("store shares the WinRM endpoint: %+v", again.WinRM)
	}
	s, _ = m.GetService("x")
	s.Envs["w"].WinRM.Via.Env = "via clone"
	if again, _ := m.GetEnv("x", "w"); again.WinRM.Via.Env != "o" {
		t.Fatal("GetService shares the WinRM endpoint")
	}
}

// AC-49: old JSON loads; a WinRM endpoint round-trips.
func TestEnvWinRMJSON(t *testing.T) {
	var old Env
	if err := json.Unmarshal([]byte(`{"name":"prod","hosts":[]}`), &old); err != nil || old.WinRM != nil {
		t.Fatalf("old env: %+v %v", old, err)
	}
	in := Env{Name: "admin", Hosts: []string{}, WinRM: &WinRMEndpoint{Addr: "win:5986", User: `CORP\admin`, CertPin: "ab",
		ReadOnly: []string{"Show-Report"}, Via: &ViaRef{Service: "bastion", Env: "ops"}}}
	b, _ := json.Marshal(in)
	var out Env
	if err := json.Unmarshal(b, &out); err != nil || out.WinRM == nil || out.WinRM.User != `CORP\admin` || *out.WinRM.Via != *in.WinRM.Via {
		t.Fatalf("round trip: %s → %+v", b, out.WinRM)
	}
	if !out.HasEndpoint() || old.HasEndpoint() {
		t.Fatal("HasEndpoint")
	}
}

// AC-49: an env without API settings round-trips unchanged; API settings and the
// new injection fields persist.
func TestEnvAPIJSON(t *testing.T) {
	old := []byte(`{"name":"prod","hosts":["api.x"],"access":1}`)
	var e Env
	if err := json.Unmarshal(old, &e); err != nil || e.API != nil {
		t.Fatalf("%+v %v", e, err)
	}
	if b, _ := json.Marshal(e); strings.Contains(string(b), `"api"`) {
		t.Fatalf("an env without API settings must not write them: %s", b)
	}
	e.API = &APIOptions{Pins: map[string]string{"api.x": strings.Repeat("ab", 32)}, ClientCert: true,
		Via: &ViaRef{Service: "bastion", Env: "ops"}, ReadPaths: []string{"/search"}, GraphQLPaths: []string{"/gql"}}
	b, _ := json.Marshal(e)
	var back Env
	if err := json.Unmarshal(b, &back); err != nil || back.API == nil || back.API.Pins["api.x"] == "" || !back.API.ClientCert ||
		back.API.Via.Env != "ops" || back.API.ReadPaths[0] != "/search" || back.API.GraphQLPaths[0] != "/gql" {
		t.Fatalf("%s → %+v", b, back.API)
	}
	in := Injection{Mode: "oauth2_cc", Key: "cid", Secret: "OAUTH_CLIENT_SECRET", TokenURL: "https://login.x/token", Scope: "read", ClientAuth: "basic"}
	b, _ = json.Marshal(in)
	var inBack Injection
	if json.Unmarshal(b, &inBack) != nil || inBack != in {
		t.Fatalf("%s", b)
	}
}

// GetEnv hands out a copy: changing the returned API settings doesn't touch the store.
func TestGetEnvCopiesAPI(t *testing.T) {
	m := NewMemory()
	_, _ = m.UpsertService("api")
	if err := m.UpsertEnv("api", Env{Name: "prod", Hosts: []string{"api.x"},
		API: &APIOptions{Pins: map[string]string{"api.x": "p"}, ReadPaths: []string{"/a"}, Via: &ViaRef{Service: "b", Env: "o"}}}); err != nil {
		t.Fatal(err)
	}
	got, _ := m.GetEnv("api", "prod")
	got.API.Pins["api.x"] = "changed"
	got.API.ReadPaths[0] = "/changed"
	got.API.Via.Env = "changed"
	again, _ := m.GetEnv("api", "prod")
	if again.API.Pins["api.x"] != "p" || again.API.ReadPaths[0] != "/a" || again.API.Via.Env != "o" {
		t.Fatalf("store changed through a copy: %+v", again.API)
	}
}

// Secret bindings persist, are validated, copied out, and an empty list unbinds.
func TestSecretHostsPersist(t *testing.T) {
	path := t.TempDir() + "/store.json"
	f, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.UpsertEnv("x", Env{Name: "dev", Hosts: []string{"api.x"}})
	if err := f.SetSecretHosts("x", "dev", "TOK", []string{"bad host"}); err == nil {
		t.Fatal("invalid host accepted")
	}
	if err := f.SetSecretHosts("x", "dev", "TOK", []string{"api.x"}); err != nil {
		t.Fatal(err)
	}
	g, _ := OpenFile(path)
	e, _ := g.GetEnv("x", "dev")
	if len(e.SecretHosts["TOK"]) != 1 || e.SecretHosts["TOK"][0] != "api.x" {
		t.Fatalf("not persisted: %v", e.SecretHosts)
	}
	e.SecretHosts["TOK"][0] = "mutated"
	if e2, _ := g.GetEnv("x", "dev"); e2.SecretHosts["TOK"][0] != "api.x" {
		t.Fatal("GetEnv handed out the store's map")
	}
	_ = g.SetSecretHosts("x", "dev", "TOK", nil)
	if e, _ := g.GetEnv("x", "dev"); e.SecretHosts != nil {
		t.Fatalf("not unbound: %v", e.SecretHosts)
	}
}
