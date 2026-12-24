package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	msdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/elitesoft/teapot/internal/engine"
	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/redact"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/vault"
)

func testEngine(t *testing.T) *engine.Engine {
	t.Helper()
	red := redact.New()
	v, err := vault.Open(&vault.MemPersister{}, "pw", red)
	if err != nil {
		t.Fatal(err)
	}
	return engine.New(engine.Config{Store: store.NewMemory(), Vault: v, Redactor: red, Executor: httpexec.New()})
}

func connect(t *testing.T, eng *engine.Engine) (*msdk.ClientSession, context.Context) {
	t.Helper()
	ctx := context.Background()
	st, ct := msdk.NewInMemoryTransports()
	go func() { _ = NewServer(eng).Run(ctx, st) }()
	cs, err := msdk.NewClient(&msdk.Implementation{Name: "t", Version: "0"}, nil).Connect(ctx, ct)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs, ctx
}

func TestToolsListAndOutputSchemas(t *testing.T) {
	cs, ctx := connect(t, testEngine(t))
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tl := range tools.Tools {
		names[tl.Name] = true
		// outputSchema.type must be exactly "object" (value result types)
		if tl.OutputSchema != nil {
			raw, _ := json.Marshal(tl.OutputSchema)
			var m map[string]any
			json.Unmarshal(raw, &m)
			if ty, ok := m["type"]; ok && ty != "object" {
				t.Fatalf("tool %q outputSchema.type = %v, want object", tl.Name, ty)
			}
		}
	}
	if !names["list_services"] || !names["call"] {
		t.Fatalf("missing tools: %v", names)
	}
}

func TestCallInjectsAndRedactsOverMCP(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Write([]byte(`{"saw":"` + gotAuth + `"}`))
	}))
	defer srv.Close()

	eng := testEngine(t)
	u, _ := url.Parse(srv.URL)
	eng.SetEnv("jira", "dev", []string{u.Hostname()}, policy.Open)
	eng.SetSecret("jira", "dev", "TOK", "mcp-secret-999")

	cs, ctx := connect(t, eng)
	res, err := cs.CallTool(ctx, &msdk.CallToolParams{Name: "call", Arguments: map[string]any{
		"code": "jira.myself", "service": "jira", "env": "dev", "method": "GET", "url": srv.URL,
		"injections": []map[string]any{{"mode": "bearer", "secret": "TOK"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("call errored: %v", res.Content)
	}
	if gotAuth != "Bearer mcp-secret-999" {
		t.Fatalf("server saw wrong auth: %q", gotAuth)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), "mcp-secret-999") {
		t.Fatalf("SECRET LEAKED over MCP: %s", raw)
	}
	if !strings.Contains(string(raw), redact.Mask) {
		t.Fatalf("echoed secret should be masked: %s", raw)
	}
}

func TestListServicesShowsSecretNamesNotValues(t *testing.T) {
	eng := testEngine(t)
	eng.SetEnv("jira", "dev", []string{"api.x"}, policy.Guarded)
	eng.SetSecret("jira", "dev", "TOK", "the-value")

	cs, ctx := connect(t, eng)
	res, err := cs.CallTool(ctx, &msdk.CallToolParams{Name: "list_services", Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(res)
	if !strings.Contains(string(raw), "TOK") {
		t.Fatalf("secret name should be listed: %s", raw)
	}
	if strings.Contains(string(raw), "the-value") {
		t.Fatalf("secret VALUE leaked in list_services: %s", raw)
	}
}

func TestErrorResultHasNoNullStructuredContent(t *testing.T) {
	cs, ctx := connect(t, testEngine(t))
	// missing code → engine returns an error → SDK builds an isError result with NO
	// structuredContent key.
	res, err := cs.CallTool(ctx, &msdk.CallToolParams{Name: "call", Arguments: map[string]any{
		"service": "x", "env": "dev", "url": "https://a/",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatal("expected isError for missing code")
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), `"structuredContent":null`) {
		t.Fatalf("leaked structuredContent:null: %s", raw)
	}
}

// AC-22: no MCP tool takes a port to forward or a tunnel to open. Jump hosts are
// the human's setting, never an agent argument.
func TestNoToolForwardsPorts(t *testing.T) {
	cs, ctx := connect(t, testEngine(t))
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) == 0 {
		t.Fatal("no tools listed")
	}
	seen := 0
	defer func() {
		if seen == 0 {
			t.Fatal("read no input parameters: the check would pass vacuously")
		}
	}()
	for _, tl := range tools.Tools {
		raw, _ := json.Marshal(tl.InputSchema)
		var sch struct {
			Properties map[string]any `json:"properties"`
		}
		json.Unmarshal(raw, &sch)
		seen += len(sch.Properties)
		for name := range sch.Properties {
			n := strings.ToLower(name)
			for _, bad := range []string{"port", "forward", "tunnel", "listen", "via", "jump"} {
				if n == bad || strings.HasPrefix(n, bad+"_") || strings.HasSuffix(n, "_"+bad) {
					t.Errorf("tool %s takes %q", tl.Name, name)
				}
			}
		}
	}
}

// sql_query is listed, refuses a secret in the query text, and list_services shows database logins.
func TestSQLQueryTool(t *testing.T) {
	eng := testEngine(t)
	if err := eng.SetupSQL(engine.SQLSetup{Service: "shop", Engine: "postgres", Host: "localhost", Port: 5432, Database: "shop",
		User: "app_ro", Password: "pw-123456", TLS: "disable"}); err != nil {
		t.Fatal(err)
	}
	cs, ctx := connect(t, eng)
	tools, _ := cs.ListTools(ctx, nil)
	var found bool
	for _, tl := range tools.Tools {
		found = found || tl.Name == "sql_query"
	}
	if !found {
		t.Fatal("sql_query not listed")
	}
	res, err := cs.CallTool(ctx, &msdk.CallToolParams{Name: "sql_query", Arguments: map[string]any{"service": "shop", "user": "app_ro", "query": "SELECT '{{secret.A}}'"}})
	if err == nil && !res.IsError {
		t.Fatal("a secret in the query must be refused")
	}
	ls, err := cs.CallTool(ctx, &msdk.CallToolParams{Name: "list_services"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(ls.StructuredContent)
	if !strings.Contains(string(b), `"db":"postgres://localhost:5432/shop"`) || !strings.Contains(string(b), `"user":"app_ro"`) || !strings.Contains(string(b), `"kind":"sql"`) {
		t.Fatalf("list_services: %s", b)
	}
}

// winrm_exec is listed, refuses a secret in the script, and list_services shows Windows logins.
func TestWinRMExecTool(t *testing.T) {
	eng := testEngine(t)
	if err := eng.SetupWinRM(engine.WinRMSetup{Service: "win", Host: "win.test", User: `CORP\admin`, Password: "pw-123456",
		CertPin: strings.Repeat("ab", 32)}); err != nil {
		t.Fatal(err)
	}
	cs, ctx := connect(t, eng)
	tools, _ := cs.ListTools(ctx, nil)
	var found bool
	for _, tl := range tools.Tools {
		found = found || tl.Name == "winrm_exec"
	}
	if !found {
		t.Fatal("winrm_exec not listed")
	}
	res, err := cs.CallTool(ctx, &msdk.CallToolParams{Name: "winrm_exec", Arguments: map[string]any{"service": "win", "script": "Write-Output '{{secret.A}}'"}})
	if err == nil && !res.IsError {
		t.Fatal("a secret in the script must be refused")
	}
	ls, err := cs.CallTool(ctx, &msdk.CallToolParams{Name: "list_services"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(ls.StructuredContent)
	if !strings.Contains(string(b), `"winrm":"https://win.test:5986"`) || !strings.Contains(string(b), `"kind":"winrm"`) ||
		!strings.Contains(string(b), `"user":"CORP\\admin"`) || strings.Contains(string(b), "pw-123456") {
		t.Fatalf("list_services: %s", b)
	}
}

// The call tool tells the agent the GraphQL rules and that some auth is user-only.
func TestCallDescriptionHTTPRules(t *testing.T) {
	cs, ctx := connect(t, testEngine(t))
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range tools.Tools {
		if tl.Name != "call" {
			continue
		}
		for _, want := range []string{"GraphQL", "subscriptions are refused", "oauth2_cc", "sigv4", "set up by the user"} {
			if !strings.Contains(tl.Description, want) {
				t.Errorf("call description lacks %q", want)
			}
		}
		return
	}
	t.Fatal("call not listed")
}

// A plan over MCP: steps decode exactly like the real tools, the approved step then
// runs without asking, and a step with an unknown argument is refused.
func TestPlanOverMCP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	eng := testEngine(t)
	u, _ := url.Parse(srv.URL)
	eng.SetEnv("api", "prod", []string{u.Hostname()}, policy.Ask)
	cs, ctx := connect(t, eng)
	args := map[string]any{"code": "x", "method": "POST", "url": srv.URL + "/x", "body": "b", "reason": "step reason"}
	res, err := cs.CallTool(ctx, &msdk.CallToolParams{Name: "plan", Arguments: map[string]any{
		"service": "api", "env": "prod", "reason": "deploy", "steps": []map[string]any{{"tool": "call", "args": args}},
	}})
	if err != nil || res.IsError {
		t.Fatalf("plan: %v %+v", err, res)
	}
	p := eng.Pendings()
	if len(p) != 1 || p[0].Kind != "plan" || p[0].Reason != "deploy" {
		t.Fatalf("plan card: %+v", p)
	}
	eng.Approve(p[0].ID, "once", 0)
	args["service"], args["env"] = "api", "prod"
	res, err = cs.CallTool(ctx, &msdk.CallToolParams{Name: "call", Arguments: args})
	if err != nil || res.IsError || !strings.HasPrefix(res.Content[0].(*msdk.TextContent).Text, "allow") {
		t.Fatalf("planned call must run: %v %+v", err, res)
	}
	res, _ = cs.CallTool(ctx, &msdk.CallToolParams{Name: "plan", Arguments: map[string]any{
		"service": "api", "env": "prod", "steps": []map[string]any{{"tool": "call", "args": map[string]any{"code": "x", "urll": "x"}}},
	}})
	if res == nil || !res.IsError {
		t.Fatalf("unknown step argument must be refused: %+v", res)
	}
}
