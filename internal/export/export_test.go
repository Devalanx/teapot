package export

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/elitesoft/teapot/internal/store"
)

func sampleActivity() store.Activity {
	return store.Activity{
		Code: "jira.myself", Service: "jira", Env: "prod",
		Method: "GET", URL: "https://elitesoft.atlassian.net/rest/api/3/myself",
		ReqHeaders: map[string]string{"Accept": "application/json"},
		Injections: []store.Injection{{Mode: "basic", Key: "me@x.io", Secret: "JIRA_TOKEN"}},
	}
}

func TestCurlPlaceholderHidesSecret(t *testing.T) {
	c, err := CurlPlaceholder(sampleActivity())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c, "Authorization: Basic {{JIRA_TOKEN}}") {
		t.Fatalf("expected placeholder auth, got:\n%s", c)
	}
	if !strings.Contains(c, "-H 'Accept: application/json'") {
		t.Fatalf("missing accept header:\n%s", c)
	}
	if strings.Contains(c, "me@x.io") {
		t.Fatalf("basic username leaked into placeholder curl:\n%s", c)
	}
}

func TestCurlResolvedInlinesRealValue(t *testing.T) {
	c, err := CurlResolved(sampleActivity(), func(n string) (string, bool) {
		if n == "JIRA_TOKEN" {
			return "tok-123", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	// basic → base64("me@x.io:tok-123")
	if !strings.Contains(c, "Authorization: Basic bWVAeC5pbzp0b2stMTIz") {
		t.Fatalf("resolved basic auth wrong:\n%s", c)
	}
	if strings.Contains(c, "{{") {
		t.Fatalf("resolved curl still has a placeholder:\n%s", c)
	}
}

func TestCurlResolvedMissingSecretErrors(t *testing.T) {
	_, err := CurlResolved(sampleActivity(), func(string) (string, bool) { return "", false })
	if err == nil {
		t.Fatal("missing secret should error")
	}
}

func TestBearerAndQueryPlaceholder(t *testing.T) {
	a := store.Activity{Code: "c", Service: "s", Method: "GET", URL: "https://api.x/v1",
		Injections: []store.Injection{{Mode: "bearer", Secret: "TOK"}, {Mode: "query", Key: "k", Secret: "KEY"}}}
	c, _ := CurlPlaceholder(a)
	if !strings.Contains(c, "Authorization: Bearer {{TOK}}") {
		t.Fatalf("bearer placeholder missing:\n%s", c)
	}
	if !strings.Contains(c, "k=%7B%7BKEY%7D%7D") && !strings.Contains(c, "k={{KEY}}") {
		t.Fatalf("query placeholder missing:\n%s", c)
	}
}

func TestPostmanStructureAndSecrets(t *testing.T) {
	acts := []store.Activity{
		sampleActivity(),
		{Code: "jira.projects", Service: "jira", Method: "GET", URL: "https://elitesoft.atlassian.net/rest/api/3/project",
			Injections: []store.Injection{{Mode: "basic", Key: "me@x.io", Secret: "JIRA_TOKEN"}}},
		{Code: "stripe.charges", Service: "stripe", Method: "GET", URL: "https://api.stripe.com/v1/charges",
			Injections: []store.Injection{{Mode: "bearer", Secret: "STRIPE_KEY"}}},
	}
	raw, err := Postman("my export", acts)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "tok-") || strings.Contains(string(raw), "sk_live") {
		t.Fatal("a real secret value appears in the Postman export")
	}
	var col pmCollection
	if err := json.Unmarshal(raw, &col); err != nil {
		t.Fatalf("not valid json: %v", err)
	}
	if col.Info.Schema != pmSchema || col.Info.Name != "my export" {
		t.Fatalf("info wrong: %+v", col.Info)
	}
	// two service folders
	if len(col.Item) != 2 {
		t.Fatalf("want 2 service folders, got %d", len(col.Item))
	}
	if col.Item[0].Name != "jira" || len(col.Item[0].Item) != 2 {
		t.Fatalf("jira folder wrong: %+v", col.Item[0])
	}
	// secrets declared as (empty) variables
	got := map[string]bool{}
	for _, v := range col.Variable {
		got[v.Key] = true
		if v.Value != "" {
			t.Fatalf("variable %s should be empty, got %q", v.Key, v.Value)
		}
	}
	if !got["JIRA_TOKEN"] || !got["STRIPE_KEY"] {
		t.Fatalf("secret variables missing: %+v", col.Variable)
	}
	// placeholder present in a request header
	if !strings.Contains(string(raw), "{{JIRA_TOKEN}}") {
		t.Fatal("placeholder missing in request")
	}
}
