package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/elitesoft/teapot/internal/policy"
)

func TestAPIShape(t *testing.T) {
	same := [][2]string{
		{"https://a.com/users/42/orders", "http://b.com:8080/users/7/orders?x=1"},
		{"https://a.com/v1/items/3f2a9c1e-1b2c-4d5e-8f90-aabbccddeeff", "https://a.com/v1/items/00000000-1111-2222-3333-444444444444"},
		{"https://a.com/issue/abc", "https://a.com/issue/abc/"},
	}
	for _, p := range same {
		if apiShape("GET", p[0]) != apiShape("get", p[1]) {
			t.Errorf("%s and %s should be the same API: %q vs %q", p[0], p[1], apiShape("GET", p[0]), apiShape("GET", p[1]))
		}
	}
	if apiShape("GET", "https://a.com/users") == apiShape("POST", "https://a.com/users") {
		t.Error("method must count")
	}
	if apiShape("GET", "https://a.com/users/me") == apiShape("GET", "https://a.com/users/all") {
		t.Error("named segments must count")
	}
}

// Two agent sessions call the same API with their own names: Teapot keeps one
// service and one record, and tells the second agent the names in use.
func TestSecondSessionReusesServiceAndCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()
	e := newEngine(t)
	host := hostOf(t, srv.URL)
	if err := e.SetEnv("jira", "dev", []string{host}, policy.Open); err != nil {
		t.Fatal(err)
	}
	a, err := e.Call(context.Background(), CallRequest{Code: "get-issue", Service: "jira", Env: "dev", Method: "GET", URL: srv.URL + "/issue/101"})
	if err != nil || a.Decision != "allow" {
		t.Fatalf("first call: %+v %v", a, err)
	}
	b, err := e.Call(context.Background(), CallRequest{Code: "fetch_issue", Service: "atlassian", Env: "prod", Method: "GET", URL: srv.URL + "/issue/202"})
	if err != nil || b.Decision != "allow" {
		t.Fatalf("second session's call should run on the existing service: %+v %v", b, err)
	}
	if !strings.Contains(b.Message, `"jira"`) || !strings.Contains(b.Message, `"get-issue"`) {
		t.Fatalf("agent should be told the names in use: %q", b.Message)
	}
	got, _ := e.GetActivity(b.ActivityID)
	if got.Service != "jira" || got.Code != "get-issue" {
		t.Fatalf("second call recorded as %s/%s, want jira/get-issue", got.Service, got.Code)
	}
	if _, ok := e.store.GetService("atlassian"); ok {
		t.Fatal("no duplicate service should be created")
	}
}

// A code an agent reuses for a different API gets its own record.
func TestCodeForDifferentAPIIsSplit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()
	e := newEngine(t)
	_ = e.SetEnv("svc", "dev", []string{hostOf(t, srv.URL)}, policy.Open)
	e.Call(context.Background(), CallRequest{Code: "list", Service: "svc", Env: "dev", Method: "GET", URL: srv.URL + "/users"})
	r, _ := e.Call(context.Background(), CallRequest{Code: "list", Service: "svc", Env: "dev", Method: "GET", URL: srv.URL + "/orders"})
	if got, _ := e.GetActivity(r.ActivityID); got.Code != "list-2" {
		t.Fatalf("different API under a used code should be list-2, got %q", got.Code)
	}
}

// Another local API on a different port is not mistaken for the first one.
func TestLocalhostOtherPortIsNewAPI(t *testing.T) {
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("a")) }))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("b")) }))
	defer b.Close()
	e := newEngine(t)
	_ = e.SetEnv("first", "dev", []string{hostOf(t, a.URL)}, policy.Open)
	e.Call(context.Background(), CallRequest{Code: "x", Service: "first", Env: "dev", Method: "GET", URL: a.URL + "/x"})
	r, _ := e.Call(context.Background(), CallRequest{Code: "y", Service: "second", Env: "dev", Method: "GET", URL: b.URL + "/y"})
	if r == nil || r.Decision != "setup" {
		t.Fatalf("a new local API on another port should ask for setup, got %+v", r)
	}
}
