package engine

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/elitesoft/teapot/internal/store"
)

// Agents (and separate agent sessions) name things freely: one calls the Jira API
// service "jira" with code "get-issue", another "atlassian" with "fetch_issue". Teapot
// decides what a call IS from where it goes and what it does, so the same API is
// one service and one record no matter who calls it.

// serviceForHost is the one API service/env whose allowlist holds the URL's host,
// or ok=false when none or more than one does (then the agent's names stand). Many
// local APIs share "localhost", so there the port must also match an earlier call.
func (e *Engine) serviceForHost(raw string) (svc, env string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", "", false
	}
	host := strings.ToLower(u.Hostname())
	ip := net.ParseIP(host)
	local := host == "localhost" || (ip != nil && ip.IsLoopback())
	n := 0
	for _, s := range e.store.ListServices() {
		for name, en := range s.Envs {
			if en.HasEndpoint() || !slices.ContainsFunc(en.Hosts, func(h string) bool { return strings.EqualFold(h, host) }) {
				continue
			}
			if local && !e.calledAt(s.Name, name, u.Host) {
				continue
			}
			svc, env = s.Name, name
			n++
		}
	}
	return svc, env, n == 1
}

// calledAt: service/env has an earlier call to exactly hostport.
func (e *Engine) calledAt(svc, env, hostport string) bool {
	for _, a := range e.store.ListActivity(store.ActivityFilter{Service: svc, Env: env}) {
		if u, err := url.Parse(a.URL); err == nil && strings.EqualFold(u.Host, hostport) {
			return true
		}
	}
	return false
}

// idSeg: a path segment that is an id (number, UUID, long hex/token), not a name.
var idSeg = regexp.MustCompile(`^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{12,}|[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*\d[A-Za-z0-9_-]{14,})$`)

// apiShape is what makes two calls the same API: method + path with ids blanked.
// Host, query and body are left out — the same API on dev and prod, or with
// different ids and filters, is one record. "" when the URL can't be parsed.
func apiShape(method, raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	segs := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/")
	for i, s := range segs {
		if idSeg.MatchString(s) {
			segs[i] = "{id}"
		}
	}
	return strings.ToUpper(method) + " /" + strings.Join(segs, "/")
}

// canonicalCode is the record a call belongs to: the code of an earlier call to the
// same API of the same service, whatever this agent called it. A code already used
// for a different API gets a suffix, so two APIs never share one record.
func (e *Engine) canonicalCode(r CallRequest) string {
	shape := apiShape(r.Method, r.URL)
	if shape == "" {
		return r.Code
	}
	acts := e.store.ListActivity(store.ActivityFilter{}) // newest first
	used := map[string]bool{}
	for _, a := range acts {
		if a.Code == "" || connectorMethod(a.Method) {
			continue
		}
		if a.Service == r.Service && apiShape(a.Method, a.URL) == shape {
			return a.Code
		}
		used[a.Code] = true
	}
	if !used[r.Code] {
		return r.Code
	}
	for i := 2; ; i++ {
		if c := fmt.Sprintf("%s-%d", r.Code, i); !used[c] {
			return c
		}
	}
}

// identify settles which service and record a call belongs to before it runs.
// The returned note tells the agent when Teapot changed its names.
func (e *Engine) identify(r *CallRequest) string {
	var notes []string
	if host := urlHost(r.URL); host != "" {
		svc, _ := e.store.GetService(r.Service)
		env, _ := e.store.GetEnv(r.Service, r.Env)
		if unconfigured(svc, env, *r) { // the agent's names say nothing yet: the host decides
			s, en, ok := e.serviceForHost(r.URL)
			if !ok {
				s, en, ok = e.pendingAPIFor(host) // another session is already setting it up
			}
			if ok && (s != r.Service || en != r.Env) {
				notes = append(notes, fmt.Sprintf("%s is service %q, env %q in Teapot — use those from now on.", host, s, en))
				r.Service, r.Env = s, en
			}
		}
	}
	if r.Code != "" {
		if c := e.canonicalCode(*r); c != r.Code {
			notes = append(notes, fmt.Sprintf("Teapot already knows this API as code %q — use that from now on.", c))
			r.Code = c
		}
	}
	return strings.Join(notes, " ")
}

// pendingAPIFor: the service/env of an API setup already waiting in the window for
// host, so a second agent session waits on the same form instead of opening another.
func (e *Engine) pendingAPIFor(host string) (svc, env string, ok bool) {
	e.needMu.Lock()
	defer e.needMu.Unlock()
	for _, n := range e.needs {
		if n.Kind == "api" && strings.EqualFold(n.Host, host) {
			return n.Service, n.Env, true
		}
	}
	return "", "", false
}

func urlHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}
