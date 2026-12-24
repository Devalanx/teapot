// Package web serves the local governance console on loopback: the human manages
// secrets, allowed hosts, access levels, and sees activity. It is how a missing
// secret gets added — the agent's call blocks, Teapot opens this UI, the human
// fills the value into the same live engine, and the agent retries.
//
// Security: bound to loopback only, and every /api call requires a per-session
// token sent as a header. The token never appears in a URL: launch URLs carry a
// one-time code (2-minute life) that the page trades for the token on load, so a
// URL that leaks into a log or the process list is worthless. There is no endpoint
// that returns a secret value.
package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/elitesoft/teapot/internal/engine"
)

// FocusFragment builds a URL fragment that tells the console to open focused on the
// blocked item — select its service, show the right tab, and focus its input — so
// the human immediately sees exactly what to enter. Appended after the token in the
// URL hash; never sent to the server.
func FocusFragment(n engine.Need) string {
	return FocusFor(n.Kind, n.Service, n.Env, NeedDetail(n))
}

// NeedDetail is the one-line detail of a need: the secret, host or command.
func NeedDetail(n engine.Need) string {
	switch n.Kind {
	case "host", "ssh", "api":
		return n.Host
	case "approval": // the console ignores it; the desktop app's notification shows it
		return n.Code
	}
	return n.Secret
}

// FocusFor is FocusFragment from its parts (the hardened proxy gets them as an event).
func FocusFor(kind, service, env, detail string) string {
	parts := []string{kind, service, env, detail}
	for i, p := range parts {
		parts[i] = url.QueryEscape(p)
	}
	return "&focus=" + strings.Join(parts, "|")
}

// Server is the console HTTP server.
type Server struct {
	eng   *engine.Engine
	token string
	mux   *http.ServeMux
	base  string // http://127.0.0.1:PORT/

	mu     sync.Mutex
	codes  map[string]time.Time // one-time launch code → expiry
	unlock Unlock               // keychain + legacy file, see lock.go

	hardened bool       // passphrase login only, no launch codes (hardened.go)
	login    loginLimit // hardened login rate limit
}

const codeTTL = 2 * time.Minute

func randHex() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// New builds a Server with a fresh session token.
func New(eng *engine.Engine) *Server {
	s := &Server{eng: eng, token: randHex(), mux: http.NewServeMux(), codes: map[string]time.Time{}}
	s.login.now = time.Now
	s.routes()
	return s
}

// Token is the session token (for tests / manual URLs).
func (s *Server) Token() string { return s.token }

// Start listens on addr ("" = a random loopback port), serves in the background,
// and returns a launch URL (see LaunchURL).
func (s *Server) Start(addr string) (string, error) {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	go func() { _ = http.Serve(ln, s.mux) }()
	s.base = fmt.Sprintf("http://%s/", ln.Addr().String())
	return s.LaunchURL(), nil
}

// LaunchURL mints a fresh one-time code and returns the console URL carrying it.
// Mint one per window open; append FocusFragment as before. Hardened: the bare
// console URL (the human logs in with the passphrase), then "#"+FocusFragment.
func (s *Server) LaunchURL() string {
	if s.hardened {
		return s.base
	}
	c := randHex()
	s.mu.Lock()
	now := time.Now()
	for k, exp := range s.codes {
		if now.After(exp) {
			delete(s.codes, k)
		}
	}
	s.codes[c] = now.Add(codeTTL)
	s.mu.Unlock()
	return s.base + "#c=" + c
}

// handleSession trades a one-time launch code for the session token.
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	if s.hardened {
		http.NotFound(w, r)
		return
	}
	if !isLoopback(r.RemoteAddr) {
		http.Error(w, "loopback only", http.StatusForbidden)
		return
	}
	var b struct{ Code string }
	if !decode(w, r, &b) {
		return
	}
	s.mu.Lock()
	var exp time.Time
	ok := false
	for c, e := range s.codes { // constant-time per entry: no timing hint about valid codes
		if subtle.ConstantTimeCompare([]byte(c), []byte(b.Code)) == 1 {
			exp, ok = e, true
			delete(s.codes, c)
		}
	}
	s.mu.Unlock()
	if !ok || b.Code == "" || time.Now().After(exp) {
		http.Error(w, "bad or used code", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"token": s.token})
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /", s.handleIndex)
	s.mux.HandleFunc("GET /icon.png", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "max-age=86400")
		_, _ = w.Write(iconPNG)
	})
	s.mux.HandleFunc("GET /api/state", s.guard(s.handleState))
	s.mux.HandleFunc("GET /api/prefs", s.guard(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, s.eng.UIPrefs()) }))
	s.mux.HandleFunc("POST /api/pref", s.guard(s.handlePref))
	s.mux.HandleFunc("GET /api/activity", s.guard(s.handleActivity))
	s.mux.HandleFunc("POST /api/secret", s.guard(s.handleSecret))
	s.mux.HandleFunc("POST /api/allow", s.guard(s.handleAllow))
	s.mux.HandleFunc("POST /api/api-setup", s.guard(s.handleAPISetup))
	s.mux.HandleFunc("POST /api/api/cert", s.guard(s.handleAPICert))
	s.mux.HandleFunc("POST /api/api/test", s.guard(s.handleAPITest))
	s.mux.HandleFunc("POST /api/access", s.guard(s.handleAccess))
	s.mux.HandleFunc("POST /api/auth", s.guard(s.handleAuth))
	s.mux.HandleFunc("POST /api/clear-needs", s.guard(s.handleClearNeeds))
	s.mux.HandleFunc("POST /api/need-dismiss", s.guard(s.handleNeedDismiss))
	s.mux.HandleFunc("POST /api/env-enabled", s.guard(s.handleEnvEnabled))
	s.mux.HandleFunc("POST /api/secret-enabled", s.guard(s.handleSecretEnabled))
	s.mux.HandleFunc("POST /api/session", s.handleSession)
	s.mux.HandleFunc("GET /api/mode", s.handleMode)
	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/secret-unset", s.guard(s.handleSecretUnset))
	s.mux.HandleFunc("POST /api/secret-hosts", s.guard(s.handleSecretHosts))
	s.mux.HandleFunc("POST /api/secret-rename", s.guard(s.handleSecretRename))
	s.mux.HandleFunc("POST /api/secret-delete", s.guard(s.handleSecretDelete))
	s.mux.HandleFunc("POST /api/remove-host", s.guard(s.handleRemoveHost))
	s.mux.HandleFunc("POST /api/approve", s.guard(s.handleApprove))
	s.mux.HandleFunc("POST /api/deny", s.guard(s.handleDeny))
	s.mux.HandleFunc("GET /api/approvals", s.guard(s.handleApprovals))
	s.mux.HandleFunc("POST /api/approval-disable", s.guard(s.handleApprovalDisable))
	s.mux.HandleFunc("POST /api/service", s.guard(s.handleServiceCreate))
	s.mux.HandleFunc("POST /api/service-delete", s.guard(s.handleServiceDelete))
	s.mux.HandleFunc("POST /api/activity-run", s.guard(s.handleActivityRun))
	s.mux.HandleFunc("POST /api/activity-delete", s.guard(s.handleActivityDelete))
	s.mux.HandleFunc("GET /api/export/curl", s.guard(s.handleExportCurl))
	s.mux.HandleFunc("GET /api/export/postman", s.guard(s.handleExportPostman))
	s.mux.HandleFunc("POST /api/ssh/hostkey", s.guard(s.handleSSHHostKey))
	s.mux.HandleFunc("POST /api/ssh/setup", s.guard(s.handleSSHSetup))
	s.mux.HandleFunc("POST /api/ssh/keys", s.guard(s.handleSSHKeys))
	s.mux.HandleFunc("POST /api/ssh/add-user", s.guard(s.handleSSHAddUser))
	s.mux.HandleFunc("POST /api/ssh/user-delete", s.guard(s.handleSSHUserDelete))
	s.mux.HandleFunc("POST /api/sql/parse-url", s.guard(s.handleSQLParseURL))
	s.mux.HandleFunc("POST /api/sql/cert", s.guard(s.handleSQLCert))
	s.mux.HandleFunc("POST /api/sql/test", s.guard(s.handleSQLTest))
	s.mux.HandleFunc("POST /api/sql/setup", s.guard(s.handleSQLSetup))
	s.mux.HandleFunc("POST /api/sql/user-delete", s.guard(s.handleSQLUserDelete))
	s.mux.HandleFunc("POST /api/winrm/cert", s.guard(s.handleWinRMCert))
	s.mux.HandleFunc("POST /api/winrm/test", s.guard(s.handleWinRMTest))
	s.mux.HandleFunc("POST /api/winrm/setup", s.guard(s.handleWinRMSetup))
	s.mux.HandleFunc("POST /api/winrm/user-delete", s.guard(s.handleWinRMUserDelete))
	s.mux.HandleFunc("POST /api/envs", s.guard(s.handleEnvs))
	s.mux.HandleFunc("POST /api/env-stop", s.guard(s.handleEnvStop))
	s.mux.HandleFunc("GET /api/audit/export", s.guard(s.handleAuditExport)) // read-only: the audit log is never deletable here
	s.mux.HandleFunc("POST /api/unlock", s.guard(s.handleUnlock))
	// A fresh one-time launch URL, so the desktop popup can open the full window
	// (each window keeps its own session; the token itself never leaves this page).
	s.mux.HandleFunc("POST /api/launch", s.guard(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"url": s.LaunchURL()})
	}))
	s.mux.HandleFunc("POST /api/passphrase-to-keychain", s.guard(s.handlePassphraseToKeychain))
}

// guard enforces loopback origin + the session token on API routes.
func (s *Server) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isLoopback(r.RemoteAddr) {
			http.Error(w, "loopback only", http.StatusForbidden)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Teapot-Token")), []byte(s.token)) != 1 {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet { // a human action (not the page's poll) postpones the idle lock
			s.eng.Touch()
		}
		next(w, r)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_, _ = w.Write(indexHTML)
}

func isLoopback(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	return ip != nil && ip.IsLoopback()
}
