// Package web serves the local governance console on loopback: the human manages
// secrets, allowed hosts, access levels, and sees activity. It is how a missing
// secret gets added — the agent's call blocks, Teapot opens this UI, the human
// fills the value into the same live engine, and the agent retries.
//
// Security: bound to loopback only, and every /api call requires a per-session
// token (delivered to the page in the URL fragment, sent back as a header). The
// page shell itself is static; all data flows through the token-gated API.
package web

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/elitesoft/teapot/internal/engine"
)

// FocusFragment builds a URL fragment that tells the console to open focused on the
// blocked item — select its service, show the right tab, and focus its input — so
// the human immediately sees exactly what to enter. Appended after the token in the
// URL hash; never sent to the server.
func FocusFragment(n engine.Need) string {
	detail := n.Secret
	if n.Kind == "host" || n.Kind == "ssh" {
		detail = n.Host
	}
	parts := []string{n.Kind, n.Service, n.Env, detail}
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
}

// New builds a Server with a fresh session token.
func New(eng *engine.Engine) *Server {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	s := &Server{eng: eng, token: hex.EncodeToString(b), mux: http.NewServeMux()}
	s.routes()
	return s
}

// Token is the session token (for tests / manual URLs).
func (s *Server) Token() string { return s.token }

// Start listens on addr ("" = a random loopback port), serves in the background,
// and returns the browser URL (token in the fragment).
func (s *Server) Start(addr string) (string, error) {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	go func() { _ = http.Serve(ln, s.mux) }()
	return fmt.Sprintf("http://%s/#%s", ln.Addr().String(), s.token), nil
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /", s.handleIndex)
	s.mux.HandleFunc("GET /api/state", s.guard(s.handleState))
	s.mux.HandleFunc("GET /api/activity", s.guard(s.handleActivity))
	s.mux.HandleFunc("POST /api/secret", s.guard(s.handleSecret))
	s.mux.HandleFunc("POST /api/allow", s.guard(s.handleAllow))
	s.mux.HandleFunc("POST /api/access", s.guard(s.handleAccess))
	s.mux.HandleFunc("POST /api/auth", s.guard(s.handleAuth))
	s.mux.HandleFunc("POST /api/clear-needs", s.guard(s.handleClearNeeds))
	s.mux.HandleFunc("POST /api/need-dismiss", s.guard(s.handleNeedDismiss))
	s.mux.HandleFunc("POST /api/env-enabled", s.guard(s.handleEnvEnabled))
	s.mux.HandleFunc("POST /api/secret-enabled", s.guard(s.handleSecretEnabled))
	s.mux.HandleFunc("GET /api/reveal", s.guard(s.handleReveal))
	s.mux.HandleFunc("POST /api/secret-unset", s.guard(s.handleSecretUnset))
	s.mux.HandleFunc("POST /api/secret-rename", s.guard(s.handleSecretRename))
	s.mux.HandleFunc("POST /api/secret-delete", s.guard(s.handleSecretDelete))
	s.mux.HandleFunc("POST /api/remove-host", s.guard(s.handleRemoveHost))
	s.mux.HandleFunc("POST /api/approve", s.guard(s.handleApprove))
	s.mux.HandleFunc("POST /api/deny", s.guard(s.handleDeny))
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
	s.mux.HandleFunc("POST /api/envs", s.guard(s.handleEnvs))
}

// guard enforces loopback origin + the session token on API routes.
func (s *Server) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isLoopback(r.RemoteAddr) {
			http.Error(w, "loopback only", http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Teapot-Token") != s.token {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		next(w, r)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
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
