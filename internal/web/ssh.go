package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/elitesoft/teapot/internal/engine"
	"github.com/elitesoft/teapot/internal/sshexec"
	"github.com/elitesoft/teapot/internal/store"
)

// handleSSHHostKey connects to addr (no auth) and returns the server's host key and
// its SHA256 fingerprint, for the human to compare before trusting it.
func (s *Server) handleSSHHostKey(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Addr string
		Via  *store.ViaRef // jump host, nil = direct
	}
	if !decode(w, r, &b) {
		return
	}
	_, host, port := splitAddr(b.Addr)
	if host == "" {
		http.Error(w, "address required", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	k, err := s.eng.FetchHostKey(ctx, joinAddr(host, port), b.Via)
	if err != nil {
		http.Error(w, "could not reach "+b.Addr+": "+err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, map[string]string{
		"key": sshexec.AuthorizedKey(k), "fingerprint": ssh.FingerprintSHA256(k), "type": k.Type(),
	})
}

// handleSSHKeys lists the private keys in ~/.ssh (names and fingerprints only,
// never content) plus what ~/.ssh/config says about the host being set up.
func (s *Server) handleSSHKeys(w http.ResponseWriter, r *http.Request) {
	var b struct{ Addr string }
	if !decode(w, r, &b) {
		return
	}
	_, host, _ := splitAddr(b.Addr)
	type keyDTO struct { // name only: no path, fingerprint or content
		Name      string `json:"name"`
		Encrypted bool   `json:"encrypted"`
	}
	keys := []keyDTO{}
	for _, k := range s.eng.LocalKeys() {
		keys = append(keys, keyDTO{Name: k.Name, Encrypted: k.Encrypted})
	}
	h := s.eng.ConfigHint(host)
	hint := map[string]string{"hostname": h.HostName, "user": h.User, "port": h.Port}
	for _, k := range s.eng.LocalKeys() {
		if k.Path == h.KeyPath {
			hint["key"] = k.Name
		}
	}
	writeJSON(w, map[string]any{"keys": keys, "hint": hint})
}

// handleSSHAddUser opens the setup form to add another login user (role) to a server.
func (s *Server) handleSSHAddUser(w http.ResponseWriter, r *http.Request) {
	var b struct{ Service string }
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.RequestSSHUser(b.Service); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ok(w)
}

// handleSSHUserDelete removes one login user (role) from a server.
func (s *Server) handleSSHUserDelete(w http.ResponseWriter, r *http.Request) {
	var b struct{ Service, Env string }
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.DeleteSSHUser(b.Service, b.Env); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ok(w)
}

// handleEnvs replaces the global environment list.
func (s *Server) handleEnvs(w http.ResponseWriter, r *http.Request) {
	var b struct{ Envs []engine.EnvEdit }
	if !decode(w, r, &b) {
		return
	}
	if err := s.eng.SaveGlobalEnvs(b.Envs); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ok(w)
}

// handleSSHSetup saves a whole SSH target from the setup form. The pinned key is
// re-fetched and must match what the human saw, so a key swapped between "fetch"
// and "save" is refused.
func (s *Server) handleSSHSetup(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Service, Env, Addr, User, HostKey, Access  string
		Password, Key, KeyPassphrase, SudoPassword string
		Environment                                string
		KeyName                                    string // a key in ~/.ssh, by file name
		ViaService, ViaEnv                         string // jump host; both empty = direct
	}
	if !decode(w, r, &b) {
		return
	}
	user, host, port := splitAddr(b.Addr)
	if b.User == "" {
		b.User = user
	}
	if host == "" || b.User == "" {
		http.Error(w, "username is missing — enter the login user on the server (e.g. root)", http.StatusBadRequest)
		return
	}
	addr := joinAddr(host, port)
	keyFile := ""
	if b.KeyName != "" {
		p, found := s.eng.LocalKeyPath(b.KeyName)
		if !found {
			http.Error(w, "no private key named "+b.KeyName+" in ~/.ssh", http.StatusBadRequest)
			return
		}
		keyFile = p
	}
	var via *store.ViaRef
	if b.ViaService != "" || b.ViaEnv != "" {
		via = &store.ViaRef{Service: b.ViaService, Env: b.ViaEnv}
	}
	// Re-check the key against the server, over the chosen route — unless this is an
	// edit of a user whose server, route and pinned key are unchanged (so a password
	// can be changed offline).
	if !s.eng.PinnedMatches(b.Service, addr, strings.TrimSpace(b.HostKey), via) {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		k, err := s.eng.FetchHostKey(ctx, addr, via)
		if err != nil {
			http.Error(w, "could not reach "+addr+": "+err.Error(), http.StatusBadGateway)
			return
		}
		if sshexec.AuthorizedKey(k) != strings.TrimSpace(b.HostKey) {
			http.Error(w, "the server's host key changed since you checked it — fetch it again", http.StatusConflict)
			return
		}
	}
	err := s.eng.SetupSSH(engine.SSHSetup{
		Service: b.Service, Env: b.Env, Addr: addr, User: b.User, HostKey: b.HostKey, Access: b.Access,
		Password: b.Password, Key: b.Key, KeyPassphrase: b.KeyPassphrase, SudoPassword: b.SudoPassword, KeyFile: keyFile, Environment: b.Environment,
		ViaService: b.ViaService, ViaEnv: b.ViaEnv,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ok(w)
}

// splitAddr parses [user@]host[:port].
func splitAddr(a string) (user, host, port string) {
	a = strings.TrimSpace(a)
	if i := strings.LastIndex(a, "@"); i >= 0 {
		user, a = a[:i], a[i+1:]
	}
	if i := strings.LastIndex(a, ":"); i > 0 && !strings.Contains(a[i+1:], "]") && strings.Count(a, ":") == 1 {
		return user, a[:i], a[i+1:]
	}
	return user, strings.Trim(a, "[]"), ""
}

func joinAddr(host, port string) string {
	if port == "" {
		port = "22"
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
}

func writeJSON(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
