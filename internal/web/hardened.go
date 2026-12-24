package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/elitesoft/teapot/internal/engine"
	"github.com/elitesoft/teapot/internal/vault"
)

// Hardened mode (PLAN_PHASE6 E): the console runs inside the `teapot` system
// user's daemon. There are no launch codes — any process of the human (the agent
// included) could ask for one — so the only way in is typing the vault passphrase.
// A right passphrase unlocks the vault if it is locked and returns the session token.

// Login rate limit: at most loginPerMin attempts a minute, and after n failures in
// a row the next attempt waits 2^(n-1) s (capped at loginMaxWait).
const (
	loginPerMin  = 5
	loginMaxWait = 5 * time.Minute
)

// NewHardened builds the hardened daemon's console.
func NewHardened(eng *engine.Engine) *Server {
	s := New(eng)
	s.hardened = true
	return s
}

type loginLimit struct {
	mu    sync.Mutex // also serializes attempts: no parallel guessing
	now   func() time.Time
	tries []time.Time // attempts in the last minute
	fails int         // failures in a row
	next  time.Time   // no attempt before this
}

// wait is how long until the next attempt may run (0 = now).
func (l *loginLimit) wait() time.Duration {
	now := l.now()
	keep := l.tries[:0]
	for _, t := range l.tries {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	l.tries = keep
	w := l.next.Sub(now)
	if len(l.tries) >= loginPerMin {
		w = max(w, l.tries[0].Add(time.Minute).Sub(now))
	}
	return max(w, 0)
}

func (l *loginLimit) record(ok bool) {
	now := l.now()
	l.tries = append(l.tries, now)
	if ok {
		l.fails, l.next = 0, time.Time{}
		return
	}
	l.fails++
	backoff := loginMaxWait
	if l.fails <= 9 && time.Second<<(l.fails-1) < loginMaxWait { // 2^9 s already passes the cap
		backoff = time.Second << (l.fails - 1)
	}
	l.next = now.Add(backoff)
}

// handleMode tells the page whether to show the passphrase login (no token needed).
func (s *Server) handleMode(w http.ResponseWriter, r *http.Request) {
	if !isLoopback(r.RemoteAddr) {
		http.Error(w, "loopback only", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"hardened": s.hardened, "locked": s.eng.Locked()})
}

// handleLogin trades the vault passphrase for the session token (hardened only).
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.hardened {
		http.NotFound(w, r)
		return
	}
	if !isLoopback(r.RemoteAddr) {
		http.Error(w, "loopback only", http.StatusForbidden)
		return
	}
	// JSON only (a cross-site form or text/plain post can't send it without a CORS
	// preflight this server never grants), and only under the console's own host
	// name (DNS rebinding).
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
		http.Error(w, "json only", http.StatusUnsupportedMediaType)
		return
	}
	if host := strings.TrimSuffix(strings.TrimPrefix(s.base, "http://"), "/"); host != "" && r.Host != host {
		http.Error(w, "wrong host", http.StatusForbidden)
		return
	}
	var b struct{ Passphrase string }
	if !decode(w, r, &b) {
		return
	}
	s.login.mu.Lock()
	defer s.login.mu.Unlock()
	if wait := s.login.wait(); wait > 0 {
		secs := int(math.Ceil(wait.Seconds()))
		w.Header().Set("Retry-After", fmt.Sprint(secs))
		http.Error(w, fmt.Sprintf("too many tries — wait %d s", secs), http.StatusTooManyRequests)
		return
	}
	err := s.eng.Unlock(b.Passphrase) // checks it when already unlocked
	s.login.record(err == nil)
	if errors.Is(err, vault.ErrNoVault) {
		http.Error(w, "no vault yet — run `sudo teapot hardened install` again to create one", http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, "wrong passphrase", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"token": s.token})
}
