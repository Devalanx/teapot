package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"
)

// Pending is a gated ("ask") call waiting for the human to approve or deny.
type Pending struct {
	ID      int64     `json:"id"`
	Code    string    `json:"code"`
	Service string    `json:"service"`
	Env     string    `json:"env"`
	Method  string    `json:"method"`
	URL     string    `json:"url"`
	Host    string    `json:"host"`
	At      time.Time `json:"at"`
	key     string    // approval key code: the exact request the human sees (see httpApprovalCode)
}

// httpApprovalCode binds an approval to the exact HTTP request the human saw: the
// agent picks Code freely, so a grant keyed on Code alone would let one approved
// call authorize a different method/URL/body later. Method, full URL, body, headers
// and injections all go into the fingerprint; change any and the human is asked again.
func httpApprovalCode(r CallRequest) string {
	h := sha256.New()
	w := func(s string) { h.Write([]byte(s)); h.Write([]byte{0}) }
	w(strings.ToUpper(r.Method))
	w(r.URL)
	w(r.Body)
	keys := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		w(strings.ToLower(k))
		w(r.Headers[k])
	}
	for _, in := range r.Injections {
		w(in.Mode)
		w(in.Key)
		w(in.Secret)
	}
	return r.Code + "\x00req:" + hex.EncodeToString(h.Sum(nil)[:16])
}

func approvalKey(service, env, code string) string {
	return service + "\x00" + env + "\x00" + code
}

// recordPending stores a pending approval (deduped by service+env+key) and
// notifies the front end via OnNeed so the console can open. Returns the pending id.
// key is what consumeApproval will be asked about for this exact request.
func (e *Engine) recordPending(r CallRequest, host, key string) int64 {
	e.pendMu.Lock()
	for _, p := range e.pendings {
		if p.Service == r.Service && p.Env == r.Env && p.key == key {
			e.pendMu.Unlock() // already shown to the user: don't bring the window up again
			return p.ID
		}
	}
	e.pendNextID++
	id := e.pendNextID
	e.pendings = append(e.pendings, Pending{
		ID: id, Code: r.Code, Service: r.Service, Env: r.Env,
		Method: r.Method, URL: r.URL, Host: host, At: e.now(), key: key,
	})
	e.pendMu.Unlock()
	e.notifyApproval(r)
	return id
}

func (e *Engine) notifyApproval(r CallRequest) {
	if e.onNeed != nil {
		e.onNeed(Need{Kind: "approval", Service: r.Service, Env: r.Env, Code: r.Code})
	}
}

// Pendings returns the calls awaiting approval.
func (e *Engine) Pendings() []Pending {
	e.pendMu.Lock()
	defer e.pendMu.Unlock()
	return append([]Pending(nil), e.pendings...)
}

// grant is a standing approval. keep=false is one-shot (consumed on first use);
// keep=true survives use. A non-zero until bounds it in time.
type grant struct {
	keep  bool
	until time.Time
}

// Approve grants an approval for the pending call's code+env and removes it from the
// queue. scope ∈ {once, session, duration, always}; for "duration", minutes sets the
// window. "always" is persisted so it survives a restart. Unknown scope = once.
func (e *Engine) Approve(id int64, scope string, minutes int) bool {
	e.pendMu.Lock()
	defer e.pendMu.Unlock()
	for i, p := range e.pendings {
		if p.ID == id {
			k := approvalKey(p.Service, p.Env, p.key)
			switch scope {
			case "session":
				e.approved[k] = grant{keep: true}
			case "duration":
				if minutes <= 0 {
					minutes = 60
				}
				e.approved[k] = grant{keep: true, until: e.now().Add(time.Duration(minutes) * time.Minute)}
			case "always":
				e.approved[k] = grant{keep: true}
				_ = e.store.SetAlwaysApproved(k, true)
			default: // "once" and anything else
				e.approved[k] = grant{}
			}
			e.pendings = append(e.pendings[:i], e.pendings[i+1:]...)
			return true
		}
	}
	return false
}

// Deny removes a pending call without approving it.
func (e *Engine) Deny(id int64) bool {
	e.pendMu.Lock()
	defer e.pendMu.Unlock()
	for i, p := range e.pendings {
		if p.ID == id {
			e.pendings = append(e.pendings[:i], e.pendings[i+1:]...)
			return true
		}
	}
	return false
}

// consumeApproval reports whether this call is approved. A one-shot grant is consumed;
// session/duration/always grants survive (duration until it expires). Falls back to
// the persisted "always" set.
func (e *Engine) consumeApproval(service, env, code string) bool {
	e.pendMu.Lock()
	defer e.pendMu.Unlock()
	k := approvalKey(service, env, code)
	if g, ok := e.approved[k]; ok {
		if !g.until.IsZero() && !e.now().Before(g.until) {
			delete(e.approved, k) // expired
		} else {
			if !g.keep {
				delete(e.approved, k)
			}
			return true
		}
	}
	return e.store.IsAlwaysApproved(k)
}
