package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/elitesoft/teapot/internal/policy"
)

// The shared gate: every connector (SSH today; SQL and WinRM next) runs an agent
// call through these steps — setup wait, policy + approval, missing-secret wait,
// then capture + masking of the output. The connector only resolves its target
// and executes. HTTP `call` keeps its own gate (engine.go) in phase 1.

// gateCall is what a connector tells the gate about one agent call.
type gateCall struct {
	Kind    string // "ssh" | "winrm" | "sql" | …: method/URL scheme in approvals
	Service string
	Env     string
	Code    string // masked exact-request key: approvals and activity
	Target  string // user@addr or host, shown to the human
	What    string // noun for agent messages: "command", "query"
	Request string // the whole request (masked) for the approval card
	Reason  string // the agent's note for the human; not part of the key
	Access  policy.Access
	Effect  policy.Effect
	// Refs are all secrets the call resolves; AgentRefs is the subset the AGENT
	// placed (the remote can echo those back transformed, so they always ask).
	Refs, AgentRefs []string
	TouchesCreds    bool // names credential material: asks below Full
	AlwaysAsk       bool // never auto-run below Full
	ForceAsk        bool // never auto-run, not even at Full
}

// gateStop is why the gate did not run a call: the decision reported to the agent
// (deny | ask | setup), its message, and the pending approval id for "ask".
type gateStop struct {
	Decision  string
	Message   string
	PendingID int64
}

// gateDecision is policy.Decide plus the overrides every connector shares. A call
// carrying any secret, naming credential material, or marked AlwaysAsk is never
// auto-run below Full: once a secret reaches the remote it can be transformed and
// printed in ways masking can't catch. Agent-placed secrets and ForceAsk ask even
// at Full. Overrides only ever tighten: Deny stays Deny.
func gateDecision(g gateCall) policy.Decision {
	d := policy.Decide(g.Access, g.Effect)
	if (len(g.Refs) > 0 || g.AlwaysAsk || g.TouchesCreds) && d == policy.Allow && g.Access != policy.Full {
		d = policy.AskHuman
	}
	if (len(g.AgentRefs) > 0 || g.ForceAsk) && d == policy.Allow {
		d = policy.AskHuman
	}
	return d
}

// gateApprove applies gateDecision. Deny stops the call; Ask uses a standing grant
// if there is one, else holds the call for the human and waits (Config.Wait).
// nil means: run it.
func (e *Engine) gateApprove(ctx context.Context, g gateCall) *gateStop {
	switch gateDecision(g) {
	case policy.Deny:
		return &gateStop{Decision: "deny", Message: "the environment's access level forbids this " + g.What}
	case policy.AskHuman:
		if e.consumeApproval(g.Service, g.Env, g.Code) {
			return nil
		}
		if msg := tooBigToApprove(g.Request); msg != "" {
			return &gateStop{Decision: "deny", Message: msg}
		}
		pid := e.recordPending(Pending{Code: g.Code, Service: g.Service, Env: g.Env, Method: strings.ToUpper(g.Kind),
			URL: g.Kind + "://" + g.Target, Host: g.Target, Reason: g.Reason, Request: g.Request,
			key: g.Code}) // the code IS the exact request
		approved, denied := e.waitApproval(ctx, g.Service, g.Env, g.Code, pid)
		if denied {
			return &gateStop{Decision: "deny", Message: "the user denied this " + g.What}
		}
		if !approved {
			return &gateStop{Decision: "ask", PendingID: pid,
				Message: "the user didn't approve this " + g.What + " in time — tell them; retry the same " + g.What + " to ask again"}
		}
	}
	return nil
}

// gateSecrets makes sure every secret the call needs is set. missing lists the
// ones that aren't (it is re-polled while waiting). Each opens the Teapot window
// for the human; a decline ends the wait at once.
func (e *Engine) gateSecrets(ctx context.Context, g gateCall, missing func() []string) *gateStop {
	miss := missing()
	if len(miss) == 0 {
		return nil
	}
	asked := make([]Need, 0, len(miss))
	for _, m := range miss {
		asked = append(asked, Need{Kind: "secret", Service: g.Service, Env: g.Env, Secret: m, Code: g.Code})
	}
	declined := func() string {
		for _, n := range asked {
			if e.Declined(n) {
				return n.Secret
			}
		}
		return ""
	}
	refuse := func(d string) *gateStop {
		return &gateStop{Decision: "deny", Message: declinedMsg(d + " for " + g.Service + "/" + g.Env)}
	}
	if d := declined(); d != "" {
		return refuse(d)
	}
	for _, n := range asked {
		e.recordNeed(n)
	}
	ok := e.waitFor(ctx, func() bool { return declined() != "" || len(missing()) == 0 })
	if d := declined(); d != "" {
		return refuse(d)
	}
	if !ok {
		return &gateStop{Decision: "deny",
			Message: fmt.Sprintf("secret(s) %v not set for %s/%s — the user was asked to enter them in Teapot; retry after they do", miss, g.Service, g.Env)}
	}
	return nil
}

// gateSetup opens the setup form for need and waits until ready reports the target
// fully configured. label names the target in a refusal ("server root@host");
// notReady is the agent's message when the human hasn't finished in time. An
// answered need is dismissed; a timed-out one stays so the user can finish it.
func (e *Engine) gateSetup(ctx context.Context, need Need, label string, ready func() bool, notReady string) *gateStop {
	if e.Declined(need) {
		return &gateStop{Decision: "deny", Message: declinedMsg(label)}
	}
	e.recordNeed(need)
	if !e.waitFor(ctx, func() bool { return e.Declined(need) || ready() }) {
		return &gateStop{Decision: "setup", Message: notReady}
	}
	if e.Declined(need) {
		return &gateStop{Decision: "deny", Message: declinedMsg(label)}
	}
	e.DismissNeed(need)
	return nil
}

// gateOut is a call's output after the gate: masked text, the secret names stored
// from it, and capture errors for the agent's message.
type gateOut struct {
	Stdout, Stderr string
	Captured       []string
	Errs           []string
}

// gateOutput stores requested captures and any PEM private keys from the raw
// output BEFORE masking — stored values register with the redactor, so the text
// returned here already has them masked.
func (e *Engine) gateOutput(service, env string, caps []compiledCapture, stdout, stderr []byte) gateOut {
	var o gateOut
	for _, c := range caps {
		m := c.re.FindStringSubmatch(string(stdout))
		if m == nil {
			continue
		}
		val := m[0]
		if len(m) > 1 {
			val = m[1]
		}
		if err := e.storeCaptured(service, env, c.name, val); err != nil {
			o.Errs = append(o.Errs, err.Error())
			continue
		}
		o.Captured = append(o.Captured, c.name)
	}
	for _, blob := range [][]byte{stdout, stderr} {
		for _, pk := range privateKeyPEM.FindAllString(string(blob), -1) {
			if name, err := e.storeAuto(service, env, pk); err == nil {
				o.Captured = append(o.Captured, name)
			}
		}
	}
	o.Stdout = e.red.Mask(string(stdout))
	o.Stderr = e.red.Mask(string(stderr))
	return o
}
