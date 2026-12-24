package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
)

// A plan is several gated steps approved on one card. Each step is exactly the
// request the agent will later send to call / ssh_exec / sql_query / winrm_exec;
// its approval key is computed by the same function the real tool uses, so
// approving the plan grants each listed request once (for planTTL) and nothing
// else: a changed or extra step asks as usual.
const (
	planTTL      = 30 * time.Minute
	maxPlanSteps = 50
)

// PlanStep is one step; exactly one request is set, matching Tool.
type PlanStep struct {
	Tool  string // call | ssh_exec | sql_query | winrm_exec
	Call  *CallRequest
	SSH   *SSHRequest
	SQL   *SQLRequest
	WinRM *WinRMRequest
}

// PlanRequest is the agent's plan for one service/env.
type PlanRequest struct {
	Service, Env, Reason string
	Steps                []PlanStep
}

// PlanResult is what the agent gets back.
type PlanResult struct {
	Decision  string    `json:"decision"` // allow | ask | deny
	Steps     int       `json:"steps"`
	Expires   time.Time `json:"expires,omitzero"` // when unused step grants lapse
	PendingID int64     `json:"pending_id,omitempty"`
	Message   string    `json:"message,omitempty"`
}

// Plan shows the plan to the human as one card and waits for the decision.
func (e *Engine) Plan(ctx context.Context, r PlanRequest) (*PlanResult, error) {
	if r.Service == "" || r.Env == "" {
		return nil, errors.New("plan needs service and env (a plan covers one service/env)")
	}
	if len(r.Steps) == 0 || len(r.Steps) > maxPlanSteps {
		return nil, fmt.Errorf("a plan has 1 to %d steps", maxPlanSteps)
	}
	if msg := e.agentGuard(r.Service, r.Env); msg != "" { // stopped env / rate limit: no plan cards either
		return &PlanResult{Decision: "deny", Steps: len(r.Steps), Message: msg}, nil
	}
	env, ok := e.store.GetEnv(r.Service, r.Env)
	if !ok {
		return nil, fmt.Errorf("environment %q not found for service %q — set it up first by calling the tool directly", r.Env, r.Service)
	}
	if env.Disabled {
		return &PlanResult{Decision: "deny", Steps: len(r.Steps), Message: "environment " + r.Service + "/" + r.Env + " is disabled"}, nil
	}
	svc, _ := e.store.GetService(r.Service)
	var keys, texts []string
	for i, s := range r.Steps {
		key, text, eff, err := e.planStep(r.Service, r.Env, svc, env, s)
		if err != nil {
			return nil, fmt.Errorf("step %d (%s): %w", i+1, s.Tool, err)
		}
		if policy.Decide(env.Access, eff) == policy.Deny {
			return &PlanResult{Decision: "deny", Steps: len(r.Steps),
				Message: fmt.Sprintf("step %d: the environment's access level forbids it — nothing in the plan was approved", i+1)}, nil
		}
		keys = append(keys, key)
		texts = append(texts, s.Tool+": "+text)
	}
	sum := sha256.Sum256([]byte(strings.Join(keys, "\x00\x00")))
	key := "plan:" + hex.EncodeToString(sum[:16])
	e.pendMu.Lock()
	delete(e.approved, approvalKey(r.Service, r.Env, key)) // a stale "approved" marker from an earlier, unwaited plan
	e.pendMu.Unlock()

	numbered := make([]string, len(texts))
	for i, t := range texts {
		numbered[i] = fmt.Sprintf("%d. %s", i+1, t)
	}
	if msg := tooBigToApprove(strings.Join(numbered, "\n\n")); msg != "" {
		return &PlanResult{Decision: "deny", Steps: len(r.Steps), Message: msg}, nil
	}
	pid := e.recordPending(Pending{Kind: "plan", Code: "plan", Service: r.Service, Env: r.Env, Method: "PLAN",
		Host: planTarget(env), Reason: r.Reason, Request: strings.Join(numbered, "\n\n"), Steps: texts, key: key, planKeys: keys})
	approved, denied := e.waitApproval(ctx, r.Service, r.Env, key, pid)
	res := &PlanResult{Steps: len(keys), PendingID: pid}
	switch {
	case denied:
		res.Decision, res.Message = "deny", "the user denied this plan"
	case approved:
		res.Decision, res.PendingID, res.Expires = "allow", 0, e.now().Add(planTTL)
		res.Message = "approved: each listed step runs once without asking, for 30 minutes — send each exactly as listed; anything else asks as usual"
	default:
		res.Decision = "ask"
		res.Message = "the user didn't approve this plan in time — tell them; send the same plan again to ask again"
	}
	return res, nil
}

// planStep computes a step's approval key (as its tool will), its masked text for
// the card, and its effect. The step's service/env default to the plan's.
func (e *Engine) planStep(service, envName string, svc *store.Service, env store.Env, s PlanStep) (key, text string, eff policy.Effect, err error) {
	same := func(sv, en *string) error {
		if *sv == "" {
			*sv = service
		}
		if *en == "" {
			*en = envName
		}
		if *sv != service || *en != envName {
			return errors.New("a plan covers one service/env: drop service/env from the step or use the plan's")
		}
		return nil
	}
	switch {
	case s.Tool == "call" && s.Call != nil:
		r := *s.Call
		if err := same(&r.Service, &r.Env); err != nil {
			return "", "", 0, err
		}
		if r.IsAuth {
			return "", "", 0, errors.New("a login call (is_auth) can't be planned — call it directly")
		}
		if len(r.Injections) == 0 && svc != nil && svc.Auth != nil { // as callOnce: the service's auth is part of the key
			r.Injections = []store.Injection{*svc.Auth}
		}
		eff, refuse := httpEffect(r, env)
		if refuse != "" {
			return "", "", 0, errors.New(refuse)
		}
		return httpApprovalCode(r), e.httpRequestText(r), eff, nil
	case s.Tool == "ssh_exec" && s.SSH != nil:
		r := *s.SSH
		if err := same(&r.Service, &r.Env); err != nil {
			return "", "", 0, err
		}
		if env.SSH == nil {
			return "", "", 0, errors.New("this env is not an SSH login")
		}
		if secretRef.MatchString(r.Command) || secretRef.MatchString(r.Cwd) {
			return "", "", 0, errors.New("secret references are only allowed in stdin")
		}
		return e.sshCode(r), e.sshRequestText(r), policy.ClassifyCommand(r.Command, env.SSH.ReadOnly), nil
	case s.Tool == "sql_query" && s.SQL != nil:
		r := *s.SQL
		if err := same(&r.Service, &r.Env); err != nil {
			return "", "", 0, err
		}
		if env.DB == nil {
			return "", "", 0, errors.New("this env is not a database login")
		}
		if secretRef.MatchString(r.Query) {
			return "", "", 0, errors.New("secret references are only allowed in params")
		}
		cl, err := sqlConnector{}.Classify(dbEndpoint(service, envName, env.DB), ConnRequest{Text: r.Query, Params: r.Params})
		return e.sqlCode(r), e.sqlRequestText(r), cl.Effect, err
	case s.Tool == "winrm_exec" && s.WinRM != nil:
		r := *s.WinRM
		if err := same(&r.Service, &r.Env); err != nil {
			return "", "", 0, err
		}
		if env.WinRM == nil {
			return "", "", 0, errors.New("this env is not a Windows login")
		}
		if secretRef.MatchString(r.Script) {
			return "", "", 0, errors.New("secret references are only allowed in stdin")
		}
		cl, err := winrmConnector{}.Classify(winrmEndpointOf(service, envName, env.WinRM), ConnRequest{Text: r.Script, Stdin: r.Stdin})
		return e.winrmCode(r), e.winrmRequestText(r), cl.Effect, err
	}
	return "", "", 0, errors.New("tool must be call, ssh_exec, sql_query or winrm_exec")
}

// grantPlanLocked grants each step of an approved plan once, for planTTL, plus the
// plan's own key so the waiting Plan call sees the approval. A standing grant
// (session/timed) on a step already covers it and is left as it is. Caller holds pendMu.
func (e *Engine) grantPlanLocked(p Pending) {
	now := e.now()
	until := now.Add(planTTL)
	for _, k := range p.planKeys {
		k = approvalKey(p.Service, p.Env, k)
		g, ok := e.approved[k]
		ok = ok && (g.until.IsZero() || now.Before(g.until))
		switch {
		case ok && g.keep:
		case ok: // the same step listed twice, or an earlier one-shot still unused
			g.uses = max(g.uses, 1) + 1
			e.approved[k] = g
		default:
			e.approved[k] = grant{until: until, uses: 1}
		}
	}
	e.approved[approvalKey(p.Service, p.Env, p.key)] = grant{until: until}
}

// planTarget names the env's endpoint on the card.
func planTarget(env store.Env) string {
	switch {
	case env.SSH != nil:
		return env.SSH.User + "@" + env.SSH.Addr
	case env.DB != nil:
		return dbLabel(env.DB)
	case env.WinRM != nil:
		return winrmLabel(env.WinRM)
	}
	return strings.Join(env.Hosts, ", ")
}
