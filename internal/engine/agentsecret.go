package engine

import (
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"

	"github.com/elitesoft/teapot/internal/audit"
)

var secretNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// AgentSetSecret lets the AGENT deposit a secret it was given (value) or have
// Teapot generate one it never sees (generate > 0 = length). After this the agent
// can only use it by reference ({{secret.NAME}}); there is no read path back.
//
// It never overwrites: an agent-controlled value replacing a human-set credential
// would destroy it (or swap in one the agent knows). Rotation is the human's job.
func (e *Engine) AgentSetSecret(service, env, name, value string, generate int) error {
	if !secretNameRe.MatchString(name) {
		return fmt.Errorf("secret name %q: use letters, digits, _ . - (max 64)", name)
	}
	if msg := e.agentGuard(service, env); msg != "" {
		return errors.New(msg)
	}
	if (value == "") == (generate <= 0) {
		return errors.New("give exactly one of value or generate")
	}
	if generate > 256 {
		return errors.New("generate length max 256")
	}
	if _, err := e.EnsureService(service); err != nil {
		return err
	}
	if _, ok := e.store.GetEnv(service, env); !ok {
		return fmt.Errorf("environment %q not found for %q", env, service)
	}
	if e.vault.Has(service, env, name) {
		return fmt.Errorf("secret %s already exists in %s/%s — only the user can change it (in the Teapot console)", name, service, env)
	}
	if generate > 0 {
		value = randomSecret(generate)
	}
	err := e.setSecret(service, env, name, value)
	if err == nil {
		e.auditRec("secret_set", service, env, audit.Agent, "ok", name)
	}
	return err
}

// randomSecret returns n chars from a shell- and URL-safe alphabet.
func randomSecret(n int) string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789_-"
	limit := 256 / len(alphabet) * len(alphabet) // reject bytes above this: no modulo bias
	out := make([]byte, 0, n)
	buf := make([]byte, 64)
	for len(out) < n {
		_, _ = rand.Read(buf) // crypto/rand.Read never fails (Go 1.24+)
		for _, c := range buf {
			if int(c) < limit && len(out) < n {
				out = append(out, alphabet[int(c)%len(alphabet)])
			}
		}
	}
	return string(out)
}
