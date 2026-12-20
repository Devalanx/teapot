// Package policy decides whether the AGENT may run a given call in a given
// environment. It is pure: no I/O, no state. The human is never passed through
// here — human calls bypass policy entirely (the human is the trust root).
package policy

import "strings"

// Access is an environment's AI-access level, from most to least permissive.
type Access int

const (
	// Open: the agent may read and write freely (delete still asks).
	Open Access = iota
	// Guarded: reads run; writes and deletes need human approval.
	Guarded
	// Ask: every agent call needs human approval.
	Ask
	// Locked: the agent may not call at all.
	Locked
	// Full: the agent may do everything without asking — writes, deletes, sudo,
	// commands that use secrets, downloads. Appended last so stored values of the
	// other levels keep their meaning. Where secrets may be SENT (host allowlist,
	// pinned SSH host key) still applies: that is not an approval.
	Full
)

// Effect classifies what a call does, derived from the HTTP method.
type Effect int

const (
	Read Effect = iota
	Write
	Delete
)

// Decision is the outcome of a policy check.
type Decision int

const (
	// Allow: run it now.
	Allow Decision = iota
	// AskHuman: hold it and request human approval.
	AskHuman
	// Deny: refuse outright.
	Deny
)

// Decide maps an access level and an effect to a decision. An unrecognized access
// value fails SAFE to AskHuman — a corrupt/typo'd level must never silently grant
// the agent access.
func Decide(a Access, e Effect) Decision {
	switch a {
	case Open:
		if e == Delete {
			return AskHuman // never silently delete, even at full access
		}
		return Allow
	case Guarded:
		if e == Read {
			return Allow
		}
		return AskHuman
	case Ask:
		return AskHuman
	case Locked:
		return Deny
	case Full:
		return Allow
	default:
		return AskHuman
	}
}

// EffectForMethod classifies an HTTP method. Unknown/empty methods are treated as
// Write (the safe default — assume it mutates).
func EffectForMethod(method string) Effect {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS", "TRACE":
		return Read
	case "DELETE":
		return Delete
	default:
		return Write
	}
}

// ParseAccess converts a string to an Access. ok is false for an unknown value;
// callers should treat unknown as the most restrictive sensible default.
func ParseAccess(s string) (Access, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "open":
		return Open, true
	case "guarded":
		return Guarded, true
	case "ask":
		return Ask, true
	case "locked":
		return Locked, true
	case "full":
		return Full, true
	default:
		return Locked, false
	}
}

// String renders an Access as its canonical lowercase name.
func (a Access) String() string {
	switch a {
	case Open:
		return "open"
	case Guarded:
		return "guarded"
	case Ask:
		return "ask"
	case Locked:
		return "locked"
	case Full:
		return "full"
	default:
		return "unknown"
	}
}

// String renders a Decision.
func (d Decision) String() string {
	switch d {
	case Allow:
		return "allow"
	case AskHuman:
		return "ask"
	case Deny:
		return "deny"
	default:
		return "unknown"
	}
}

// DefaultReadOnly is the command prefixes treated as reads when an SSH env sets
// none. Only commands that cannot change state with any arguments belong here
// (so not hostname/date/journalctl, which can set or vacuum).
var DefaultReadOnly = []string{
	"ls", "cat", "head", "tail", "grep", "wc", "stat", "df", "du", "free",
	"uptime", "whoami", "id", "uname", "pwd", "ps", "systemctl status",
}

// shellMeta are characters that let one command line do more than one thing
// (chaining, pipes, redirects, substitution, escapes). Any of them makes a
// command a Write: matching a prefix of a full shell line is not safe otherwise.
const shellMeta = ";|&$`<>()\\\n\r"

// ClassifyCommand classifies a remote shell command. It is a Read only when it has
// no shell metacharacters and starts with one of readOnly's word prefixes (nil =
// DefaultReadOnly). Everything else is a Write — the safe default.
func ClassifyCommand(cmd string, readOnly []string) Effect {
	if readOnly == nil {
		readOnly = DefaultReadOnly
	}
	if strings.ContainsAny(cmd, shellMeta) {
		return Write
	}
	words := strings.Fields(cmd)
	for _, ro := range readOnly {
		pre := strings.Fields(ro)
		if len(pre) == 0 || len(words) < len(pre) {
			continue
		}
		match := true
		for i, w := range pre {
			if words[i] != w {
				match = false
				break
			}
		}
		if match {
			return Read
		}
	}
	return Write
}
