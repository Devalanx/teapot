package engine

import "strings"

// The output ring: the last outRingSize bytes of server/API output Teapot returned
// to the agent (already masked, in memory only). An approval whose request repeats
// a run of fromOutputRun characters from it is flagged "built from server output":
// a prompt injection in that output may be what the agent is now acting on.
const (
	outRingSize   = 64 << 10
	fromOutputRun = 16
)

// remember appends masked output the agent is about to see.
func (e *Engine) remember(s string) {
	if s == "" {
		return
	}
	e.outMu.Lock()
	defer e.outMu.Unlock()
	e.outRing += "\n" + s
	if n := len(e.outRing) - outRingSize; n > 0 {
		e.outRing = e.outRing[n:]
	}
}

// fromOutput reports whether text contains a run of fromOutputRun bytes that also
// appears in the ring. Runs of one repeated character (padding, rules) don't count.
func (e *Engine) fromOutput(text string) bool {
	if len(text) < fromOutputRun {
		return false
	}
	runs := make(map[string]struct{}, len(text))
	for i := 0; i+fromOutputRun <= len(text); i++ {
		w := text[i : i+fromOutputRun]
		if strings.Count(w, w[:1]) < fromOutputRun {
			runs[w] = struct{}{}
		}
	}
	e.outMu.Lock()
	defer e.outMu.Unlock()
	for i := 0; i+fromOutputRun <= len(e.outRing); i++ {
		if _, ok := runs[e.outRing[i:i+fromOutputRun]]; ok {
			return true
		}
	}
	return false
}
