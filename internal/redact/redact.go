// Package redact is the single egress chokepoint: every byte that leaves Teapot
// for the agent passes through a Redactor, which replaces any registered secret
// value with a fixed mask.
//
// Two invariants make it safe:
//   - Register-before-emit: a secret's value is registered the moment it enters the
//     process, before any response that might echo it is produced.
//   - Append-only: a value is never un-registered, so a live secret can never be
//     accidentally un-masked (e.g. because a duplicate still uses it).
package redact

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Mask is what a registered secret becomes on the way out.
const Mask = "[REDACTED]"

// Redactor masks registered secret values wherever they appear in outgoing data.
// The zero value is not usable; call New. Safe for concurrent use.
type Redactor struct {
	mu     sync.RWMutex
	values []string // registered secrets, kept longest-first (see Mask)
	// wrapped matches encoded forms broken across lines (base64 wraps at 76 cols,
	// openssl at 64, hexdump-style tools too), which a plain substring match misses.
	wrapped []*regexp.Regexp
}

// New returns an empty Redactor.
func New() *Redactor { return &Redactor{} }

// Add registers a secret value to be masked on egress, plus its common encodings
// (see encodings). Empty values are ignored; duplicates are collapsed. Values are
// kept longest-first so that when one secret is a substring of another, the longer
// one is masked first and the shorter can't reveal a fragment of it.
func (r *Redactor) Add(secret string) {
	if secret == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range append([]string{secret}, encodings(secret)...) {
		if !r.has(v) {
			r.values = append(r.values, v)
		}
	}
	for _, v := range encodings(secret) {
		if len(v) >= minWrapped && v != url.QueryEscape(secret) {
			r.wrapped = append(r.wrapped, wrapRe(v))
		}
	}
	sort.SliceStable(r.values, func(i, j int) bool {
		return len(r.values[i]) > len(r.values[j])
	})
}

func (r *Redactor) has(s string) bool {
	for _, v := range r.values {
		if v == s {
			return true
		}
	}
	return false
}

// minWrapped: encoded forms this long or longer are also matched across line breaks.
const minWrapped = 12

// wrapRe matches v with an optional line break (and indentation) between any two characters.
func wrapRe(v string) *regexp.Regexp {
	parts := make([]string, len(v))
	for i, c := range v {
		parts[i] = regexp.QuoteMeta(string(c))
	}
	return regexp.MustCompile(strings.Join(parts, `(?:\r?\n[ \t]*)?`))
}

// minEncoded skips encodings of very short secrets: their encoded forms are short
// enough to collide with ordinary output.
const minEncoded = 6

// encodings returns the forms a secret commonly takes when echoed back: base64
// (std/url, padded/raw), hex, URL- and JSON-escaped. For base64 it also adds the
// encoding of the longest 3-byte-aligned prefix, which is what appears when the
// secret is the start of a longer encoded stream (e.g. `echo $S | base64`).
//
// ponytail: catches the common echo shapes, not deliberate obfuscation (offset
// base64, rev, char splitting). Command-running connectors rely on approval for that.
func encodings(s string) []string {
	if len(s) < minEncoded {
		return nil
	}
	b := []byte(s)
	out := []string{
		base64.StdEncoding.EncodeToString(b),
		base64.URLEncoding.EncodeToString(b),
		hex.EncodeToString(b),
		strings.ToUpper(hex.EncodeToString(b)),
		url.QueryEscape(s),
	}
	if n := len(b) / 3 * 3; n >= minEncoded {
		out = append(out, base64.RawStdEncoding.EncodeToString(b[:n]), base64.RawURLEncoding.EncodeToString(b[:n]))
	}
	if j, err := json.Marshal(s); err == nil {
		out = append(out, string(j[1:len(j)-1]))
	}
	var uniq []string
	for _, v := range out {
		if v != s && len(v) >= minEncoded && !contains(uniq, v) {
			uniq = append(uniq, v)
		}
	}
	return uniq
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// Mask returns s with every registered secret replaced by Mask.
func (r *Redactor) Mask(s string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, v := range r.values {
		if strings.Contains(s, v) {
			s = strings.ReplaceAll(s, v, Mask)
		}
	}
	if strings.Contains(s, "\n") {
		for _, re := range r.wrapped {
			s = re.ReplaceAllString(s, Mask)
		}
	}
	return s
}

// MaskBytes is Mask for a byte slice. The input is not modified.
func (r *Redactor) MaskBytes(b []byte) []byte {
	return []byte(r.Mask(string(b)))
}

// Len reports how many distinct secrets are registered (for diagnostics/tests).
func (r *Redactor) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.values)
}
