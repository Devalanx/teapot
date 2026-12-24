package policy

import (
	"errors"
	"regexp"
	"strings"
)

// ErrEmptyScript: nothing to run.
var ErrEmptyScript = errors.New("script is required")

// DefaultPSReadOnly lists the commands that are reads: a verb prefix ending in
// "-", or a full cmdlet name. Format-* is not here: Format-Volume formats a disk.
var DefaultPSReadOnly = []string{"get-", "test-", "measure-", "select-object", "where-object", "sort-object",
	"format-table", "format-list", "format-wide", "format-custom", "out-string"}

// psWrite: characters outside quotes that let a line do more than run one
// pipeline of cmdlets (statements, call operators, redirection, subexpressions,
// script blocks, escapes, comments).
const psWrite = ";&<>(){}`#"

// psWriteParams: parameters that turn a read cmdlet into a change
// (Get-WindowsUpdate -Install). PowerShell accepts any unique prefix.
var psWriteParams = []string{"install", "repair", "download", "autoreboot", "acceptall", "forcereboot"}

// psNorm maps the dashes and quotes PowerShell treats as - ' " to ASCII.
var psNorm = strings.NewReplacer("–", "-", "—", "-", "―", "-",
	"‘", "'", "’", "'", "‚", "'", "‛", "'",
	"“", `"`, "”", `"`, "„", `"`)

var (
	psWord    = regexp.MustCompile(`[A-Za-z0-9_-]+`)
	psCmdName = regexp.MustCompile(`^[a-z]+-[a-z0-9]+$`)
)

func psDeleteWord(w string) bool {
	switch w {
	case "rm", "del", "rd", "ri", "erase", "rmdir", "delete",
		"clear-disk", "format-volume", "initialize-disk", "clear-recyclebin":
		return true
	}
	return strings.HasPrefix(w, "remove-") || strings.HasPrefix(w, "uninstall-")
}

// ClassifyPowerShell classifies a script (spec §5, AC-43). readOnly adds read
// commands (as in DefaultPSReadOnly). Only an empty script is an error.
func ClassifyPowerShell(script string, readOnly []string) (Effect, error) {
	s := psNorm.Replace(script)
	if strings.TrimSpace(s) == "" {
		return Write, ErrEmptyScript
	}
	// Delete words count anywhere, quoted text included: iex 'rm x' deletes.
	for _, w := range psWord.FindAllString(strings.ToLower(s), -1) {
		if psDeleteWord(strings.TrimLeft(w, "-")) {
			return Delete, nil
		}
	}
	segs, write, ok := psSplit(s)
	if !ok {
		return Delete, nil // unterminated quote: what runs can't be told
	}
	if write {
		return Write, nil
	}
	ro := append([]string{}, DefaultPSReadOnly...)
	for _, r := range readOnly {
		ro = append(ro, strings.ToLower(strings.TrimSpace(r)))
	}
	for _, seg := range segs {
		f := strings.Fields(seg)
		if len(f) == 0 || !psReadCmd(strings.ToLower(f[0]), ro) {
			return Write, nil
		}
		for _, a := range f[1:] {
			if psWriteParam(a) {
				return Write, nil
			}
		}
	}
	return Read, nil
}

func psReadCmd(w string, ro []string) bool {
	if !psCmdName.MatchString(w) {
		return false // aliases, paths, module-qualified names: a script can shadow a cmdlet
	}
	for _, r := range ro {
		if strings.HasSuffix(r, "-") {
			if strings.HasPrefix(w, r) {
				return true
			}
		} else if w == r {
			return true
		}
	}
	return false
}

func psWriteParam(a string) bool {
	a = strings.ToLower(a)
	if !strings.HasPrefix(a, "-") {
		return false
	}
	a = strings.TrimLeft(a, "-")
	if i := strings.IndexByte(a, ':'); i >= 0 {
		a = a[:i]
	}
	if len(a) < 3 {
		return false
	}
	for _, p := range psWriteParams {
		if strings.HasPrefix(p, a) {
			return true
		}
	}
	return false
}

// psSplit splits s on | outside quotes; quoted text becomes an empty string so callers see
// only code. write: a psWrite character outside quotes, a newline anywhere, or
// $( or a backtick inside "…" (PowerShell runs or escapes them there). ok is
// false for an unterminated quote.
func psSplit(s string) (segs []string, write, ok bool) {
	rs := []rune(s)
	var cur strings.Builder
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case c == '\'' || c == '"':
			j := i + 1
			for ; j < len(rs); j++ {
				if rs[j] == c {
					if j+1 < len(rs) && rs[j+1] == c { // '' or "" is an escaped quote
						j++
						continue
					}
					break
				}
				switch {
				case rs[j] == '\n' || rs[j] == '\r':
					write = true
				case c == '"' && rs[j] == '`':
					write = true
				case c == '"' && rs[j] == '$' && j+1 < len(rs) && rs[j+1] == '(':
					write = true
				}
			}
			if j >= len(rs) {
				return nil, write, false
			}
			cur.WriteString("''")
			i = j
		case c == '|':
			segs = append(segs, cur.String())
			cur.Reset()
		default:
			if c == '\n' || c == '\r' || strings.ContainsRune(psWrite, c) {
				write = true
			}
			cur.WriteRune(c)
		}
	}
	return append(segs, cur.String()), write, true
}

// winCred: names of Windows credential stores and the tools that dump them.
var winCred = regexp.MustCompile(`(?i)(\bsam\b|\bsecurity\b|config\\(sam|security|system)\b|ntds\.dit|\bntdsutil\b|\.ssh\b|` +
	`convertfrom-securestring|get-credential|get-storedcredential|export-pfxcertificate|\bcmdkey\b|\bvaultcmd\b|` +
	`unattend(ed)?\.xml|sysprep\.xml|\breg(\.exe)?\s+save\b|\bvssadmin\b|mimikatz|sekurlsa|lsadump|\blsass\b|procdump|comsvcs|` +
	`\bdpapi\b|protecteddata|\.kdbx\b)`)

// TouchesWinCredentials reports whether a script names a place Windows keeps
// credentials (AC-47). Best effort, like TouchesCredentials: it can't see a
// name built at run time; the account's own rights are the real limit.
func TouchesWinCredentials(script string) bool {
	s := psNorm.Replace(script)
	return winCred.MatchString(s) || TouchesCredentials(s)
}
