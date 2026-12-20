// Package export reconstructs shareable artifacts from logged activity: a curl
// command for one call, and a Postman collection from the canonical (latest
// successful) call per code. Secrets are rendered as {{NAME}} placeholders by
// default; a resolver may be supplied for a human-authorized export that inlines
// real values (gated at the call site, never on the agent surface).
package export

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/elitesoft/teapot/internal/store"
)

// Resolver returns a secret's real value for a human-authorized resolved export.
// ok is false when the value is unavailable.
type Resolver func(secretName string) (string, bool)

// CurlPlaceholder renders a curl with secrets as {{NAME}} placeholders — safe to
// copy, paste, and commit.
func CurlPlaceholder(a store.Activity) (string, error) { return curl(a, nil) }

// CurlResolved renders a curl with real secret values inlined via resolve. For the
// human-only "copy with secrets" path. Errors if a referenced secret is missing.
func CurlResolved(a store.Activity, resolve Resolver) (string, error) {
	if resolve == nil {
		return "", fmt.Errorf("resolver required for a resolved export")
	}
	return curl(a, resolve)
}

func curl(a store.Activity, resolve Resolver) (string, error) {
	method := strings.ToUpper(a.Method)
	if method == "" {
		method = "GET"
	}
	rawURL := a.URL
	headers := map[string]string{}
	for k, v := range a.ReqHeaders {
		headers[k] = v
	}

	for _, in := range a.Injections {
		ph := "{{" + in.Secret + "}}"
		var val string
		if resolve != nil {
			v, ok := resolve(in.Secret)
			if !ok {
				return "", fmt.Errorf("secret %q not available for export", in.Secret)
			}
			val = v
		}
		switch strings.ToLower(in.Mode) {
		case "bearer":
			headers["Authorization"] = "Bearer " + or(resolve != nil, val, ph)
		case "basic":
			if resolve != nil {
				headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(in.Key+":"+val))
			} else {
				headers["Authorization"] = "Basic " + ph
			}
		case "header":
			headers[in.Key] = or(resolve != nil, val, ph)
		case "query":
			u, err := url.Parse(rawURL)
			if err != nil {
				return "", err
			}
			q := u.Query()
			q.Set(in.Key, or(resolve != nil, val, ph))
			u.RawQuery = q.Encode()
			rawURL = u.String()
		default:
			return "", fmt.Errorf("unknown injection mode %q", in.Mode)
		}
	}

	lines := []string{fmt.Sprintf("curl -X %s %s", method, shquote(rawURL))}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		lines = append(lines, fmt.Sprintf("  -H %s", shquote(k+": "+headers[k])))
	}
	if a.ReqBody != "" {
		lines = append(lines, "  --data-raw "+shquote(a.ReqBody))
	}
	return strings.Join(lines, " \\\n"), nil
}

func or(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

// shquote wraps s in single quotes, escaping embedded single quotes the POSIX way.
func shquote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
