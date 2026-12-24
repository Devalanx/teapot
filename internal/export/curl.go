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

	body := a.ReqBody
	var extra, comments []string
	for _, in := range a.Injections {
		mode := strings.ToLower(in.Mode)
		ph := "{{" + in.Secret + "}}"
		var val string
		if resolve != nil && mode != "oauth2_cc" && mode != "sigv4" { // oauth2_cc's token is minted, never exported
			v, ok := resolve(in.Secret)
			if !ok {
				return "", fmt.Errorf("secret %q not available for export", in.Secret)
			}
			val = v
		}
		switch mode {
		case "bearer":
			headers["Authorization"] = "Bearer " + or(resolve != nil, val, ph)
		case "basic":
			if resolve != nil {
				cred := in.Key + ":" + val
				if in.Key == "" {
					cred = val + ":"
				}
				headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(cred))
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
		case "form":
			if body != "" {
				body += "&"
			}
			body += in.Key + "=" + or(resolve != nil, url.QueryEscape(val), ph)
		case "sigv4":
			id, sk := "{{AWS_ACCESS_KEY_ID}}", "{{AWS_SECRET_ACCESS_KEY}}"
			if resolve != nil {
				var ok1, ok2 bool
				id, ok1 = resolve("AWS_ACCESS_KEY_ID")
				sk, ok2 = resolve("AWS_SECRET_ACCESS_KEY")
				if !ok1 || !ok2 {
					return "", fmt.Errorf("AWS keys not available for export")
				}
			}
			extra = append(extra, "  --aws-sigv4 "+shquote("aws:amz:"+in.Region+":"+in.AWSService), "  --user "+shquote(id+":"+sk))
		case "oauth2_cc":
			headers["Authorization"] = "Bearer {{OAUTH2_TOKEN}}"
			comments = append(comments, "# OAUTH2_TOKEN: POST "+in.TokenURL+" with grant_type=client_credentials, client_id="+in.Key+" and the client secret "+in.Secret)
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
	lines = append(lines, extra...)
	if body != "" {
		lines = append(lines, "  --data-raw "+shquote(body))
	}
	out := strings.Join(lines, " \\\n")
	if len(comments) > 0 {
		out = strings.Join(comments, "\n") + "\n" + out
	}
	return out, nil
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
