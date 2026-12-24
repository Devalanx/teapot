package engine

import (
	"net/url"
	"regexp"
	"strings"
)

// AuthGuess is Teapot's pick of how a new API authenticates, shown preselected in
// the setup form (the user can change it). From says why, in plain words.
type AuthGuess struct {
	Mode string `json:"mode"`          // bearer | basic | header | query | none
	Key  string `json:"key,omitempty"` // header name / query parameter / basic username
	From string `json:"from"`
}

var (
	authHeaderName = regexp.MustCompile(`(?i)(api[-_]?key|token|auth|secret|key$)`)
	authQueryName  = regexp.MustCompile(`(?i)^(api[-_]?key|apikey|key|token|access[-_]?token|auth[-_]?token)$`)
)

// knownAPIs: how well-known APIs expect their credential. Matched on the host suffix.
// ponytail: a short list of common ones; the user corrects anything else in the form.
var knownAPIs = []struct {
	suffix string
	guess  AuthGuess
}{
	{"github.com", AuthGuess{Mode: "bearer", From: "GitHub uses a bearer token"}},
	{"gitlab.com", AuthGuess{Mode: "header", Key: "PRIVATE-TOKEN", From: "GitLab uses the PRIVATE-TOKEN header"}},
	{"atlassian.net", AuthGuess{Mode: "basic", From: "Atlassian uses your email + API token"}},
	{"slack.com", AuthGuess{Mode: "bearer", From: "Slack uses a bearer token"}},
	{"api.openai.com", AuthGuess{Mode: "bearer", From: "OpenAI uses a bearer token"}},
	{"api.anthropic.com", AuthGuess{Mode: "header", Key: "x-api-key", From: "Anthropic uses the x-api-key header"}},
	{"api.stripe.com", AuthGuess{Mode: "bearer", From: "Stripe uses a bearer secret key"}},
	{"datadoghq.com", AuthGuess{Mode: "header", Key: "DD-API-KEY", From: "Datadog uses the DD-API-KEY header"}},
	{"api.cloudflare.com", AuthGuess{Mode: "bearer", From: "Cloudflare uses a bearer token"}},
	{"sentry.io", AuthGuess{Mode: "bearer", From: "Sentry uses a bearer token"}},
}

// guessAuth picks the auth method for a new API: the agent's hint first (it read the
// API's docs), then what the request itself shows (an auth header or query
// parameter left for Teapot to fill), then known APIs, then a bearer token.
func guessAuth(r CallRequest, host string) AuthGuess {
	if h := strings.TrimSpace(r.AuthHint); h != "" {
		mode, key, _ := strings.Cut(h, ":")
		mode = strings.ToLower(strings.TrimSpace(mode))
		switch mode {
		case "bearer", "basic", "header", "query", "none":
			return AuthGuess{Mode: mode, Key: strings.TrimSpace(key), From: "suggested by the agent"}
		}
	}
	for k, v := range r.Headers {
		if strings.EqualFold(k, "Authorization") {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "basic") {
				return AuthGuess{Mode: "basic", From: "the request uses Basic auth"}
			}
			return AuthGuess{Mode: "bearer", From: "the request uses an Authorization header"}
		}
	}
	for k := range r.Headers {
		if authHeaderName.MatchString(k) {
			return AuthGuess{Mode: "header", Key: k, From: "the request has a " + k + " header"}
		}
	}
	if u, err := url.Parse(r.URL); err == nil {
		for k := range u.Query() {
			if authQueryName.MatchString(k) {
				return AuthGuess{Mode: "query", Key: k, From: "the URL has a " + k + " parameter"}
			}
		}
	}
	h := strings.ToLower(host)
	for _, k := range knownAPIs {
		if h == k.suffix || strings.HasSuffix(h, "."+k.suffix) {
			return k.guess
		}
	}
	if strings.Contains(h, "sonar") {
		return AuthGuess{Mode: "basic", From: "SonarQube sends the token as the username"}
	}
	return AuthGuess{Mode: "bearer", From: "the most common kind — change it if the API's docs say otherwise"}
}
