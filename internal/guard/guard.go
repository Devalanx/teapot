// Package guard holds the exfil check: a request's target host must be on the
// environment's allowlist. This is the boundary that stops a secret being sent
// anywhere the human didn't permit, so it is a small, pure, heavily-tested unit.
package guard

import (
	"net/url"
	"strings"
)

// HostAllowed reports whether rawURL targets a permitted host. It returns the
// parsed host (lowercased, port stripped) for logging.
//
// An EMPTY allowlist means unrestricted (ok = true). A non-empty allowlist permits
// only an exact host match. A malformed URL or one without a host is never allowed.
func HostAllowed(rawURL string, allow []string) (host string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return "", false
	}
	host = strings.ToLower(u.Hostname()) // Hostname() strips any :port
	if host == "" {
		return "", false
	}
	if len(allow) == 0 {
		return host, true
	}
	for _, a := range allow {
		if strings.ToLower(strings.TrimSpace(a)) == host {
			return host, true
		}
	}
	return host, false
}
