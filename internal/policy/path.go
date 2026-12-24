package policy

import (
	"net/url"
	"path"
	"strings"
)

// plainPath is u's path when the server reads it the way Teapot does: no
// non-default percent-escapes (such as an escaped slash), no dot segments, no
// doubled slashes; one trailing slash is dropped. ok is false otherwise, and such a
// path never matches a rule — it falls back to the method (fail safe).
func plainPath(u *url.URL) (string, bool) {
	if u == nil || u.RawPath != "" || u.Path == "" {
		return "", false
	}
	p := u.Path
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	if path.Clean(p) != p {
		return "", false
	}
	return p, true
}

// PathListed reports whether u's path matches one of list: an exact path, or a
// prefix for an entry ending in "*" (AC-24b).
func PathListed(u *url.URL, list []string) bool {
	p, ok := plainPath(u)
	if !ok {
		return false
	}
	for _, l := range list {
		if pre, star := strings.CutSuffix(l, "*"); star {
			if strings.HasPrefix(p, pre) {
				return true
			}
		} else if p == l {
			return true
		}
	}
	return false
}

// IsGraphQLPath reports whether u is a GraphQL endpoint: its path ends in
// /graphql, or is listed in list (spec §3).
func IsGraphQLPath(u *url.URL, list []string) bool {
	p, ok := plainPath(u)
	if !ok {
		return false
	}
	return strings.HasSuffix(strings.ToLower(p), "/graphql") || PathListed(u, list)
}
