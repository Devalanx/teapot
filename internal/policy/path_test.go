package policy

import (
	"net/url"
	"testing"
)

// AC-24b: listed POST paths, exact or with a trailing *; only plain paths match.
func TestPathListed(t *testing.T) {
	list := []string{"/search", "/v1/query/*"}
	for raw, want := range map[string]bool{
		"https://x/search":                true,
		"https://x/search/":               true,
		"https://x/search?q=1":            true,
		"https://x/searchx":               false,
		"https://x/v1/query/run":          true,
		"https://x/v1/other":              false,
		"https://x/admin/../search":       false, // dot segments
		"https://x/search%2F..%2Fadmin":   false, // escaped slash
		"https://x//search":               false, // doubled slash
		"https://x/v1/query/../../delete": false,
	} {
		u, _ := url.Parse(raw)
		if got := PathListed(u, list); got != want {
			t.Errorf("%s: got %v", raw, got)
		}
	}
}

func TestIsGraphQLPath(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://x/graphql":        true,
		"https://x/api/GraphQL/":   true,
		"https://x/gql":            true, // listed
		"https://x/graphql2":       false,
		"https://x/a/..%2Fgraphql": false,
	} {
		u, _ := url.Parse(raw)
		if got := IsGraphQLPath(u, []string{"/gql"}); got != want {
			t.Errorf("%s: got %v", raw, got)
		}
	}
}
