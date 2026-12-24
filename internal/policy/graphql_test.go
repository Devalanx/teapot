package policy

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func gqlBody(doc, op string) string {
	m := map[string]any{"query": doc}
	if op != "" {
		m["operationName"] = op
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// AC-24, AC-25, AC-26: the operation decides, whatever the method; unknown → Write.
func TestClassifyGraphQL(t *testing.T) {
	cases := []struct {
		doc, op string
		want    GraphQL
	}{
		{"{ me { id } }", "", GQLRead},
		{"  # list users\n query Users { users { id } }", "", GQLRead},
		{"query($id: ID = \"x{\") { user(id: $id) { name } }", "", GQLRead},
		{"query Q @cached(ttl: {a: 1}) { a }", "", GQLRead},
		{"query { a(s: \"\"\"has } and \\\"\"\" inside\"\"\") }", "", GQLRead},
		{"fragment F on User { id } query { me { ...F } }", "", GQLRead},
		{"mutation { deleteUser(id: 1) }", "", GQLWrite},
		{"mutation M { x }", "", GQLWrite},
		{"subscription { events { id } }", "", GQLSubscription},
		{"query A { a } mutation B { b }", "A", GQLRead},
		{"query A { a } mutation B { b }", "B", GQLWrite},
		{"query A { a } mutation B { b }", "", GQLWrite},  // several and no name
		{"query A { a } query B { b }", "", GQLWrite},     // several and no name
		{"query A { a } mutation B { b }", "C", GQLWrite}, // no such operation
		{"Mutation { x }", "", GQLWrite},                  // not a keyword: unreadable
		{"query { a ", "", GQLWrite},                      // unbalanced
		{"query { a(s: \"open) }", "", GQLWrite},          // unterminated string
		{"", "", GQLWrite},
		{"# only a comment", "", GQLWrite},
		{"{ a } }", "", GQLWrite},
	}
	for _, c := range cases {
		if got := ClassifyGraphQL("POST", "https://x/graphql", gqlBody(c.doc, c.op)); got != c.want {
			t.Errorf("%q op=%q: got %v want %v", c.doc, c.op, got, c.want)
		}
	}
	// AC-24c: GET carries the document in the URL; a mutation there is a Write.
	get := func(doc string) GraphQL {
		return ClassifyGraphQL("GET", "https://x/graphql?query="+url.QueryEscape(doc), "")
	}
	if get("{ me { id } }") != GQLRead || get("mutation { x }") != GQLWrite {
		t.Fatal("GET classification")
	}
	if ClassifyGraphQL("GET", "https://x/graphql", "") != GQLNone {
		t.Fatal("a GET with no operation is plain HTTP")
	}
	if ClassifyGraphQL("GET", `https://x/graphql?extensions=%7B%22persistedQuery%22%3A%7B%7D%7D`, "") != GQLWrite {
		t.Fatal("a persisted query over GET is a Write")
	}
	// Malformed JSON, a batch, a persisted query, a non-string query: Write.
	for _, b := range []string{`{`, `[{"query":"{ a }"}]`, `{"extensions":{"persistedQuery":{"sha256Hash":"ab"}}}`, `{"query":1}`, `{"query":"{ a }","operationName":5}`} {
		if got := ClassifyGraphQL("POST", "https://x/graphql", b); got != GQLWrite {
			t.Errorf("%s: got %v", b, got)
		}
	}
	if ClassifyGraphQL("POST", "https://x/graphql", `{"query":"{ a }","operationName":null}`) != GQLRead {
		t.Error("operationName null is no name")
	}
}

// A Read never contains a mutation or subscription keyword outside strings and comments.
func FuzzClassifyGraphQL(f *testing.F) {
	for _, s := range []string{"{ a }", "query A { a } mutation B { b }", "subscription { x }", "query($a: [Int] = [1]) { a }"} {
		f.Add(s, "")
	}
	f.Fuzz(func(t *testing.T, doc, op string) {
		if ClassifyGraphQL("POST", "https://x/graphql", gqlBody(doc, op)) != GQLRead {
			return
		}
		toks, ok := gqlTokens(doc)
		if !ok {
			t.Fatalf("read from an unreadable document: %q", doc)
		}
		depth := 0
		for _, tk := range toks {
			switch tk {
			case "{", "(", "[":
				depth++
			case "}", ")", "]":
				depth--
			case "mutation", "subscription":
				if depth == 0 && (op == "" || !strings.Contains(doc, op)) {
					t.Fatalf("read with a top-level %s: %q op=%q", tk, doc, op)
				}
			}
		}
	})
}
