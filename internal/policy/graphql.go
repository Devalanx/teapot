package policy

import (
	"encoding/json"
	"net/url"
	"strings"
)

// GraphQL is what a GraphQL request does.
type GraphQL int

const (
	GQLNone         GraphQL = iota // not a GraphQL request Teapot can read: classify as plain HTTP
	GQLRead                        // a query
	GQLWrite                       // a mutation, or anything Teapot can't tell apart (fail safe)
	GQLSubscription                // refused: it holds a connection open
)

// ClassifyGraphQL classifies a request to a GraphQL path (AC-24…AC-26). POST
// carries {"query": …, "operationName": …} as JSON; GET carries them as URL query
// parameters. A document Teapot can't parse, several operations with no
// operationName, or a name that matches none, is a Write. A request with no query
// text (e.g. a persisted-query hash) is a Write too: Teapot can't see what it runs.
func ClassifyGraphQL(method, rawURL, body string) GraphQL {
	var doc, op string
	if strings.EqualFold(strings.TrimSpace(method), "GET") {
		u, err := url.Parse(rawURL)
		if err != nil {
			return GQLWrite
		}
		q := u.Query()
		switch {
		case q.Has("query"):
			doc, op = q.Get("query"), q.Get("operationName")
		case q.Has("extensions"):
			return GQLWrite // a persisted query: Teapot can't see what it runs
		default:
			return GQLNone // not an operation (e.g. the GraphiQL page): plain GET
		}
	} else {
		var m map[string]json.RawMessage
		if json.Unmarshal([]byte(body), &m) != nil {
			return GQLWrite // malformed or a batch (JSON array): plain POST, a Write
		}
		if raw, ok := m["query"]; !ok || json.Unmarshal(raw, &doc) != nil {
			return GQLWrite
		}
		if raw, ok := m["operationName"]; ok && string(raw) != "null" && json.Unmarshal(raw, &op) != nil {
			return GQLWrite
		}
	}
	ops, ok := gqlOperations(doc)
	if !ok || len(ops) == 0 {
		return GQLWrite
	}
	pick := ""
	switch {
	case op != "":
		for _, o := range ops {
			if o.name == op {
				pick = o.kind
			}
		}
	case len(ops) == 1:
		pick = ops[0].kind
	}
	switch pick {
	case "query":
		return GQLRead
	case "subscription":
		return GQLSubscription
	}
	return GQLWrite
}

type gqlOp struct{ kind, name string }

// gqlOperations lists a document's operations (fragments are skipped). ok is false
// when the document isn't one Teapot can read: unbalanced brackets, an unterminated
// string, or a top-level token that doesn't start a definition.
func gqlOperations(doc string) ([]gqlOp, bool) {
	toks, ok := gqlTokens(doc)
	if !ok {
		return nil, false
	}
	var ops []gqlOp
	i := 0
	// skip moves past one bracketed group starting at toks[i] (an opening bracket).
	skip := func() bool {
		depth := 0
		for ; i < len(toks); i++ {
			switch toks[i] {
			case "{", "(", "[":
				depth++
			case "}", ")", "]":
				depth--
				if depth < 0 {
					return false
				}
				if depth == 0 {
					i++
					return true
				}
			}
		}
		return false
	}
	for i < len(toks) {
		switch t := toks[i]; t {
		case "{": // shorthand: an anonymous query
			ops = append(ops, gqlOp{kind: "query"})
			if !skip() {
				return nil, false
			}
		case "query", "mutation", "subscription", "fragment":
			i++
			name := ""
			if i < len(toks) && isGQLName(toks[i]) {
				name = toks[i]
				i++
			}
			// variables, "on Type", directives: anything up to the selection set
			for i < len(toks) && toks[i] != "{" {
				if toks[i] == "(" || toks[i] == "[" {
					if !skip() {
						return nil, false
					}
					continue
				}
				if toks[i] == "}" || toks[i] == ")" || toks[i] == "]" {
					return nil, false
				}
				i++
			}
			if i == len(toks) || !skip() {
				return nil, false
			}
			if t != "fragment" {
				ops = append(ops, gqlOp{kind: t, name: name})
			}
		default:
			return nil, false
		}
	}
	return ops, true
}

func isGQLName(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// gqlTokens splits a document into names, punctuation and string/number
// placeholders, dropping whitespace, commas and # comments. Strings ("…" and
// """…""") become the token `"`.
func gqlTokens(s string) ([]string, bool) {
	var out []string
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			i++
		case c == '#':
			for i < len(s) && s[i] != '\n' && s[i] != '\r' {
				i++
			}
		case strings.HasPrefix(s[i:], `"""`):
			j := i + 3
			for {
				k := strings.Index(s[j:], `"""`)
				if k < 0 {
					return nil, false
				}
				if k > 0 && s[j+k-1] == '\\' { // \""" is an escaped quote run inside the block
					j += k + 3
					continue
				}
				i = j + k + 3
				break
			}
			out = append(out, `"`)
		case c == '"':
			j := i + 1
			for ; j < len(s) && s[j] != '"'; j++ {
				if s[j] == '\\' {
					j++
				} else if s[j] == '\n' || s[j] == '\r' {
					return nil, false
				}
			}
			if j >= len(s) {
				return nil, false
			}
			i = j + 1
			out = append(out, `"`)
		case strings.ContainsRune("{}()[]:=!$@&|", rune(c)):
			out = append(out, string(c))
			i++
		case c == '.' && strings.HasPrefix(s[i:], "..."):
			out = append(out, "...")
			i += 3
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.':
			j := i
			for j < len(s) && (s[j] == '_' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= '0' && s[j] <= '9' || s[j] == '-' || s[j] == '.' || s[j] == '+') {
				j++
			}
			out = append(out, s[i:j])
			i = j
		default:
			return nil, false // anything else: not a document Teapot reads
		}
	}
	return out, true
}
