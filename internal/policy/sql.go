package policy

import (
	"errors"
	"regexp"
	"strings"
)

// SQL engines. They differ in comment and quote syntax.
const (
	EnginePostgres  = "postgres"
	EngineMySQL     = "mysql"
	EngineSQLServer = "sqlserver"
)

// ErrEmptyQuery: nothing but whitespace and comments.
var ErrEmptyQuery = errors.New("query is required")

var (
	dollarTag   = regexp.MustCompile(`^\$([A-Za-z_][A-Za-z0-9_]*)?\$`)
	leadWord    = regexp.MustCompile(`^[A-Z]+`)
	deleteWord  = regexp.MustCompile(`\b(DELETE|DROP|TRUNCATE)\b`)
	selectWrite = regexp.MustCompile(`\b(INSERT|UPDATE|MERGE|INTO|ALTER|CREATE|GRANT|REVOKE|EXEC|EXECUTE|CALL|COPY)\b`)
	analyze     = regexp.MustCompile(`\bANALYZE\b`)
	rowsWord    = regexp.MustCompile(`\b(RETURNING|OUTPUT)\b`)
	dbCred      = regexp.MustCompile(`(?i)\b(pg_authid|pg_shadow|pg_user_mappings?|pg_read_file|pg_read_binary_file|load_file|loginproperty|` +
		`mysql\s*\.\s*(user|global_priv)|sys\s*\.\s*sql_logins|sys\s*\.\s*credentials)\b`)
)

func identChar(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= 0x80
}

// sqlStatements removes comments, replaces each string literal with an empty
// one and splits on ; outside quotes. Quoted identifiers are kept (bracketed
// ones as [x]). ok is false when the text can't be read with certainty: a quote
// or comment that never ends, or a backslash in a Postgres string (E-string
// escapes make its end depend on server settings).
func sqlStatements(engine, q string) (stmts []string, ok bool) {
	var cur strings.Builder
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			stmts = append(stmts, s)
		}
		cur.Reset()
	}
	inExec := false // inside MySQL /*! … */: code
	for i := 0; i < len(q); {
		c := q[i]
		next := byte(0)
		if i+1 < len(q) {
			next = q[i+1]
		}
		switch {
		case inExec && c == '*' && next == '/':
			inExec = false
			cur.WriteByte(' ')
			i += 2
		case c == '-' && next == '-' && (engine != EngineMySQL || i+2 >= len(q) || q[i+2] <= ' '),
			c == '#' && engine == EngineMySQL:
			if j := strings.IndexByte(q[i:], '\n'); j >= 0 {
				i += j
			} else {
				i = len(q)
			}
			cur.WriteByte(' ')
		case c == '/' && next == '*':
			if engine == EngineMySQL && i+2 < len(q) && (q[i+2] == '!' || q[i+2] == '+') {
				inExec = true
				i += 3
				for i < len(q) && q[i] >= '0' && q[i] <= '9' { // /*!50000 version prefix
					i++
				}
				cur.WriteByte(' ')
				continue
			}
			j, ok := commentEnd(engine, q, i)
			if !ok {
				return nil, false
			}
			i = j
			cur.WriteByte(' ')
		case c == '\'':
			j, ok := quoteEnd(engine, q, i)
			if !ok || (engine == EnginePostgres && strings.IndexByte(q[i:j], '\\') >= 0) {
				return nil, false
			}
			cur.WriteString("''")
			i = j
		case c == '"' || (c == '`' && engine == EngineMySQL):
			j, ok := quoteEnd(engine, q, i)
			if !ok {
				return nil, false
			}
			if engine == EngineMySQL && c == '"' { // a string in MySQL's default mode
				cur.WriteString("''")
			} else {
				cur.WriteString(q[i:j])
			}
			i = j
		case c == '[' && engine == EngineSQLServer:
			j := i + 1
			for ; j < len(q); j++ {
				if q[j] == ']' {
					if j+1 < len(q) && q[j+1] == ']' { // ]] is an escaped ]
						j++
						continue
					}
					break
				}
			}
			if j >= len(q) {
				return nil, false
			}
			cur.WriteString("[x]")
			i = j + 1
		case c == '$' && engine == EnginePostgres && (i == 0 || !identChar(q[i-1])) && dollarTag.MatchString(q[i:]):
			tag := dollarTag.FindString(q[i:])
			j := strings.Index(q[i+len(tag):], tag)
			if j < 0 {
				return nil, false
			}
			cur.WriteString("''")
			i += len(tag) + j + len(tag)
		case c == ';':
			flush()
			i++
		default:
			cur.WriteByte(c)
			i++
		}
	}
	if inExec {
		return nil, false
	}
	flush()
	return stmts, true
}

// commentEnd returns the index just past the block comment starting at q[i].
// Postgres and SQL Server nest block comments; MySQL does not.
func commentEnd(engine, q string, i int) (int, bool) {
	depth := 0
	for j := i; j+1 < len(q); j++ {
		switch {
		case q[j] == '/' && q[j+1] == '*' && (depth == 0 || engine != EngineMySQL):
			depth++
			j++
		case q[j] == '*' && q[j+1] == '/':
			depth--
			j++
			if depth == 0 {
				return j + 1, true
			}
		}
	}
	return 0, false
}

// quoteEnd returns the index just past the quote starting at q[i]. A doubled
// quote is an escaped quote; MySQL also escapes with a backslash in strings.
func quoteEnd(engine, q string, i int) (int, bool) {
	quote := q[i]
	for j := i + 1; j < len(q); j++ {
		switch {
		case engine == EngineMySQL && quote != '`' && q[j] == '\\':
			j++
		case q[j] == quote && j+1 < len(q) && q[j+1] == quote:
			j++
		case q[j] == quote:
			return j + 1, true
		}
	}
	return 0, false
}

func norm(s string) string { return strings.ToUpper(strings.Join(strings.Fields(s), " ")) }

func classifyStmt(s string, readOnly []string) Effect {
	u := norm(s)
	if deleteWord.MatchString(u) { // anywhere: CTEs, MERGE … DELETE, T-SQL batches
		return Delete
	}
	for _, ro := range readOnly {
		if p := norm(ro); p != "" && (u == p || strings.HasPrefix(u, p+" ") || strings.HasPrefix(u, p+"(")) {
			return Read
		}
	}
	switch leadWord.FindString(u) {
	case "SELECT", "WITH":
		if selectWrite.MatchString(u) {
			return Write
		}
		return Read
	case "SHOW", "DESCRIBE", "DESC":
		return Read
	case "EXPLAIN":
		if analyze.MatchString(u) {
			return Write
		}
		return Read
	}
	return Write
}

// ClassifySQL classifies a query for policy.Decide. Unknown statements are
// Write. Several statements are a Write, or a Delete if any of them is (spec
// AC-33). Text that can't be read with certainty is a Delete, so it asks.
// readOnly lists extra leading words that make a single statement a Read.
func ClassifySQL(engine, q string, readOnly []string) (Effect, error) {
	stmts, ok := sqlStatements(engine, q)
	if !ok {
		return Delete, nil
	}
	switch len(stmts) {
	case 0:
		return Write, ErrEmptyQuery
	case 1:
		return classifyStmt(stmts[0], readOnly), nil
	}
	eff := Write
	for _, s := range stmts {
		if classifyStmt(s, nil) == Delete {
			eff = Delete
		}
	}
	return eff, nil
}

// ReturnsRows reports whether the query should run with QueryContext (it can
// return rows) rather than ExecContext (rows affected).
func ReturnsRows(engine, q string) bool {
	stmts, ok := sqlStatements(engine, q)
	if !ok || len(stmts) == 0 {
		return true
	}
	u := norm(stmts[0])
	switch leadWord.FindString(u) {
	case "SELECT", "WITH", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "EXEC", "EXECUTE", "CALL", "VALUES", "TABLE":
		return true
	}
	return rowsWord.MatchString(u)
}

// TouchesDBCredentials: the query names a table or function that holds logins,
// password hashes or server files. Such queries ask below Full (AC-38).
// Name-based, best effort.
func TouchesDBCredentials(q string) bool {
	return dbCred.MatchString(strings.NewReplacer(`"`, "", "`", "", "[", "", "]", "").Replace(q))
}
