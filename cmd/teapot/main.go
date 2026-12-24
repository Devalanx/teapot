// Command teapot is the CLI front end for the MVP: the human keyholder stores
// secrets and allows domains; a `call` runs an agent-style request through the gate.
// It talks only to the engine — no secret handling lives here.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	msdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/elitesoft/teapot/internal/audit"
	"github.com/elitesoft/teapot/internal/engine"
	"github.com/elitesoft/teapot/internal/export"
	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/mcp"
	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/redact"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/vault"
	"github.com/elitesoft/teapot/internal/web"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "secret":
		err = cmdSecret(args)
	case "allow":
		err = cmdAllow(args)
	case "auth":
		err = cmdAuth(args)
	case "services":
		err = cmdServices(args)
	case "call":
		err = cmdCall(args)
	case "log":
		err = cmdLog(args)
	case "recall":
		err = cmdRecall(args)
	case "export":
		err = cmdExport(args)
	case "ssh":
		err = cmdSSH(args)
	case "audit":
		err = cmdAudit(args)
	case "mcp":
		err = cmdMCP(args)
	case "ui":
		err = cmdUI(args)
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `teapot — secure API door

  teapot secret set <service> <env> <NAME>     store a secret (prompts, hidden)
  teapot allow <service> <env> <host> [access] allow a host (access: full|open|guarded|ask|locked, default guarded)
  teapot services                               list services, envs, secret names
  teapot call --code C --service S --env E --method M --url U [--header k:v]...
              [--bearer NAME | --basic user:NAME | --hsecret H:NAME | --qsecret k:NAME] [--body B]
  teapot log [service]                          recent activity
  teapot recall <id>                            show one activity
  teapot export curl <id> [--secrets]           curl for an activity (--secrets inlines real values)
  teapot export postman [--out file]            Postman collection from logged activity
  teapot ssh add <service> <env> user@host[:port] [access]
                                                pin the host key (you confirm the fingerprint) and make env an SSH target
  teapot ssh key <service> <env> <keyfile>      store a private key for the SSH target
  teapot ssh password <service> <env>           store a password for the SSH target (prompts, hidden)
  teapot ssh run <service> <env> <command...>   run a command through the gate (stdin is passed through)
  teapot audit verify                           check the audit log (edits, forged, missing or cut-off records)
  teapot audit export [--out file]              write the audit log (JSONL)
  teapot ui                                     open the console (manage secrets, hosts, access, activity)
  teapot mcp                                    serve the agent (MCP) on stdio; opens the console when a secret is needed

Env: TEAPOT_DIR (data dir), TEAPOT_PASSPHRASE (vault passphrase; prompted if unset).
`)
}

// ---- engine wiring ----

func dataDir() string {
	if d := os.Getenv("TEAPOT_DIR"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "teapot")
}

// openEngine is for commands a human runs by hand: the vault opens only with a
// passphrase typed at a terminal (or piped by the desktop app), never from the
// environment or the passphrase file. An agent shares this OS user and could
// otherwise run `teapot export --secrets`, `teapot allow … full`, or `teapot ui`
// (which prints a console login) without the human.
func openEngine() (*engine.Engine, error) { return openEngineWith(nil, 0, false) }

// openEngineWith opens the engine; wait > 0 makes gated calls block that long for
// the human (approve / enter a secret) instead of returning immediately.
// unattended lets the vault open from TEAPOT_PASSPHRASE or the passphrase file:
// only `teapot mcp` uses it (its stdin is the MCP stream, and every action it
// takes goes through the gate).
func openEngineWith(onNeed func(engine.Need), wait time.Duration, unattended bool) (*engine.Engine, error) {
	dir := dataDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	st, err := store.OpenFile(filepath.Join(dir, "store.json"))
	if err != nil {
		return nil, err
	}
	pass, err := passphrase(dir, unattended)
	if err != nil {
		return nil, err
	}
	red := redact.New()
	v, err := vault.Open(vault.FilePersister{Path: filepath.Join(dir, "vault.bin")}, pass, red)
	if err != nil {
		return nil, err
	}
	key, err := v.DeriveKey("teapot-audit") // only the passphrase holder can sign or check the audit log
	if err != nil {
		return nil, err
	}
	return engine.New(engine.Config{Store: st, Vault: v, Redactor: red, Executor: httpexec.New(), OnNeed: onNeed, Wait: wait,
		Audit: audit.Open(filepath.Join(dir, "audit.log"), key, v)}), nil
}

// passphrase comes from TEAPOT_PASSPHRASE, else <dir>/daemon.env (a 0600
// TEAPOT_PASSPHRASE=… line), else a hidden prompt — but only on a terminal: under
// MCP, stdin is the protocol stream and must never be read as a passphrase.
func passphrase(dir string, unattended bool) (string, error) {
	// The desktop app pipes the passphrase on stdin rather than the environment
	// (which other same-user processes can read via /proc). Only for `ui`, never mcp.
	if os.Getenv("TEAPOT_UNLOCK_STDIN") == "1" {
		os.Unsetenv("TEAPOT_UNLOCK_STDIN")
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if p := strings.TrimRight(line, "\r\n"); p != "" {
			return p, nil
		}
		return "", fmt.Errorf("no passphrase on stdin: %v", err)
	}
	envFile := filepath.Join(dir, "daemon.env")
	if unattended {
		if p := os.Getenv("TEAPOT_PASSPHRASE"); p != "" {
			return p, nil
		}
		if b, err := os.ReadFile(envFile); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if v, ok := strings.CutPrefix(strings.TrimSpace(line), "TEAPOT_PASSPHRASE="); ok && v != "" {
					return v, nil
				}
			}
		}
	}
	if fi, err := os.Stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		if unattended {
			return "", fmt.Errorf("vault locked: set TEAPOT_PASSPHRASE or put TEAPOT_PASSPHRASE=… in %s (chmod 600)", envFile)
		}
		return "", fmt.Errorf("this command needs the vault passphrase typed at a terminal (it never reads %s)", envFile)
	}
	return readHidden("Vault passphrase: ")
}

// ---- commands ----

func cmdSecret(args []string) error {
	if len(args) < 4 || args[0] != "set" {
		return fmt.Errorf("usage: teapot secret set <service> <env> <NAME>")
	}
	service, env, name := args[1], args[2], args[3]
	e, err := openEngine()
	if err != nil {
		return err
	}
	val, err := readHidden(fmt.Sprintf("Value for %s (%s/%s): ", name, service, env))
	if err != nil {
		return err
	}
	if err := e.SetSecret(service, env, name, val); err != nil {
		return err
	}
	fmt.Printf("stored %s for %s/%s (value withheld)\n", name, service, env)
	return nil
}

func cmdAllow(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: teapot allow <service> <env> <host> [access]")
	}
	service, env, host := args[0], args[1], args[2]
	e, err := openEngine()
	if err != nil {
		return err
	}
	// Append the host (keeping any already allowed), then set access if one was given.
	if err := e.AllowHost(service, env, host); err != nil {
		return err
	}
	access := policy.Guarded
	if len(args) >= 4 {
		a, ok := policy.ParseAccess(args[3])
		if !ok {
			return fmt.Errorf("unknown access %q (full|open|guarded|ask|locked)", args[3])
		}
		access = a
		if err := e.SetAccess(service, env, access); err != nil {
			return err
		}
	}
	fmt.Printf("allowed %s for %s/%s (access: %s)\n", host, service, env, access)
	return nil
}

func cmdAuth(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: teapot auth <service> bearer|basic|header|query|none [key] <SECRET>")
	}
	service, mode := args[0], args[1]
	e, err := openEngine()
	if err != nil {
		return err
	}
	var key, secret string
	switch mode {
	case "none":
		if err := e.ClearAuth(service); err != nil {
			return err
		}
		fmt.Printf("cleared auth for %s\n", service)
		return nil
	case "bearer":
		if len(args) < 3 {
			return fmt.Errorf("usage: teapot auth %s bearer <SECRET>", service)
		}
		secret = args[2]
	case "basic":
		switch len(args) {
		case 3: // token as the username, empty password (curl -u TOKEN:)
			secret = args[2]
		case 4:
			key, secret = args[2], args[3]
		default:
			return fmt.Errorf("usage: teapot auth %s basic [username] <SECRET>  (no username: the secret is a token sent as the username)", service)
		}
	case "header", "query":
		if len(args) < 4 {
			return fmt.Errorf("usage: teapot auth %s %s <key> <SECRET>", service, mode)
		}
		key, secret = args[2], args[3]
	default:
		return fmt.Errorf("unknown auth mode %q (bearer|basic|header|query|none)", mode)
	}
	if err := e.SetAuth(service, mode, key, secret); err != nil {
		return err
	}
	fmt.Printf("auth for %s: %s (secret %s) — set the value per env with `teapot secret set %s <env> %s`\n", service, mode, secret, service, secret)
	return nil
}

func cmdServices(args []string) error {
	e, err := openEngine()
	if err != nil {
		return err
	}
	for _, s := range e.Services() {
		auth := "none"
		if s.Auth != nil {
			auth = s.Auth.Mode
			if s.Auth.Key != "" {
				auth += " " + s.Auth.Key
			}
			auth += " → " + s.Auth.Secret
		}
		fmt.Printf("%s  (auth: %s)\n", s.Name, auth)
		for _, env := range store.EnvNames(s) {
			ev, ok := s.Envs[env]
			if !ok {
				continue
			}
			hosts := strings.Join(ev.Hosts, ",")
			if hosts == "" {
				hosts = "(none allowed)"
			}
			secrets := strings.Join(e.SecretNames(s.Name, env), ",")
			fmt.Printf("  %-5s %-8s %-28s secrets: %s\n", env, ev.Access, hosts, secrets)
		}
	}
	return nil
}

func cmdCall(args []string) error {
	fs := newFlags("call")
	var code, service, env, method, url, body string
	var bearer, basic, hsecret, qsecret string
	var headers multiFlag
	fs.StringVar(&code, "code", "", "")
	fs.StringVar(&service, "service", "", "")
	fs.StringVar(&env, "env", "", "")
	fs.StringVar(&method, "method", "GET", "")
	fs.StringVar(&url, "url", "", "")
	fs.StringVar(&body, "body", "", "")
	fs.StringVar(&bearer, "bearer", "", "")
	fs.StringVar(&basic, "basic", "", "")
	fs.StringVar(&hsecret, "hsecret", "", "")
	fs.StringVar(&qsecret, "qsecret", "", "")
	fs.Var(&headers, "header", "")
	if err := fs.Parse(args); err != nil {
		return err
	}

	hdr := map[string]string{}
	for _, h := range headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			return fmt.Errorf("bad --header %q (want k:v)", h)
		}
		hdr[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	injs, err := injections(bearer, basic, hsecret, qsecret)
	if err != nil {
		return err
	}

	e, err := openEngine()
	if err != nil {
		return err
	}
	res, err := e.Call(context.Background(), engine.CallRequest{
		Code: code, Service: service, Env: env, Method: method, URL: url,
		Headers: hdr, Body: body, Injections: injs,
	})
	if err != nil {
		return err
	}
	fmt.Printf("decision: %s", res.Decision)
	if res.Host != "" {
		fmt.Printf("  host: %s", res.Host)
	}
	if res.Status != 0 {
		fmt.Printf("  status: %d", res.Status)
	}
	fmt.Printf("  activity: %d\n", res.ActivityID)
	if res.Message != "" {
		fmt.Println(res.Message)
	}
	if res.Body != "" {
		fmt.Println(res.Body)
	}
	return nil
}

func injections(bearer, basic, hsecret, qsecret string) ([]store.Injection, error) {
	var out []store.Injection
	if bearer != "" {
		out = append(out, store.Injection{Mode: "bearer", Secret: bearer})
	}
	if basic != "" {
		user, name, ok := strings.Cut(basic, ":")
		if !ok {
			return nil, fmt.Errorf("--basic wants user:NAME")
		}
		out = append(out, store.Injection{Mode: "basic", Key: user, Secret: name})
	}
	if hsecret != "" {
		h, name, ok := strings.Cut(hsecret, ":")
		if !ok {
			return nil, fmt.Errorf("--hsecret wants Header:NAME")
		}
		out = append(out, store.Injection{Mode: "header", Key: h, Secret: name})
	}
	if qsecret != "" {
		k, name, ok := strings.Cut(qsecret, ":")
		if !ok {
			return nil, fmt.Errorf("--qsecret wants key:NAME")
		}
		out = append(out, store.Injection{Mode: "query", Key: k, Secret: name})
	}
	return out, nil
}

func cmdLog(args []string) error {
	e, err := openEngine()
	if err != nil {
		return err
	}
	f := store.ActivityFilter{Limit: 30}
	if len(args) > 0 {
		f.Service = args[0]
	}
	for _, a := range e.Activity(f) {
		ok := "·"
		if a.Success {
			ok = "ok"
		}
		fmt.Printf("#%-4d %-3s %-5s %-8s %-6s %s %s\n", a.ID, ok, a.Decision, a.Env, a.Method, statusStr(a.Status), a.Code)
	}
	return nil
}

func statusStr(s int) string {
	if s == 0 {
		return "   "
	}
	return strconv.Itoa(s)
}

func cmdRecall(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: teapot recall <id>")
	}
	id, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil {
		return err
	}
	e, err := openEngine()
	if err != nil {
		return err
	}
	a, ok := e.GetActivity(id)
	if !ok {
		return fmt.Errorf("no activity #%d", id)
	}
	fmt.Printf("#%d %s  %s/%s  %s %s  status %d\n", a.ID, a.Code, a.Service, a.Env, a.Method, a.URL, a.Status)
	c, _ := export.CurlPlaceholder(a)
	fmt.Println(c)
	if a.RespBody != "" {
		fmt.Println("---\n" + a.RespBody)
	}
	return nil
}

func cmdExport(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: teapot export curl <id> [--secrets] | export postman [--out file]")
	}
	e, err := openEngine()
	if err != nil {
		return err
	}
	switch args[0] {
	case "curl":
		fs := newFlags("export curl")
		withSecrets := fs.Bool("secrets", false, "")
		fs.Parse(args[2:])
		if len(args) < 2 {
			return fmt.Errorf("usage: teapot export curl <id> [--secrets]")
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return err
		}
		a, ok := e.GetActivity(id)
		if !ok {
			return fmt.Errorf("no activity #%d", id)
		}
		var out string
		if *withSecrets {
			fmt.Fprintln(os.Stderr, "warning: this curl contains live secret values — do not share or commit it")
			out, err = export.CurlResolved(a, func(name string) (string, bool) { return e.RevealForExport(a.Service, a.Env, name) })
		} else {
			out, err = export.CurlPlaceholder(a)
		}
		if err != nil {
			return err
		}
		fmt.Println(out)
	case "postman":
		fs := newFlags("export postman")
		outFile := fs.String("out", "", "")
		fs.Parse(args[1:])
		raw, err := export.Postman("Teapot export", e.Canonical())
		if err != nil {
			return err
		}
		if *outFile != "" {
			if err := os.WriteFile(*outFile, raw, 0o644); err != nil {
				return err
			}
			fmt.Printf("wrote %s\n", *outFile)
		} else {
			os.Stdout.Write(raw)
			fmt.Println()
		}
	default:
		return fmt.Errorf("unknown export %q (curl|postman)", args[0])
	}
	return nil
}

func cmdMCP(_ []string) error {
	// Auto-open the console when a call needs the human (missing secret / un-allowed
	// host), throttled so rapid retries don't spam browser tabs. The UI and the MCP
	// server share ONE engine, so a secret the human adds is live for the next call.
	var mu sync.Mutex
	var ui *web.Server
	var lastOpen time.Time
	e, err := openEngineWith(func(n engine.Need) {
		mu.Lock()
		defer mu.Unlock()
		if ui == nil || time.Since(lastOpen) < 8*time.Second {
			return
		}
		lastOpen = time.Now()
		_ = web.OpenApp(ui.LaunchURL() + web.FocusFragment(n)) // open the app focused on the blocked item
	}, time.Minute, true) // the agent's call waits up to a minute for the human; after that it gets "setup"/"ask" and retries
	if err != nil {
		return err
	}
	srv := web.New(e)
	if _, err := srv.Start(""); err != nil { // the URL is a one-time code; never log it
		return err
	}
	mu.Lock()
	ui = srv
	mu.Unlock()
	fmt.Fprintln(os.Stderr, "teapot mcp: serving on stdio")
	return mcp.NewServer(e).Run(context.Background(), msdk.NewStdioTransport())
}

func cmdUI(args []string) error {
	fs := newFlags("ui")
	noOpen := fs.Bool("no-open", false, "serve the console and print its URL on stdout; don't launch a browser (for an external shell, e.g. Electron)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// On a need (missing secret / un-allowed host / approval), open-or-focus the app
	// on the blocked item, throttled so retries don't spam. Even in --no-open mode the
	// app is already loaded, so this just re-focuses it (single-instance) via Electron.
	var mu sync.Mutex
	var ui *web.Server
	var lastOpen time.Time
	e, err := openEngineWith(func(n engine.Need) {
		mu.Lock()
		defer mu.Unlock()
		if ui == nil || time.Since(lastOpen) < 8*time.Second {
			return
		}
		lastOpen = time.Now()
		_ = web.OpenApp(ui.LaunchURL() + web.FocusFragment(n))
	}, 0, false) // ui: passphrase from the desktop app's pipe or a terminal prompt
	if err != nil {
		return err
	}
	srv := web.New(e)
	url, err := srv.Start("")
	if err != nil {
		return err
	}
	mu.Lock()
	ui = srv
	mu.Unlock()
	if *noOpen {
		fmt.Println(url) // bare URL on its own line: the shell reads this and loads it
	} else {
		fmt.Println("Teapot console:", url)
		_ = web.OpenApp(url)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}

// ---- small helpers ----

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(s string) error {
	*m = append(*m, s)
	return nil
}

// readHidden reads a line without echoing, via stty on POSIX. Falls back to a
// visible read if stty is unavailable.
func readHidden(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	restore := func() {}
	if stty, err := exec.LookPath("stty"); err == nil {
		c := exec.Command(stty, "-echo")
		c.Stdin = os.Stdin
		if c.Run() == nil {
			restore = func() {
				r := exec.Command(stty, "echo")
				r.Stdin = os.Stdin
				_ = r.Run()
				fmt.Fprintln(os.Stderr)
			}
		}
	}
	defer restore()
	var line string
	_, err := fmt.Fscanln(os.Stdin, &line)
	if err != nil && err.Error() == "unexpected newline" {
		return "", fmt.Errorf("empty input")
	}
	return strings.TrimSpace(line), err
}
