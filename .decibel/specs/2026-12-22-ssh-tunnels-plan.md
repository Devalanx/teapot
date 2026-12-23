# SSH Jump Hosts and Tunnels Implementation Plan (Phase 1, plan 2 of 5)

> **For agentic workers:** Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan.

**Goal:** Let an SSH server be reached through up to 3 other set-up SSH servers (jump hosts), and give the engine the one `Dialer` that every later connector (SQL, WinRM) must use to reach the network.

**Architecture:** `store.SSHEndpoint` gets an optional `Via` (the service/env of the jump host). `sshexec.Target` gets a `Dial` function, so an SSH connection can run over any `net.Conn`, including a channel of another SSH connection. A new `internal/engine/dialer.go` holds `pinnedDialer`: it only connects to one pinned `host:port`, and builds the jump-host chain itself. A new `internal/engine/via.go` walks and checks chains (loops, at most 3 hops, hop availability). `SSHExec` checks the hops between the target's own gate steps and dials through the `pinnedDialer`. The console's SSH form gets a **Through** picker; the host-key check and save go through the chosen jump host.

**Tech Stack:** Go 1.25+, `golang.org/x/crypto/ssh` v0.42 (`Client.DialContext` for `direct-tcpip`).

**Spec:** `.decibel/specs/2026-12-22-connectors-design.md`, Phase 1 §1 (Dialer, allowlist for non-HTTP kinds) and §2 (SSH jump hosts and tunnels).

**Builds on:** plan 1 (`feat/shared-gate`): `gateCall`, `gateSecrets` and the rest of `internal/engine/gate.go`. Work on branch `feat/ssh-tunnels`, cut from `feat/shared-gate`.

**Decisions made in this plan (within the spec):**
- `Via` is stored only on `SSHEndpoint` here. `WinRMEndpoint.Via` and `DBEndpoint.Via` arrive with their endpoints in plans 3 and 4, and use the same `walkVia` / `dialerFor`.
- A chain is checked when it is saved (loops, length, hops must be set-up SSH servers) **and again at every call**, because editing a jump host later can make a dependent chain too long. The call-time error uses the same words.
- A jump host that another server uses can't be deleted: `DeleteSSHUser` and `DeleteService` both refuse and name the users. Otherwise a later server saved under the same name would silently become their route.
- The CLI (`teapot ssh add`) stays direct-only; jump hosts are chosen in the console. It refuses to re-pin a server that has a jump host, because it would read the key over a different route than calls use.
- A pinned key is reused without re-fetching only when the server **and its jump host** are unchanged (`PinnedMatches` compares `Via` too).
- Hops are checked twice in a call: before the approval and secret waits, and again right before dialing, so a hop locked or edited during a wait is never used with stale settings.
- A hop that fails (unreachable, host key changed, login refused) or a target that a hop can't reach is reported as `connection failed: jump host <service/env> (<user@addr>): <masked error>`, per the spec's *Dependency down* row. Direct SSH keeps its current `ssh error: …` message (AC-18).

**Follow-on plans (separate documents):** 3 SQL + `Connector` interface · 4 WinRM · 5 HTTP auth modes + GraphQL. Plans 3 and 4 re-run AC-23c with their own endpoints and default ports.

---

## Acceptance criteria covered

Every test carries its AC number(s) in a comment.

| AC | Test |
|---|---|
| AC-19 | `TestExecThroughHop`, `TestExecThroughHopChecksTargetKey` (sshexec); `TestDialerChainsHops`; `TestSSHThroughTwoHops` (engine); `TestSSHHostKeyThroughJumpHost` (web) |
| AC-20 | `TestDialerHopKeyChanged`; `TestSSHThroughChangedHopKey` |
| AC-21 | `TestSetupViaRejectsLoopAndLongChains`; `TestSSHThroughTooLongChainAtCallTime` |
| AC-22 | `TestNoToolForwardsPorts` (mcp); `TestNoListenerInConnectorCode` (engine) |
| AC-23 | `TestSSHThroughLockedOrDisabledHop`, `TestSSHHopLockedDuringApprovalWait`, `TestFetchHostKeyRefusesLockedHop` |
| AC-23a | `TestSSHThroughHopMissingSecret` |
| AC-23b | `TestSSHThroughTwoHops` (hop `ask`, target `open`, no pending) |
| AC-23c | `TestDialerRefusesOtherAddresses`, `TestSSHIgnoresEnvHosts` |
| AC-18 | Task 0 baseline compared in Task 6 Step 6 (whole engine and sshexec suites) |
| Failure cases: *Dependency down*, *Partial failure* | `TestSSHThroughHopFailures` (hop unreachable, wrong hop password, target down behind a hop) |

## File structure

| File | Responsibility |
|---|---|
| Modify `internal/sshexec/sshtest/sshtest.go` | Accept `direct-tcpip` channels; count auth attempts, forwarded addresses and open connections. |
| Create `internal/sshexec/sshtest/sshtest_test.go` | The fake server forwards. |
| Modify `internal/sshexec/sshexec.go` | `DialFunc`, `Target.Dial`, `Connect`, `WithPort`, `FetchHostKeyVia`; handshake bounded by ctx on any conn. |
| Modify `internal/sshexec/sshexec_test.go` | Exec and host-key fetch through a hop. |
| Modify `internal/store/model.go` | `ViaRef`, `SSHEndpoint.Via`. |
| Modify `internal/store/store.go` (`cloneService`) | Copy `Via`, so callers never share the stored pointer. |
| Modify `internal/engine/engine.go` (`DeleteService`) | Refuse while another service goes through one of its envs. |
| Modify `cmd/teapot/ssh.go` (`sshAdd`) | Refuse to re-pin a server that has a jump host. |
| Modify `internal/store/store_test.go` | Old JSON loads; `via` round-trips. |
| Create `internal/engine/via.go` | `walkVia`, `checkVia`, `hopsUnavailable`, `viaUsers`. |
| Create `internal/engine/via_test.go` | Setup-time chain rules. |
| Create `internal/engine/dialer.go` | `Dialer`, `pinnedDialer`, `hopError`, `chainConn`, `dialerFor`, `sshAuth`, `FetchHostKey`. |
| Create `internal/engine/dialer_test.go` | Address pinning, chaining, key changes, cleanup. |
| Modify `internal/engine/ssh.go` | `SetSSH`/`setSSH` keep or set `Via`; `SSHSetup.ViaService/ViaEnv`; `SSHExec` checks hops and dials through `pinnedDialer`; `DeleteSSHUser` refuses a jump host in use. |
| Create `internal/engine/ssh_tunnel_test.go` | End-to-end calls through hops. |
| Create `internal/engine/nolisten_test.go` | No listening socket in connector code. |
| Modify `internal/web/ssh.go`, `internal/web/api.go`, `internal/web/assets/index.html` | Through picker; host-key check and save through the jump host; `via` in state. |
| Modify `internal/web/web_test.go` | Host key and setup through a jump host. |
| Modify `internal/mcp/server_test.go` | No tool takes a port or a tunnel. |

---

### Task 0: Baseline for AC-18

Tasks 2 and 5 rewrite `dial`, `Exec` and credential loading, so the baseline must be taken before any of them.

- [ ] **Step 1: Record every engine and sshexec test result**

Run: `go test ./internal/engine/ ./internal/sshexec/... -v -count=1 2>&1 | Select-String -Pattern "^\s*--- (PASS|FAIL|SKIP)" | ForEach-Object { $_.Line.Trim() -replace '\s*\(.*\)$','' } | Out-File $env:TEMP\teapot-baseline.txt`
Expected: the file lists every test (no `-run` filter: tests such as `TestPrivateKeyNeverRevealed` don't have "SSH" in their names), all `PASS`.

---

### Task 1: The fake SSH server forwards TCP

**Files:**
- Modify: `internal/sshexec/sshtest/sshtest.go`
- Create: `internal/sshexec/sshtest/sshtest_test.go`

- [ ] **Step 1: Write the failing test**

```go
package sshtest

import (
	"io"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The fake server accepts direct-tcpip, so it can act as a jump host (AC-19 tests).
func TestDirectTCPIP(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, err := echo.Accept()
		if err == nil {
			io.Copy(c, c)
			c.Close()
		}
	}()

	s := New(t, "pw", nil)
	pk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(s.HostKey))
	cl, err := ssh.Dial("tcp", s.Addr, &ssh.ClientConfig{User: "u", Auth: []ssh.AuthMethod{ssh.Password("pw")}, HostKeyCallback: ssh.FixedHostKey(pk)})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	c, err := cl.Dial("tcp", echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("got %q, %v", buf, err)
	}
	c.Close()
	if got := s.Forwarded(); len(got) != 1 || got[0] != echo.Addr().String() {
		t.Fatalf("Forwarded = %v", got)
	}
	if s.AuthAttempts() == 0 {
		t.Fatal("AuthAttempts should count the password login")
	}
}
```

- [ ] **Step 2: Run it to make sure it fails**

Run: `go test ./internal/sshexec/sshtest/ -run TestDirectTCPIP`
Expected: FAIL to compile: `s.Forwarded undefined`.

- [ ] **Step 3: Implement**

Replace the package comment's command list ending and the `Server` type, `New` and `serve` with:

```go
// It also accepts direct-tcpip channels (it forwards to the requested address), so
// tests can use it as a jump host.
```

```go
// Server is a running test server.
type Server struct {
	Addr    string // 127.0.0.1:port
	HostKey string // pinned key, authorized_keys form
	ln      net.Listener

	mu        sync.Mutex
	auths     int      // password or public-key attempts (credentials offered)
	forwarded []string // direct-tcpip destinations, in order
	open      int      // client connections not yet closed
}

// AuthAttempts is how many times a client offered a password or key.
func (s *Server) AuthAttempts() int { s.mu.Lock(); defer s.mu.Unlock(); return s.auths }

// Forwarded lists the addresses clients asked this server to connect to.
func (s *Server) Forwarded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.forwarded...)
}

// Open is the number of client connections still open.
func (s *Server) Open() int { s.mu.Lock(); defer s.mu.Unlock(); return s.open }

func (s *Server) count(f func()) { s.mu.Lock(); f(); s.mu.Unlock() }

// New starts a server accepting Password (if non-empty) and/or the public key
// ClientKey (if non-nil). It is closed when the test ends.
func New(t testing.TB, password string, clientKey ssh.PublicKey) *Server {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: ln.Addr().String(), ln: ln,
		HostKey: string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(hostSigner.PublicKey())))}
	cfg := &ssh.ServerConfig{}
	if password != "" {
		cfg.PasswordCallback = func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			s.count(func() { s.auths++ })
			if string(p) == password {
				return nil, nil
			}
			return nil, io.EOF
		}
	}
	if clientKey != nil {
		cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			s.count(func() { s.auths++ })
			if bytes.Equal(k.Marshal(), clientKey.Marshal()) {
				return nil, nil
			}
			return nil, io.EOF
		}
	}
	cfg.AddHostKey(hostSigner)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c, cfg)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}
```

```go
func (s *Server) serve(c net.Conn, cfg *ssh.ServerConfig) {
	s.count(func() { s.open++ })
	defer s.count(func() { s.open-- })
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		c.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			ch, creqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go session(ch, creqs)
		case "direct-tcpip":
			go s.forward(nc)
		default:
			nc.Reject(ssh.UnknownChannelType, "")
		}
	}
}

// forward serves one direct-tcpip channel: connect to the requested address and
// copy both ways until either side closes.
func (s *Server) forward(nc ssh.NewChannel) {
	var p struct {
		Host     string
		Port     uint32
		OrigHost string
		OrigPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
		nc.Reject(ssh.ConnectionFailed, "bad direct-tcpip payload")
		return
	}
	addr := net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port)))
	s.count(func() { s.forwarded = append(s.forwarded, addr) })
	up, err := net.Dial("tcp", addr)
	if err != nil {
		nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		up.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, ch); done <- struct{}{} }()
	go func() { io.Copy(ch, up); done <- struct{}{} }()
	<-done
	ch.Close()
	up.Close()
}
```

Move the existing per-session goroutine body unchanged into:

```go
func session(ch ssh.Channel, creqs <-chan *ssh.Request) {
	defer ch.Close()
	for r := range creqs {
		// … the existing exec handling, unchanged …
	}
}
```

Add `"strconv"` and `"sync"` to the imports.

- [ ] **Step 4: Run the tests**

Run: `go test ./internal/sshexec/... ./internal/engine/`
Expected: PASS (the engine suite uses this server and must be unaffected).

- [ ] **Step 5: Commit**

```powershell
git add internal/sshexec/sshtest
git commit -m "sshtest: accept direct-tcpip, count auth attempts and connections"
```

---

### Task 2: sshexec connects over any connection

**Files:**
- Modify: `internal/sshexec/sshexec.go`
- Modify: `internal/sshexec/sshexec_test.go`

- [ ] **Step 1: Write the failing tests** (append to `sshexec_test.go`; add imports `context`, `strings`, `github.com/elitesoft/teapot/internal/sshexec/sshtest` if missing)

```go
// AC-19: a target reached through a hop still has its own host key checked.
func TestExecThroughHop(t *testing.T) {
	ctx := context.Background()
	hop := sshtest.New(t, "hop-pw", nil)
	tgt := sshtest.New(t, "tgt-pw", nil)
	hc, err := Connect(ctx, Target{Addr: hop.Addr, User: "j", HostKey: hop.HostKey}, Auth{Password: "hop-pw"})
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	res, err := Exec(ctx, Target{Addr: tgt.Addr, User: "u", HostKey: tgt.HostKey, Dial: hc.DialContext},
		Auth{Password: "tgt-pw"}, Request{Command: "hello"})
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "ran: hello\n" {
		t.Fatalf("stdout %q", res.Stdout)
	}
	if got := hop.Forwarded(); len(got) != 1 || got[0] != tgt.Addr {
		t.Fatalf("hop forwarded %v, want [%s]", got, tgt.Addr)
	}
}

// AC-19: pinning the wrong key for the target fails before any credential is sent.
func TestExecThroughHopChecksTargetKey(t *testing.T) {
	ctx := context.Background()
	hop := sshtest.New(t, "hop-pw", nil)
	tgt := sshtest.New(t, "tgt-pw", nil)
	hc, err := Connect(ctx, Target{Addr: hop.Addr, User: "j", HostKey: hop.HostKey}, Auth{Password: "hop-pw"})
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	_, err = Exec(ctx, Target{Addr: tgt.Addr, User: "u", HostKey: hop.HostKey, Dial: hc.DialContext},
		Auth{Password: "tgt-pw"}, Request{Command: "hello"})
	if err == nil || !strings.Contains(err.Error(), "host key mismatch") {
		t.Fatalf("err = %v, want host key mismatch", err)
	}
	if n := tgt.AuthAttempts(); n != 0 {
		t.Fatalf("target got %d credential attempts, want 0", n)
	}
}

func TestFetchHostKeyVia(t *testing.T) {
	ctx := context.Background()
	hop := sshtest.New(t, "hop-pw", nil)
	tgt := sshtest.New(t, "tgt-pw", nil)
	hc, err := Connect(ctx, Target{Addr: hop.Addr, User: "j", HostKey: hop.HostKey}, Auth{Password: "hop-pw"})
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	k, err := FetchHostKeyVia(ctx, tgt.Addr, hc.DialContext)
	if err != nil {
		t.Fatal(err)
	}
	if AuthorizedKey(k) != tgt.HostKey {
		t.Fatal("got the wrong host key")
	}
}

func TestWithPort(t *testing.T) {
	for in, want := range map[string]string{
		"host": "host:22", "host:2222": "host:2222", "10.0.0.1": "10.0.0.1:22",
		"::1": "[::1]:22", "[::1]": "[::1]:22", "[::1]:2200": "[::1]:2200",
	} {
		if got := WithPort(in, "22"); got != want {
			t.Errorf("WithPort(%q) = %q, want %q", in, got, want)
		}
	}
}
```

- [ ] **Step 2: Run them to make sure they fail**

Run: `go test ./internal/sshexec/ -run "ThroughHop|FetchHostKeyVia|WithPort"`
Expected: FAIL to compile: `undefined: Connect`, `unknown field Dial`.

- [ ] **Step 3: Implement**

In `sshexec.go`:

```go
// DialFunc opens a TCP connection to addr (host:port). nil means a direct dial.
// The engine passes one that goes through jump hosts.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Target is where to connect. HostKey is the pinned server key in authorized_keys
// form ("ssh-ed25519 AAAA..."); it is required. Dial is how to reach Addr.
type Target struct {
	Addr    string // host or host:port (default port 22)
	User    string
	HostKey string
	Dial    DialFunc // nil = direct TCP
}
```

Split `Exec`'s first half into `clientConfig`, add `Connect`, and use them:

```go
// clientConfig checks the pinned key and credential and builds the SSH config.
func clientConfig(t Target, a Auth) (*ssh.ClientConfig, error) {
	if strings.TrimSpace(t.HostKey) == "" {
		return nil, errors.New("no pinned host key")
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.HostKey))
	if err != nil {
		return nil, fmt.Errorf("bad pinned host key: %w", err)
	}
	var methods []ssh.AuthMethod
	if len(a.Key) > 0 {
		signer, err := parseKey(a.Key, a.KeyPassphrase)
		if err != nil {
			return nil, err
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if a.Password != "" {
		pw := a.Password
		methods = append(methods, ssh.Password(pw), ssh.KeyboardInteractive(
			func(_, _ string, qs []string, _ []bool) ([]string, error) {
				ans := make([]string, len(qs))
				for i := range ans {
					ans[i] = pw
				}
				return ans, nil
			}))
	}
	if len(methods) == 0 {
		return nil, errors.New("no SSH credential (key or password)")
	}
	return &ssh.ClientConfig{User: t.User, Auth: methods, HostKeyCallback: ssh.FixedHostKey(pk)}, nil
}

// Connect dials t (through t.Dial when set) and logs in. The caller closes the
// client; its DialContext opens direct-tcpip channels (the next hop).
func Connect(ctx context.Context, t Target, a Auth) (*ssh.Client, error) {
	cfg, err := clientConfig(t, a)
	if err != nil {
		return nil, err
	}
	return dial(ctx, t.Addr, t.Dial, cfg)
}

func Exec(ctx context.Context, t Target, a Auth, r Request) (*Result, error) {
	cfg, err := clientConfig(t, a)
	if err != nil {
		return nil, err
	}
	if r.Timeout <= 0 {
		r.Timeout = 60 * time.Second
	}
	if r.MaxOutput <= 0 {
		r.MaxOutput = 1 << 20
	}
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()

	client, err := dial(ctx, t.Addr, t.Dial, cfg)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	// … the rest of Exec (session, run, exit code) is unchanged …
}
```

Replace `FetchHostKey` and `dial`:

```go
// FetchHostKey connects without authenticating and returns the server's host key,
// for the human to confirm (trust-on-first-use with a human in the loop).
func FetchHostKey(ctx context.Context, addr string) (ssh.PublicKey, error) {
	return FetchHostKeyVia(ctx, addr, nil)
}

// FetchHostKeyVia is FetchHostKey over via (a jump-host dialer; nil = direct).
func FetchHostKeyVia(ctx context.Context, addr string, via DialFunc) (ssh.PublicKey, error) {
	var got ssh.PublicKey
	stop := errors.New("got host key")
	_, err := dial(ctx, addr, via, &ssh.ClientConfig{
		User: "teapot",
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			got = k
			return stop
		},
	})
	if got != nil {
		return got, nil
	}
	if err == nil {
		err = errors.New("server presented no host key")
	}
	return nil, err
}

// WithPort adds port to addr when it has none ("host" → "host:22", "::1" → "[::1]:22").
func WithPort(addr, port string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), port)
}

func dial(ctx context.Context, addr string, via DialFunc, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	addr = WithPort(addr, "22")
	if via == nil {
		var d net.Dialer
		via = d.DialContext
	}
	conn, err := via(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl) // a tunnel channel doesn't support deadlines: the watcher below covers it
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() }) // bounds the handshake on any conn
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	stop()
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{}) // handshake done; the ctx watcher in Exec bounds the rest
	return ssh.NewClient(c, chans, reqs), nil
}
```

(The old `Timeout` fields on `ssh.ClientConfig` are dropped: `NewClientConn` never reads them; the ctx bounds the call.)

- [ ] **Step 4: Run the tests**

Run: `go test ./internal/sshexec/... ./internal/engine/`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add internal/sshexec
git commit -m "sshexec: connect over a supplied dialer (jump hosts), WithPort, FetchHostKeyVia"
```

---

### Task 3: Store the jump host

**Files:**
- Modify: `internal/store/model.go:32-42`
- Modify: `internal/store/store_test.go`

- [ ] **Step 1: Write the failing test** (append; add `encoding/json` import if missing)

```go
// Old store.json (no "via") still loads; a via round-trips (spec AC-49, Via part).
func TestEnvViaJSON(t *testing.T) {
	var old Env
	if err := json.Unmarshal([]byte(`{"name":"ops","hosts":[],"access":"ask","ssh":{"addr":"b:22","user":"ops","host_key":"k"}}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.SSH == nil || old.SSH.Via != nil {
		t.Fatalf("old env: %+v", old.SSH)
	}
	in := Env{Name: "deploy", SSH: &SSHEndpoint{Addr: "t:22", User: "deploy", HostKey: "k", Via: &ViaRef{Service: "bastion", Env: "ops"}}}
	b, _ := json.Marshal(in)
	var out Env
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.SSH.Via == nil || *out.SSH.Via != (ViaRef{Service: "bastion", Env: "ops"}) {
		t.Fatalf("via lost: %s", b)
	}
	if out.SSH.Via.String() != "bastion/ops" {
		t.Fatal(out.SSH.Via.String())
	}
}
```

- [ ] **Step 2: Run it to make sure it fails**

Run: `go test ./internal/store/ -run TestEnvViaJSON`
Expected: FAIL to compile: `unknown field Via`.

- [ ] **Step 3: Implement** in `model.go`

```go
// SSHEndpoint makes an env an SSH target. HostKey is the human-confirmed pinned
// server key (authorized_keys form). ReadOnly lists command prefixes the agent may
// run without approval in a guarded env; nil = policy.DefaultReadOnly. Credentials
// live in the vault as SSH_KEY (+ optional SSH_KEY_PASSPHRASE) or SSH_PASSWORD.
// Via, when set, is the SSH server (service/env) to connect through.
type SSHEndpoint struct {
	Addr     string   `json:"addr"`
	User     string   `json:"user"`
	HostKey  string   `json:"host_key,omitempty"`
	KeyFile  string   `json:"key_file,omitempty"` // private key used in place (e.g. ~/.ssh/id_ed25519); wins over a stored SSH_KEY
	ReadOnly []string `json:"read_only,omitempty"`
	Via      *ViaRef  `json:"via,omitempty"`
}

// ViaRef names a set-up SSH env used as a jump host.
type ViaRef struct {
	Service string `json:"service"`
	Env     string `json:"env"`
}

func (v ViaRef) String() string { return v.Service + "/" + v.Env }
```

In `store.go` `cloneService`, inside `if v.SSH != nil { ssh := *v.SSH`, copy the pointer target too, so a caller changing a returned env can never rewrite the stored route:

```go
			if ssh.Via != nil {
				via := *ssh.Via
				ssh.Via = &via
			}
```

Add to the test, after the round trip:

```go
	m := NewMemory()
	m.UpsertService("app")
	m.UpsertEnv("app", in)
	got, _ := m.GetEnv("app", "deploy")
	got.SSH.Via.Service = "changed"
	if again, _ := m.GetEnv("app", "deploy"); again.SSH.Via.Service != "bastion" {
		t.Fatal("a returned env shares Via with the store")
	}
```

- [ ] **Step 4: Run the tests**

Run: `go test ./internal/store/`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add internal/store
git commit -m "store: SSHEndpoint.Via names a jump host"
```

---

### Task 4: Chain rules at setup

**Files:**
- Create: `internal/engine/via.go`, `internal/engine/via_test.go`
- Modify: `internal/engine/ssh.go` (`SetSSH`, `SSHSetup`, `SetupSSH`, `DeleteSSHUser`)

- [ ] **Step 1: Write the failing tests** (`via_test.go`)

```go
package engine

import (
	"strings"
	"testing"

	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
	"github.com/elitesoft/teapot/internal/store"
)

// setupHop saves svc/user on srv with a password, optionally through via.
func setupHop(t *testing.T, e *Engine, srv *sshtest.Server, svc, user, pw, access string, via *store.ViaRef) error {
	t.Helper()
	s := SSHSetup{Service: svc, Env: user, Addr: srv.Addr, User: user, HostKey: srv.HostKey, Password: pw, Access: access}
	if via != nil {
		s.ViaService, s.ViaEnv = via.Service, via.Env
	}
	return e.SetupSSH(s)
}

func ref(svc, env string) *store.ViaRef { return &store.ViaRef{Service: svc, Env: env} }

// AC-21: loops and chains longer than 3 hops are rejected at setup.
func TestSetupViaRejectsLoopAndLongChains(t *testing.T) {
	e := newEngine(t)
	srv := sshtest.New(t, "pw", nil) // setup doesn't connect; one server is enough
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(setupHop(t, e, srv, "h1", "ops", "pw", "ask", nil))
	must(setupHop(t, e, srv, "h2", "ops", "pw", "ask", ref("h1", "ops")))
	must(setupHop(t, e, srv, "h3", "ops", "pw", "ask", ref("h2", "ops")))
	must(setupHop(t, e, srv, "app", "deploy", "pw", "open", ref("h3", "ops"))) // 3 hops: allowed

	cases := []struct {
		name, svc, user string
		via             *store.ViaRef
		want            string
	}{
		{"four hops", "far", "deploy", ref("app", "deploy"), "too many hops"},
		{"loop back", "h1", "ops", ref("h3", "ops"), "tunnel loop"},
		{"self", "solo", "ops", ref("solo", "ops"), "tunnel loop"},
		{"unknown hop", "x", "ops", ref("nope", "ops"), "not a set-up SSH server"},
	}
	for _, c := range cases {
		err := setupHop(t, e, srv, c.svc, c.user, "pw", "ask", c.via)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
	// A rejected setup wrote nothing: h1 is still direct.
	if en, _ := e.store.GetEnv("h1", "ops"); en.SSH.Via != nil {
		t.Fatalf("h1 via = %v after a rejected setup", en.SSH.Via)
	}
}

// Re-pinning a host key (CLI SetSSH) keeps the jump host.
func TestSetSSHKeepsVia(t *testing.T) {
	e := newEngine(t)
	srv := sshtest.New(t, "pw", nil)
	if err := setupHop(t, e, srv, "bastion", "ops", "pw", "ask", nil); err != nil {
		t.Fatal(err)
	}
	if err := setupHop(t, e, srv, "app", "deploy", "pw", "open", ref("bastion", "ops")); err != nil {
		t.Fatal(err)
	}
	if err := e.SetSSH("app", "deploy", srv.Addr, "deploy", srv.HostKey); err != nil {
		t.Fatal(err)
	}
	if en, _ := e.store.GetEnv("app", "deploy"); en.SSH.Via == nil || en.SSH.Via.String() != "bastion/ops" {
		t.Fatalf("via = %v", en.SSH.Via)
	}
}

// A jump host in use can't be deleted.
func TestDeleteJumpHostInUse(t *testing.T) {
	e := newEngine(t)
	srv := sshtest.New(t, "pw", nil)
	setupHop(t, e, srv, "bastion", "ops", "pw", "ask", nil)
	setupHop(t, e, srv, "app", "deploy", "pw", "open", ref("bastion", "ops"))
	err := e.DeleteSSHUser("bastion", "ops")
	if err == nil || !strings.Contains(err.Error(), "app/deploy") {
		t.Fatalf("err = %v, want it to name app/deploy", err)
	}
	if err := e.DeleteService("bastion"); err == nil || !strings.Contains(err.Error(), "app/deploy") {
		t.Fatalf("DeleteService: err = %v, want it to name app/deploy", err)
	}
	if err := e.DeleteSSHUser("app", "deploy"); err != nil {
		t.Fatal(err)
	}
	if err := e.DeleteSSHUser("bastion", "ops"); err != nil {
		t.Fatalf("unused jump host should delete: %v", err)
	}
}

// A pinned key is only reused when the route is the same as well.
func TestPinnedMatchesComparesVia(t *testing.T) {
	e := newEngine(t)
	srv := sshtest.New(t, "pw", nil)
	setupHop(t, e, srv, "bastion", "ops", "pw", "ask", nil)
	setupHop(t, e, srv, "app", "deploy", "pw", "open", ref("bastion", "ops"))
	if !e.PinnedMatches("app", srv.Addr, srv.HostKey, ref("bastion", "ops")) {
		t.Fatal("same server, same route should match")
	}
	if e.PinnedMatches("app", srv.Addr, srv.HostKey, nil) {
		t.Fatal("a different route must re-fetch the key")
	}
}
```

- [ ] **Step 2: Run them to make sure they fail**

Run: `go test ./internal/engine/ -run "Via|JumpHost|PinnedMatches"`
Expected: FAIL to compile: `unknown field ViaService`.

- [ ] **Step 3: Implement `via.go`**

```go
package engine

import (
	"fmt"
	"slices"
	"sort"

	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/store"
)

// maxHops is the most jump hosts a chain may have (spec decision 2026-12-22).
const maxHops = 3

// viaHop is one jump host of a chain.
type viaHop struct {
	ref store.ViaRef
	env store.Env
}

// walkVia follows via from self (the env it belongs to) out to the first jump
// host. It rejects loops, chains of more than maxHops, and hops that aren't
// set-up SSH servers. The result is in dial order: the hop to dial first comes
// first. Checked at setup and again at every call: editing a hop later can make
// a dependent chain too long.
func (e *Engine) walkVia(self store.ViaRef, via *store.ViaRef) ([]viaHop, error) {
	seen := map[store.ViaRef]bool{self: true}
	var chain []viaHop
	for cur := via; cur != nil; {
		if seen[*cur] {
			return nil, fmt.Errorf("tunnel loop: %s is already in the chain", cur)
		}
		seen[*cur] = true
		if len(chain) == maxHops {
			return nil, fmt.Errorf("too many hops: at most %d jump hosts", maxHops)
		}
		en, ok := e.store.GetEnv(cur.Service, cur.Env)
		if !ok || en.SSH == nil || en.SSH.Addr == "" || en.SSH.HostKey == "" {
			return nil, fmt.Errorf("jump host %s is not a set-up SSH server", cur)
		}
		chain = append(chain, viaHop{ref: *cur, env: en})
		cur = en.SSH.Via
	}
	slices.Reverse(chain)
	return chain, nil
}

// checkVia validates a jump host chosen for service/env (setup time).
func (e *Engine) checkVia(service, env string, via *store.ViaRef) error {
	_, err := e.walkVia(store.ViaRef{Service: service, Env: env}, via)
	return err
}

// hopsUnavailable: a jump host obeys its own env's availability (AC-23). Only the
// target's access level decides approval (AC-23b); a hop's level matters only
// when it is locked.
func hopsUnavailable(chain []viaHop) string {
	for _, h := range chain {
		switch {
		case h.env.Disabled:
			return fmt.Sprintf("jump host %s is disabled — enable it in Teapot to use it", h.ref)
		case h.env.Access == policy.Locked:
			return fmt.Sprintf("jump host %s is locked — calls through it are refused", h.ref)
		}
	}
	return ""
}

// viaUsers lists the envs ("service/env") that go through service/env.
func (e *Engine) viaUsers(service, env string) []string {
	want := store.ViaRef{Service: service, Env: env}
	var out []string
	for _, s := range e.store.ListServices() {
		for name, en := range s.Envs {
			if en.SSH != nil && en.SSH.Via != nil && *en.SSH.Via == want {
				out = append(out, s.Name+"/"+name)
			}
		}
	}
	sort.Strings(out)
	return out
}
```

- [ ] **Step 4: Wire it into `ssh.go`**

`SetSSH` keeps the current jump host; the old body becomes `setSSH`, which writes `Via` in the same store write as the host key (a waiting call resumes on that write, so it must never see the target without its jump host):

```go
// SetSSH makes service/env an SSH target with a human-confirmed pinned host key,
// keeping the env's other settings (including its jump host).
func (e *Engine) SetSSH(service, env, addr, user, hostKey string) error {
	var via *store.ViaRef
	if cur, ok := e.store.GetEnv(service, env); ok && cur.SSH != nil {
		via = cur.SSH.Via
	}
	return e.setSSH(service, env, addr, user, hostKey, via)
}

// setSSH is SetSSH with the jump host chosen (nil = direct).
func (e *Engine) setSSH(service, env, addr, user, hostKey string, via *store.ViaRef) error {
	// … the old SetSSH body, with the endpoint built as:
	cur.SSH = &store.SSHEndpoint{Addr: addr, User: user, HostKey: hostKey, ReadOnly: ro, KeyFile: kf, Via: via}
	return e.store.UpsertEnv(service, cur)
}
```

`SSHSetup` gets:

```go
	ViaService, ViaEnv string // jump host (a set-up SSH env); both empty = direct
```

In `SetupSSH`, in the "Validate everything before writing anything" block, after the key checks:

```go
	var via *store.ViaRef
	if s.ViaService != "" || s.ViaEnv != "" {
		via = &store.ViaRef{Service: s.ViaService, Env: s.ViaEnv}
		if err := e.checkVia(s.Service, s.Env, via); err != nil {
			return err
		}
	}
```

and replace `e.SetSSH(s.Service, s.Env, s.Addr, s.User, s.HostKey)` with `e.setSSH(s.Service, s.Env, s.Addr, s.User, s.HostKey, via)`. (Saving the form with **Through** set to "direct" clears the jump host: the form always sends its current choice.)

At the top of `DeleteSSHUser`, after the "has no SSH user" check:

```go
	if users := e.viaUsers(service, env); len(users) > 0 {
		return fmt.Errorf("%s/%s is the jump host for %s — change those first", service, env, strings.Join(users, ", "))
	}
```

At the top of `DeleteService` (`engine.go:293`), before anything is deleted. Users inside the same service go with it, so only other services count:

```go
	if svc, ok := e.store.GetService(name); ok {
		for env := range svc.Envs {
			var others []string
			for _, u := range e.viaUsers(name, env) {
				if !strings.HasPrefix(u, name+"/") {
					others = append(others, u)
				}
			}
			if len(others) > 0 {
				return fmt.Errorf("%s/%s is the jump host for %s — change those first", name, env, strings.Join(others, ", "))
			}
		}
	}
```

`PinnedMatches` gets the route (`ssh.go:886`):

```go
// PinnedMatches reports whether service already pins hostKey for addr reached
// through via (an edit that changes neither the server nor its route needn't
// reach it again).
func (e *Engine) PinnedMatches(service, addr, hostKey string, via *store.ViaRef) bool {
	s, ok := e.store.GetService(service)
	if !ok || hostKey == "" {
		return false
	}
	for _, en := range s.Envs {
		if en.SSH != nil && en.SSH.Addr == addr && en.SSH.HostKey == hostKey && sameVia(en.SSH.Via, via) {
			return true
		}
	}
	return false
}

func sameVia(a, b *store.ViaRef) bool { return (a == nil && b == nil) || (a != nil && b != nil && *a == *b) }
```

Add an accessor for the CLI:

```go
// SSHVia is the jump host of service/env (nil = direct).
func (e *Engine) SSHVia(service, env string) *store.ViaRef {
	if en, ok := e.store.GetEnv(service, env); ok && en.SSH != nil {
		return en.SSH.Via
	}
	return nil
}
```

In `cmd/teapot/ssh.go` `sshAdd`, move `e, err := openEngine()` above the host-key fetch and add right after it:

```go
	if v := e.SSHVia(service, env); v != nil {
		return fmt.Errorf("%s/%s is reached through %s: change it in the Teapot window (the CLI reads host keys directly)", service, env, v)
	}
```

- [ ] **Step 5: Run the tests**

Run: `go test ./internal/engine/`
Expected: PASS (new tests and the whole existing suite).

- [ ] **Step 6: Commit**

```powershell
git add internal/engine/via.go internal/engine/via_test.go internal/engine/ssh.go internal/engine/engine.go cmd/teapot/ssh.go
git commit -m "engine: jump-host chains: loop and 3-hop limits, kept on re-pin, in-use hosts not deletable, pins tied to the route"
```

---

### Task 5: The pinned Dialer

**Files:**
- Create: `internal/engine/dialer.go`, `internal/engine/dialer_test.go`
- Modify: `internal/engine/ssh.go` (credential loading moves to `sshAuth`)

- [ ] **Step 1: Write the failing tests** (`dialer_test.go`)

```go
package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/sshexec"
	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
)

func hopTo(name string, s *sshtest.Server, key, pw string) hopDial {
	return hopDial{name: name, target: sshexec.Target{Addr: s.Addr, User: "ops", HostKey: key}, auth: sshexec.Auth{Password: pw}}
}

// AC-23c: the Dialer connects only to the endpoint's pinned host:port, whatever
// Env.Hosts says (it never consults it).
func TestDialerRefusesOtherAddresses(t *testing.T) {
	ctx := context.Background()
	srv := sshtest.New(t, "pw", nil)
	d := &pinnedDialer{allowed: srv.Addr}
	for _, c := range []struct{ network, addr string }{
		{"tcp", "127.0.0.1:1"}, {"tcp", "example.com:22"}, {"udp", srv.Addr},
	} {
		if _, err := d.DialContext(ctx, c.network, c.addr); err == nil || !strings.Contains(err.Error(), "address not allowed") {
			t.Errorf("%s %s: err = %v, want address not allowed", c.network, c.addr, err)
		}
	}
	conn, err := d.DialContext(ctx, "tcp", srv.Addr)
	if err != nil {
		t.Fatalf("pinned address refused: %v", err)
	}
	conn.Close()

	// With a jump host, the hop's own address is still not a valid destination.
	hop := sshtest.New(t, "h-pw", nil)
	hd := &pinnedDialer{allowed: srv.Addr, hops: []hopDial{hopTo("hop/ops", hop, hop.HostKey, "h-pw")}}
	if _, err := hd.DialContext(ctx, "tcp", hop.Addr); err == nil || !strings.Contains(err.Error(), "address not allowed") {
		t.Fatalf("hop address as destination: %v", err)
	}
	if n := hop.AuthAttempts(); n != 0 {
		t.Fatal("a refused address must not open the chain")
	}
}

// AC-23c: Env.Hosts (the HTTP allowlist) neither widens nor narrows SSH egress.
func TestSSHIgnoresEnvHosts(t *testing.T) {
	e := newEngine(t)
	srv := sshtest.New(t, "pw", nil)
	if err := setupHop(t, e, srv, "box", "ops", "pw", "open", nil); err != nil {
		t.Fatal(err)
	}
	en, _ := e.store.GetEnv("box", "ops")
	en.Hosts = []string{"evil.example"} // doesn't name the server: must not block it
	e.store.UpsertEnv("box", en)
	res, err := e.SSHExec(context.Background(), SSHRequest{Service: "box", Env: "ops", Command: "uptime"})
	if err != nil || res.Stdout != "ran: uptime\n" {
		t.Fatalf("Env.Hosts changed SSH egress: %+v %v", res, err)
	}
}

// AC-19: A → B → target, each hop's key checked, target's own key checked.
func TestDialerChainsHops(t *testing.T) {
	ctx := context.Background()
	a, b, tgt := sshtest.New(t, "a-pw", nil), sshtest.New(t, "b-pw", nil), sshtest.New(t, "t-pw", nil)
	d := &pinnedDialer{allowed: tgt.Addr, hops: []hopDial{hopTo("a/ops", a, a.HostKey, "a-pw"), hopTo("b/ops", b, b.HostKey, "b-pw")}}
	res, err := sshexec.Exec(ctx, sshexec.Target{Addr: tgt.Addr, User: "u", HostKey: tgt.HostKey, Dial: d.DialContext},
		sshexec.Auth{Password: "t-pw"}, sshexec.Request{Command: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "ran: x\n" {
		t.Fatalf("stdout %q", res.Stdout)
	}
	if fa, fb := a.Forwarded(), b.Forwarded(); len(fa) != 1 || fa[0] != b.Addr || len(fb) != 1 || fb[0] != tgt.Addr {
		t.Fatalf("A forwarded %v, B forwarded %v", fa, fb)
	}
	// Closing the target connection closes the whole chain (no leaked hop clients).
	deadline := time.Now().Add(3 * time.Second)
	for a.Open()+b.Open()+tgt.Open() > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := a.Open() + b.Open() + tgt.Open(); n != 0 {
		t.Fatalf("%d connections still open after the call", n)
	}
}

// AC-20: a changed key on any hop stops the chain there; no later hop or the
// target receives a credential.
func TestDialerHopKeyChanged(t *testing.T) {
	ctx := context.Background()
	a, b, tgt := sshtest.New(t, "a-pw", nil), sshtest.New(t, "b-pw", nil), sshtest.New(t, "t-pw", nil)
	for _, c := range []struct {
		name string
		hops []hopDial
		bad  string
	}{
		{"first hop", []hopDial{hopTo("a/ops", a, tgt.HostKey, "a-pw"), hopTo("b/ops", b, b.HostKey, "b-pw")}, "a/ops"},
		{"second hop", []hopDial{hopTo("a/ops", a, a.HostKey, "a-pw"), hopTo("b/ops", b, a.HostKey, "b-pw")}, "b/ops"},
	} {
		d := &pinnedDialer{allowed: tgt.Addr, hops: c.hops}
		_, err := sshexec.Exec(ctx, sshexec.Target{Addr: tgt.Addr, User: "u", HostKey: tgt.HostKey, Dial: d.DialContext},
			sshexec.Auth{Password: "t-pw"}, sshexec.Request{Command: "x"})
		var he *hopError
		if !errors.As(err, &he) || he.hop != c.bad || !strings.Contains(err.Error(), "host key mismatch") {
			t.Fatalf("%s: err = %v, want a host key mismatch on %s", c.name, err, c.bad)
		}
	}
	if n := b.AuthAttempts() + tgt.AuthAttempts(); n != 0 {
		t.Fatalf("a later hop or the target got %d credential attempts, want 0", n)
	}
}

// AC-23: the console's host-key check doesn't log in to a locked or disabled hop.
func TestFetchHostKeyRefusesLockedHop(t *testing.T) {
	e := newEngine(t)
	hop, tgt := sshtest.New(t, "h-pw", nil), sshtest.New(t, "t-pw", nil)
	if err := setupHop(t, e, hop, "bastion", "ops", "h-pw", "locked", nil); err != nil {
		t.Fatal(err)
	}
	_, err := e.FetchHostKey(context.Background(), tgt.Addr, ref("bastion", "ops"))
	if err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("err = %v, want locked", err)
	}
	if n := hop.AuthAttempts(); n != 0 {
		t.Fatalf("locked hop got %d logins", n)
	}
}
```

- [ ] **Step 2: Run them to make sure they fail**

Run: `go test ./internal/engine/ -run Dialer`
Expected: FAIL to compile: `undefined: pinnedDialer`.

- [ ] **Step 3: Implement `dialer.go`**

```go
package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/elitesoft/teapot/internal/sshexec"
	"github.com/elitesoft/teapot/internal/store"
)

// Dialer is how a connector reaches the network (spec §1). Connectors never open
// sockets themselves: the engine hands them one bound to a single pinned address,
// with any jump hosts already in it. Env.Hosts (the HTTP allowlist) is never
// consulted here.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// hopDial is one jump host, ready to log in to.
type hopDial struct {
	name   string // service/env, for messages
	target sshexec.Target
	auth   sshexec.Auth
}

// pinnedDialer connects only to allowed (host:port), through hops in order.
type pinnedDialer struct {
	allowed string
	hops    []hopDial
}

func (d *pinnedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" || !sameAddr(addr, d.allowed) {
		return nil, fmt.Errorf("address not allowed: %s %s (this endpoint may only reach %s)", network, addr, d.allowed)
	}
	if len(d.hops) == 0 {
		var nd net.Dialer
		return nd.DialContext(ctx, "tcp", d.allowed)
	}
	var clients []*ssh.Client
	closeAll := func() {
		for i := len(clients) - 1; i >= 0; i-- {
			clients[i].Close()
		}
	}
	var next sshexec.DialFunc // nil: the first hop is dialed directly
	for _, h := range d.hops {
		t := h.target
		t.Dial = next
		c, err := sshexec.Connect(ctx, t, h.auth)
		if err != nil {
			closeAll()
			return nil, &hopError{hop: h.name, addr: h.target.User + "@" + h.target.Addr, err: err}
		}
		clients = append(clients, c)
		next = c.DialContext
	}
	conn, err := next(ctx, "tcp", d.allowed)
	if err != nil {
		closeAll()
		last := d.hops[len(d.hops)-1]
		return nil, &hopError{hop: last.name, addr: last.target.User + "@" + last.target.Addr,
			err: fmt.Errorf("could not reach %s: %w", d.allowed, err)}
	}
	return &chainConn{Conn: conn, closeAll: closeAll}, nil
}

// chainConn closes the jump-host clients with the connection they carry.
type chainConn struct {
	net.Conn
	once     sync.Once
	closeAll func()
}

func (c *chainConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.closeAll)
	return err
}

// hopError is a failure at a jump host: reported as "connection failed".
type hopError struct {
	hop, addr string
	err       error
}

func (h *hopError) Error() string { return "jump host " + h.hop + " (" + h.addr + "): " + h.err.Error() }
func (h *hopError) Unwrap() error { return h.err }

func sameAddr(a, b string) bool {
	ah, ap, err1 := net.SplitHostPort(a)
	bh, bp, err2 := net.SplitHostPort(b)
	return err1 == nil && err2 == nil && ap == bp && strings.EqualFold(ah, bh)
}

// dialerFor builds the Dialer for an endpoint at addr (defPort when it has none)
// reached through chain (from walkVia). Hop credentials are loaded here; the
// caller has already made sure they exist (gateSecrets).
func (e *Engine) dialerFor(addr, defPort string, chain []viaHop) (*pinnedDialer, error) {
	d := &pinnedDialer{allowed: sshexec.WithPort(addr, defPort)}
	for _, h := range chain {
		auth, err := e.sshAuth(h.ref.Service, h.ref.Env, h.env)
		if err != nil {
			return nil, fmt.Errorf("jump host %s: %w", h.ref, err)
		}
		d.hops = append(d.hops, hopDial{name: h.ref.String(), auth: auth,
			target: sshexec.Target{Addr: sshexec.WithPort(h.env.SSH.Addr, "22"), User: h.env.SSH.User, HostKey: h.env.SSH.HostKey}})
	}
	return d, nil
}

// sshAuth loads an SSH env's login credential. Internal only: never returned.
func (e *Engine) sshAuth(service, env string, en store.Env) (sshexec.Auth, error) {
	var auth sshexec.Auth
	if en.SSH.KeyFile != "" { // a key the user picked from ~/.ssh, read per call
		b, err := e.readKeyFile(en.SSH.KeyFile)
		if err != nil {
			return auth, err
		}
		auth.Key = b
	} else if k, ok := e.secret(service, env, SSHKeyName); ok {
		auth.Key = []byte(k)
	}
	if auth.Key != nil {
		auth.KeyPassphrase, _ = e.secret(service, env, SSHKeyPassName)
	}
	auth.Password, _ = e.secret(service, env, SSHPasswordName)
	return auth, nil
}

// FetchHostKey reads a server's host key for the human to confirm, through the
// jump host via (nil = direct). Console only: the loop check with the server
// being set up happens when it is saved.
func (e *Engine) FetchHostKey(ctx context.Context, addr string, via *store.ViaRef) (ssh.PublicKey, error) {
	if via == nil {
		return sshexec.FetchHostKey(ctx, addr)
	}
	chain, err := e.walkVia(store.ViaRef{}, via)
	if err != nil {
		return nil, err
	}
	if msg := hopsUnavailable(chain); msg != "" { // a locked hop's login is not used, not even here
		return nil, errors.New(msg)
	}
	d, err := e.dialerFor(addr, "22", chain)
	if err != nil {
		return nil, err
	}
	return sshexec.FetchHostKeyVia(ctx, addr, d.DialContext)
}
```

In `SSHExec`, replace the credential-loading block (from `auth := sshexec.Auth{}` to `auth.Password, _ = e.secret(…)`) with:

```go
	auth, err := e.sshAuth(r.Service, r.Env, env)
	if err != nil {
		return e.sshLog(r, target, &SSHResult{Decision: "deny", Target: target,
			Message: err.Error() + " — ask the user to pick another key in the Teapot window"}), nil
	}
```

- [ ] **Step 4: Run the tests**

Run: `go test ./internal/engine/`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add internal/engine/dialer.go internal/engine/dialer_test.go internal/engine/ssh.go
git commit -m "engine: pinned Dialer with jump-host chains; sshAuth; FetchHostKey via a jump host"
```

---

### Task 6: `SSHExec` goes through the jump hosts

**Files:**
- Modify: `internal/engine/ssh.go` (`SSHExec`)
- Create: `internal/engine/ssh_tunnel_test.go`

- [ ] **Step 1: Confirm the Task 0 baseline exists**

Run: `Test-Path $env:TEMP\teapot-baseline.txt`
Expected: `True`. If not, check out the commit before Task 2 (`git stash; git checkout <first plan-2 commit>~1`), run Task 0, and come back.

- [ ] **Step 2: Write the failing tests** (`ssh_tunnel_test.go`)

```go
package engine

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/policy"
	"github.com/elitesoft/teapot/internal/sshexec/sshtest"
)

// closedAddr is a 127.0.0.1 port nothing listens on.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// waitClosed fails if any server still has an open client connection.
func waitClosed(t *testing.T, srvs ...*sshtest.Server) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		n := 0
		for _, s := range srvs {
			n += s.Open()
		}
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d connections left open", n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// tunnelEngine: bastion/ops (A, ask) → inner/ops (B, guarded) → app/deploy (T, open).
func tunnelEngine(t *testing.T) (e *Engine, a, b, tgt *sshtest.Server) {
	t.Helper()
	e = newEngine(t)
	a, b, tgt = sshtest.New(t, "a-pw", nil), sshtest.New(t, "b-pw", nil), sshtest.New(t, "t-pw", nil)
	for _, err := range []error{
		setupHop(t, e, a, "bastion", "ops", "a-pw", "ask", nil),
		setupHop(t, e, b, "inner", "ops", "b-pw", "guarded", ref("bastion", "ops")),
		setupHop(t, e, tgt, "app", "deploy", "t-pw", "open", ref("inner", "ops")),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return e, a, b, tgt
}

func runApp(t *testing.T, e *Engine) *SSHResult {
	t.Helper()
	res, err := e.SSHExec(context.Background(), SSHRequest{Service: "app", Env: "deploy", Command: "uptime"})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// AC-19, AC-23b: the call is carried through both hops, and only the target's
// access level (open) decides: the ask-level jump host asks nothing.
func TestSSHThroughTwoHops(t *testing.T) {
	e, a, b, tgt := tunnelEngine(t)
	res := runApp(t, e)
	if res.Decision != "allow" || res.Stdout != "ran: uptime\n" {
		t.Fatalf("got %+v", res)
	}
	if fa, fb := a.Forwarded(), b.Forwarded(); len(fa) != 1 || fa[0] != b.Addr || len(fb) != 1 || fb[0] != tgt.Addr {
		t.Fatalf("A forwarded %v, B forwarded %v", fa, fb)
	}
	if p := e.Pendings(); len(p) != 0 {
		t.Fatalf("a jump host's access level asked for approval: %+v", p)
	}
}

// AC-20: a changed key on a hop fails with "host key … CHANGED" and the target
// never gets a credential.
func TestSSHThroughChangedHopKey(t *testing.T) {
	e, a, b, tgt := tunnelEngine(t)
	if err := e.SetSSH("inner", "ops", b.Addr, "ops", a.HostKey); err != nil { // pin the wrong key on B
		t.Fatal(err)
	}
	res := runApp(t, e)
	if !strings.Contains(res.Message, "host key") || !strings.Contains(res.Message, "CHANGED") || !strings.Contains(res.Message, "inner/ops") {
		t.Fatalf("message %q", res.Message)
	}
	if res.ExitCode != nil {
		t.Fatal("the command must not have run")
	}
	if n := b.AuthAttempts() + tgt.AuthAttempts(); n != 0 {
		t.Fatalf("%d credential attempts after the changed key, want 0", n)
	}
}

// AC-23: a locked or disabled jump host refuses the call; nothing is dialed.
func TestSSHThroughLockedOrDisabledHop(t *testing.T) {
	e, a, _, _ := tunnelEngine(t)
	e.SetAccess("bastion", "ops", policy.Locked)
	if res := runApp(t, e); res.Decision != "deny" || !strings.Contains(res.Message, "jump host bastion/ops is locked") {
		t.Fatalf("locked: %+v", res)
	}
	e.SetAccess("bastion", "ops", policy.Ask)
	e.SetEnvEnabled("inner", "ops", false)
	if res := runApp(t, e); res.Decision != "deny" || !strings.Contains(res.Message, "jump host inner/ops is disabled") {
		t.Fatalf("disabled: %+v", res)
	}
	if n := a.AuthAttempts(); n != 0 {
		t.Fatalf("bastion was dialed %d times", n)
	}
}

// AC-23a: a hop's missing credential opens a secret need for THAT hop; the call
// is refused naming it, and the target gets nothing.
func TestSSHThroughHopMissingSecret(t *testing.T) {
	e, _, _, tgt := tunnelEngine(t)
	e.vault.Delete("inner", "ops", SSHPasswordName)
	res := runApp(t, e)
	if res.Decision != "deny" || !strings.Contains(res.Message, SSHPasswordName) || !strings.Contains(res.Message, "inner/ops") {
		t.Fatalf("got %+v", res)
	}
	found := false
	for _, n := range e.Needs() {
		if n.Kind == "secret" && n.Service == "inner" && n.Env == "ops" {
			found = true
		}
		if n.Service == "app" {
			t.Fatalf("need recorded for the target: %+v", n)
		}
	}
	if !found {
		t.Fatalf("no secret need for inner/ops: %+v", e.Needs())
	}
	if n := tgt.AuthAttempts(); n != 0 {
		t.Fatalf("target got %d credential attempts", n)
	}
}

// AC-21 at call time: a chain that grew past 3 hops after setup is refused.
func TestSSHThroughTooLongChainAtCallTime(t *testing.T) {
	e, _, _, _ := tunnelEngine(t)
	srv := sshtest.New(t, "pw", nil)
	if err := setupHop(t, e, srv, "edge", "ops", "pw", "ask", nil); err != nil {
		t.Fatal(err)
	}
	if err := setupHop(t, e, srv, "outer", "ops", "pw", "ask", ref("edge", "ops")); err != nil {
		t.Fatal(err)
	}
	if err := setupHop(t, e, srv, "bastion", "ops", "a-pw", "ask", ref("outer", "ops")); err != nil { // app is now 4 hops out
		t.Fatal(err)
	}
	if res := runApp(t, e); res.Decision != "deny" || !strings.Contains(res.Message, "too many hops") {
		t.Fatalf("got %+v", res)
	}
}
```

```go
// Failure cases "Dependency down" and "Partial failure": a hop that can't be
// reached or refuses the login, or a target a hop can't reach, is reported as
// connection failed (decision allow, logged, nothing retried), and every
// connection opened on the way is closed again.
func TestSSHThroughHopFailures(t *testing.T) {
	cases := []struct {
		name    string
		breakIt func(t *testing.T, e *Engine, a, b, tgt *sshtest.Server)
		want    string
	}{
		{"hop unreachable", func(t *testing.T, e *Engine, a, _, _ *sshtest.Server) {
			en, _ := e.store.GetEnv("bastion", "ops")
			en.SSH.Addr = closedAddr(t)
			e.store.UpsertEnv("bastion", en)
		}, "jump host bastion/ops"},
		{"wrong hop password", func(t *testing.T, e *Engine, _, _, _ *sshtest.Server) {
			e.SetSecret("inner", "ops", SSHPasswordName, "wrong")
		}, "jump host inner/ops"},
		{"target down", func(t *testing.T, e *Engine, _, _, _ *sshtest.Server) {
			en, _ := e.store.GetEnv("app", "deploy")
			en.SSH.Addr = closedAddr(t)
			e.store.UpsertEnv("app", en)
		}, "could not reach"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, a, b, tgt := tunnelEngine(t)
			c.breakIt(t, e, a, b, tgt)
			res := runApp(t, e)
			if res.Decision != "allow" || !strings.HasPrefix(res.Message, "connection failed: ") || !strings.Contains(res.Message, c.want) {
				t.Fatalf("got %+v", res)
			}
			if res.ActivityID == 0 || res.ExitCode != nil {
				t.Fatalf("want a logged call that didn't run: %+v", res)
			}
			waitClosed(t, a, b, tgt)
		})
	}
}

// AC-23: a hop locked while the call waits for approval is not used.
func TestSSHHopLockedDuringApprovalWait(t *testing.T) {
	e, a, _, _ := tunnelEngine(t)
	e.SetAccess("app", "deploy", policy.Ask) // the target asks, so the call waits
	e.wait = 5 * time.Second
	go func() {
		for i := 0; i < 200; i++ {
			if p := e.Pendings(); len(p) > 0 {
				e.SetAccess("bastion", "ops", policy.Locked) // locked mid-wait…
				e.Approve(p[0].ID, "once", 0)               // …then the human approves
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	res := runApp(t, e)
	if res.Decision != "deny" || !strings.Contains(res.Message, "jump host bastion/ops is locked") {
		t.Fatalf("got %+v", res)
	}
	if n := a.AuthAttempts(); n != 0 {
		t.Fatalf("locked hop got %d logins", n)
	}
}
```

Note: `TestSSHThroughTooLongChainAtCallTime` re-saves `bastion/ops` on the server `srv`, not `a`. That is fine: the call is refused before anything is dialed.

- [ ] **Step 3: Run them to make sure they fail**

Run: `go test ./internal/engine/ -run "SSHThrough|SSHHopLocked"`
Expected: FAIL. The test servers all listen on 127.0.0.1, so without this task the call still reaches the target **directly**: `TestSSHThroughTwoHops` fails on the empty `Forwarded()` lists, the changed-key and too-long-chain tests get a normal `allow` with output, the locked/disabled/missing-secret and locked-during-wait tests get `allow`, and the hop-failure cases run the command instead of reporting `connection failed`.

- [ ] **Step 4: Implement in `SSHExec`**

Right after the `env.Disabled` check:

```go
	// Jump hosts (spec §2): the chain is re-checked at every call, and each hop
	// obeys its own env's availability. Only the target's access level decides
	// approval.
	chain, err := e.walkVia(store.ViaRef{Service: r.Service, Env: r.Env}, env.SSH.Via)
	if err != nil {
		return e.sshLog(r, target, &SSHResult{Decision: "deny", Target: target,
			Message: err.Error() + " — ask the user to fix this server's \"Through\" setting in the Teapot window"}), nil
	}
	if msg := hopsUnavailable(chain); msg != "" {
		return e.sshLog(r, target, &SSHResult{Decision: "deny", Target: target, Message: msg}), nil
	}
```

After the target's `gateSecrets` call:

```go
	for _, h := range chain { // a hop's missing login opens a need for THAT hop (AC-23a)
		hg := gateCall{Kind: "ssh", Service: h.ref.Service, Env: h.ref.Env, Code: g.Code,
			Target: h.env.SSH.User + "@" + h.env.SSH.Addr, What: g.What}
		if s := e.gateSecrets(ctx, hg, func() []string { return e.sshMissing(h.ref.Service, h.ref.Env, nil) }); s != nil {
			return stop(s), nil
		}
	}
```

After the `sshAuth` block (Task 5), check the chain again: the approval and secret waits above can last `Config.Wait`, and a hop may have been locked, disabled or re-pinned meanwhile. Build the hops from this fresh chain:

```go
	if chain, err = e.walkVia(store.ViaRef{Service: r.Service, Env: r.Env}, env.SSH.Via); err != nil {
		return e.sshLog(r, target, &SSHResult{Decision: "deny", Target: target,
			Message: err.Error() + " — ask the user to fix this server's \"Through\" setting in the Teapot window"}), nil
	}
	if msg := hopsUnavailable(chain); msg != "" {
		return e.sshLog(r, target, &SSHResult{Decision: "deny", Target: target, Message: msg}), nil
	}
	dialer, err := e.dialerFor(env.SSH.Addr, "22", chain)
	if err != nil {
		return e.sshLog(r, target, &SSHResult{Decision: "deny", Target: target,
			Message: err.Error() + " — ask the user to pick another key in the Teapot window"}), nil
	}
```

Pass it to `sshexec.Exec`: `sshexec.Target{Addr: env.SSH.Addr, User: env.SSH.User, HostKey: env.SSH.HostKey, Dial: dialer.DialContext}`.

Handle jump-host failures first in the `err != nil` branch after `Exec`:

```go
	if err != nil {
		var he *hopError
		if errors.As(err, &he) { // spec "Dependency down": connection failed, no retry
			msg := "connection failed: " + e.red.Mask(he.Error())
			if strings.Contains(he.Error(), "host key mismatch") {
				msg += " — the jump host's host key CHANGED (possible man-in-the-middle). Do not retry; tell the user to verify " +
					he.hop + " and set it up again in the Teapot window."
			}
			return e.sshLog(r, target, &SSHResult{Decision: "allow", Target: target, Message: msg}), nil
		}
		// … existing "ssh error: …" handling, unchanged …
	}
```

(`err` already exists in `SSHExec` from `compileCaptures`; each new `x, err :=` above declares a new `x`, so they compile as written.)

- [ ] **Step 5: Run the tests**

Run: `go test ./internal/engine/`
Expected: PASS.

- [ ] **Step 6: Compare with the Task 0 baseline** (AC-18)

Run: `go test ./internal/engine/ ./internal/sshexec/... -v -count=1 2>&1 | Select-String -Pattern "^\s*--- (PASS|FAIL|SKIP)" | ForEach-Object { $_.Line.Trim() -replace '\s*\(.*\)$','' } | Out-File $env:TEMP\teapot-after.txt; Compare-Object (Get-Content $env:TEMP\teapot-baseline.txt) (Get-Content $env:TEMP\teapot-after.txt)`
Expected: only lines marked `=>` (tests added by this plan, all `PASS`); no `<=` line, so nothing in the baseline went missing or changed result. Failure messages are checked by the tests themselves.

- [ ] **Step 7: Commit**

```powershell
git add internal/engine/ssh.go internal/engine/ssh_tunnel_test.go
git commit -m "engine: ssh_exec through jump hosts (hop availability, hop secrets, target-only approval)"
```

---

### Task 7: Console: choose a jump host

**Files:**
- Modify: `internal/web/ssh.go` (`handleSSHHostKey`, `handleSSHSetup`)
- Modify: `internal/web/api.go:35-43,83-84` (`envDTO.Via`)
- Modify: `internal/web/assets/index.html` (`sshForm`, `sshFetchKey`, `sshSave`, the edit opener at line 549)
- Modify: `internal/web/web_test.go`

- [ ] **Step 1: Write the failing test** (append to `web_test.go`; add imports `encoding/json`, `github.com/elitesoft/teapot/internal/sshexec/sshtest`, `github.com/elitesoft/teapot/internal/engine` if missing)

```go
// AC-19 (console): the host key of a server behind a jump host is fetched through
// it, and saving keeps the jump host.
func TestSSHHostKeyThroughJumpHost(t *testing.T) {
	s, ts, e := testServer(t)
	a, tgt := sshtest.New(t, "a-pw", nil), sshtest.New(t, "t-pw", nil)
	if err := e.SetupSSH(engine.SSHSetup{Service: "bastion", Env: "ops", Addr: a.Addr, User: "ops", HostKey: a.HostKey, Password: "a-pw", Access: "ask"}); err != nil {
		t.Fatal(err)
	}
	r := do(t, ts, s.token, "POST", "/api/ssh/hostkey", map[string]any{"addr": tgt.Addr, "via": map[string]string{"service": "bastion", "env": "ops"}})
	if r.StatusCode != 200 {
		b, _ := readAll(r)
		t.Fatalf("status %d: %s", r.StatusCode, b)
	}
	var got struct{ Key string }
	json.NewDecoder(r.Body).Decode(&got)
	if got.Key != tgt.HostKey {
		t.Fatal("got the wrong host key")
	}
	if f := a.Forwarded(); len(f) != 1 || f[0] != tgt.Addr {
		t.Fatalf("not fetched through the jump host: %v", f)
	}
	r = do(t, ts, s.token, "POST", "/api/ssh/setup", map[string]string{"service": "app", "addr": tgt.Addr, "user": "deploy",
		"hostKey": tgt.HostKey, "password": "t-pw", "access": "open", "viaService": "bastion", "viaEnv": "ops"})
	if r.StatusCode != 200 {
		b, _ := readAll(r)
		t.Fatalf("setup status %d: %s", r.StatusCode, b)
	}
	if res, err := e.SSHExec(context.Background(), engine.SSHRequest{Service: "app", Env: "deploy", Command: "id"}); err != nil || res.Stdout != "ran: id\n" {
		t.Fatalf("call through the saved jump host: %+v %v", res, err)
	}
}
```

- [ ] **Step 2: Run it to make sure it fails**

Run: `go test ./internal/web/ -run JumpHost`
Expected: FAIL with `not fetched through the jump host: []`: the handler ignores `via` and the 127.0.0.1 target is reachable directly, so only the route proves the jump host was used.

- [ ] **Step 3: Implement the handlers** (`internal/web/ssh.go`; import `github.com/elitesoft/teapot/internal/store`)

```go
func (s *Server) handleSSHHostKey(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Addr string
		Via  *store.ViaRef // jump host, nil = direct
	}
	if !decode(w, r, &b) {
		return
	}
	_, host, port := splitAddr(b.Addr)
	if host == "" {
		http.Error(w, "address required", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	k, err := s.eng.FetchHostKey(ctx, joinAddr(host, port), b.Via)
	if err != nil {
		http.Error(w, "could not reach "+b.Addr+": "+err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, map[string]string{
		"key": sshexec.AuthorizedKey(k), "fingerprint": ssh.FingerprintSHA256(k), "type": k.Type(),
	})
}
```

In `handleSSHSetup`: add `ViaService, ViaEnv string` to the body struct; build

```go
	var via *store.ViaRef
	if b.ViaService != "" || b.ViaEnv != "" {
		via = &store.ViaRef{Service: b.ViaService, Env: b.ViaEnv}
	}
```

change the re-check condition to `!s.eng.PinnedMatches(b.Service, addr, strings.TrimSpace(b.HostKey), via)` (a changed route re-fetches the key over the new route), replace `sshexec.FetchHostKey(ctx, addr)` with `s.eng.FetchHostKey(ctx, addr, via)`, and pass `ViaService: b.ViaService, ViaEnv: b.ViaEnv` in `engine.SSHSetup`.

In `api.go`, add to `envDTO`: `Via string `json:"via,omitempty"` // jump host "service/env"`, and after `ed.SSH = …`:

```go
				if ev.SSH.Via != nil {
					ed.Via = ev.SSH.Via.String()
				}
```

- [ ] **Step 4: Implement the form** (`index.html`)

Add next to `sshAddr`:

```js
// Jump hosts: set-up SSH users of other servers, as "service/env".
function viaOptions(cur, self){
  return STATE.services.filter(s=>s.kind==='ssh').flatMap(s=>s.envs.filter(e=>e.ssh && !(s.name===self.service && e.name===self.env))
    .map(e=>{ const v=s.name+'/'+e.name; return `<option value="${esc(v)}" ${v===cur?'selected':''}>${esc(v)} — ${esc(e.ssh)}</option>`; })).join('');
}
function viaOf(id){ const el=document.getElementById(id+'-via'), v=el?el.value:''; const i=v.indexOf('/');
  return i<0 ? null : {service:v.slice(0,i), env:v.slice(i+1)}; }
```

In `sshForm`, after the `Server` row:

```js
    <span class="mut">Through</span><span><select id="${id}-via" style="width:100%;min-width:0" onchange="sshKeyReset('${js(id)}')"><option value="">— direct —</option>${viaOptions(n.via||'', {service:n.service, env:n.env})}</select></span>
```

In `sshFetchKey`, send the jump host: `api('POST','/api/ssh/hostkey',{addr:sshAddr(id), via:viaOf(id)})`.

In `sshSave`, after `const body={…}`: `const via=viaOf(id); body.viaService=via?via.service:''; body.viaEnv=via?via.env:'';`

In the edit opener (line 549), pass the current jump host: add `via:e.via` to the `openSSH({mode:'edit', …})` object.

A new user on a known server starts with the route its other users have, not "direct". In `sshForm`, before building the select:

```js
  const sib=(svc(n.service)||{envs:[]}).envs.find(e=>e.via); // add-user: same server, same route
  const curVia = n.via || (mode==='add-user' && sib ? sib.via : '');
```

and use `viaOptions(curVia, …)` instead of `viaOptions(n.via||'', …)`. The pre-trusted pin (`pinned`, line 340) is only valid for that same route; changing **Through** calls `sshKeyReset`, which clears it, so the key is fetched again over the new route.

- [ ] **Step 5: Run the tests**

Run: `go test ./internal/web/ ./internal/engine/`
Expected: PASS.

- [ ] **Step 6: Check the form by hand**

Run: `go run ./cmd/teapot` (the console), add a server `bastion` direct, then a second server with **Through** = `bastion/…`: the host-key check shows the second server's fingerprint; after saving, editing it shows the same **Through** choice.
Expected: as described. Note in the commit message if this could not be done.

- [ ] **Step 7: Commit**

```powershell
git add internal/web
git commit -m "console: choose a jump host; host key checked and saved through it"
```

---

### Task 8: No forwarded ports, no listeners (AC-22)

**Files:**
- Modify: `internal/mcp/server_test.go`
- Create: `internal/engine/nolisten_test.go`

- [ ] **Step 1: Write the tests**

`server_test.go`:

```go
// AC-22: no MCP tool takes a port to forward or a tunnel to open. Jump hosts are
// the human's setting, never an agent argument.
func TestNoToolForwardsPorts(t *testing.T) {
	cs, ctx := connect(t, testEngine(t))
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range tools.Tools {
		raw, _ := json.Marshal(tl.InputSchema)
		var sch struct {
			Properties map[string]any `json:"properties"`
		}
		json.Unmarshal(raw, &sch)
		for name := range sch.Properties {
			n := strings.ToLower(name)
			for _, bad := range []string{"port", "forward", "tunnel", "listen", "via", "jump"} {
				if n == bad || strings.HasPrefix(n, bad+"_") || strings.HasSuffix(n, "_"+bad) {
					t.Errorf("tool %s takes %q", tl.Name, name)
				}
			}
		}
	}
}
```

`nolisten_test.go`:

```go
package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// AC-22: tunnels exist only inside the Dialer. Nothing in the connector path
// opens a listening socket or asks an SSH server to forward a port to us.
func TestNoListenerInConnectorCode(t *testing.T) {
	for _, dir := range []string{".", "../sshexec"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no sources in %s: %v", dir, err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, bad := range []string{"net.Listen", "ListenTCP", "ListenUnix", ".Listen(", "tcpip-forward"} {
				if strings.Contains(string(b), bad) {
					t.Errorf("%s contains %s", f, bad)
				}
			}
		}
	}
}
```

- [ ] **Step 2: Run them**

Run: `go test ./internal/mcp/ ./internal/engine/ -run "NoToolForwardsPorts|NoListener"`
Expected: PASS (these guard against regressions; there is nothing to implement). If either fails, a tool or source file already breaks AC-22: stop and report it rather than editing the test.

- [ ] **Step 3: Check the guards bite**

Temporarily add `var _ = "net.Listen"` to `internal/engine/dialer.go`, run `go test ./internal/engine/ -run NoListener`, expect FAIL, then remove the line.

- [ ] **Step 4: Commit**

```powershell
git add internal/mcp/server_test.go internal/engine/nolisten_test.go
git commit -m "tests: no tool forwards ports, no listener in connector code (AC-22)"
```

---

### Task 9: Verify

- [ ] **Step 1: Everything on Windows** (AC-1)

Run: `go build ./... && go vet ./... && go test ./... -count=1`
Expected: every package `ok`.

- [ ] **Step 2: Other platforms compile**

Run: `$env:GOOS='linux'; go vet ./...; $env:GOOS='darwin'; go build ./...; Remove-Item Env:GOOS`
Expected: no output.

- [ ] **Step 3: Race detector** (spec §7)

Run: `go test -race ./internal/engine/ ./internal/sshexec/...`
Expected: PASS. Needs a C compiler on Windows (`gcc` on PATH); if there is none, say so in the hand-off instead of skipping silently. The chain code (`chainConn`, `sshtest` counters) is where a race would show.

- [ ] **Step 4: AC table check**

Run: `$found = Get-ChildItem internal -Recurse -Filter *_test.go | Select-String -Pattern 'AC-\d+[a-c]?' -AllMatches | ForEach-Object { $_.Matches.Value } | Sort-Object -Unique; 'AC-19','AC-20','AC-21','AC-22','AC-23','AC-23a','AC-23b','AC-23c' | Where-Object { $_ -notin $found }`
Expected: no output (each AC in the table is tagged in at least one test, `sshtest` included).

- [ ] **Step 5: Hand-off**

Report: commits on `feat/ssh-tunnels`, test results, whether the race detector ran, whether the form was checked by hand (Task 7 Step 6), and that plans 3–4 must give `WinRMEndpoint`/`DBEndpoint` a `Via` and build their connections with `dialerFor` (re-running AC-23c with ports 5986 / the engine default).
