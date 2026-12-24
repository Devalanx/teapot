//go:build linux

package hardened

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/engine"
	"github.com/elitesoft/teapot/internal/httpexec"
	"github.com/elitesoft/teapot/internal/mcp"
	"github.com/elitesoft/teapot/internal/redact"
	"github.com/elitesoft/teapot/internal/store"
	"github.com/elitesoft/teapot/internal/vault"
)

func TestConfig(t *testing.T) {
	c := Config{Socket: DefaultSocket, AllowedUID: 1000, DaemonUID: 990, Console: DefaultConsole}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.EventsSocket() != "/run/teapot/events.sock" || c.ConsoleURL() != "http://127.0.0.1:418/" {
		t.Fatalf("derived paths: %s %s", c.EventsSocket(), c.ConsoleURL())
	}
	p := filepath.Join(t.TempDir(), "hardened.json")
	if err := os.WriteFile(p, c.Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil || got != c {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	var raw map[string]any
	_ = json.Unmarshal(c.Marshal(), &raw)
	for _, k := range []string{"socket", "allowed_uid", "console"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("config file lacks %q", k)
		}
	}
	for _, bad := range []Config{
		{Socket: "rel.sock", AllowedUID: 1000, Console: DefaultConsole},
		{Socket: DefaultSocket, AllowedUID: 1000, Console: "0.0.0.0:418"},
		{Socket: DefaultSocket, AllowedUID: 1000, Console: "example.com:418"},
		{Socket: DefaultSocket, AllowedUID: 0, Console: DefaultConsole},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestUnit(t *testing.T) {
	u := Unit()
	for _, want := range []string{
		"User=teapot\n", "Group=teapot\n", "ExecStart=/usr/local/lib/teapot/teapot daemon\n",
		"RuntimeDirectory=teapot\n", "ReadWritePaths=/var/lib/teapot\n", "Environment=TEAPOT_DIR=/var/lib/teapot\n",
		"NoNewPrivileges=yes\n", "ProtectSystem=strict\n", "ProtectHome=yes\n", "PrivateTmp=yes\n",
		"AmbientCapabilities=CAP_NET_BIND_SERVICE\n", "WantedBy=multi-user.target\n",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q", want)
		}
	}
	if strings.Contains(u, "ProtectHome=read-only") {
		t.Error("ProtectHome=read-only")
	}
}

func TestListenerUID(t *testing.T) {
	table := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:01A2 00000000:0000 0A 00000000:00000000 00:00000000 00000000   990        0 1234 1 0
   1: 0100007F:1F90 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 5678 1 0
`
	if uid, ok := listenerUID(table, 418); !ok || uid != 990 {
		t.Fatalf("418: %d %v", uid, ok)
	}
	if _, ok := listenerUID(table, 8080); ok { // established, not listening
		t.Fatal("8080 is not a listener")
	}
}

func TestAllowed(t *testing.T) {
	if !Allowed(1000, 1000) || !Allowed(0, 1000) || Allowed(1001, 1000) {
		t.Fatal("Allowed")
	}
}

func sockPath(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "tp") // short: unix socket paths are limited to ~108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, name)
}

func TestPeerCredAllow(t *testing.T) {
	path := sockPath(t, "a.sock")
	ln, err := Listen(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o666 {
		t.Fatalf("socket mode %v", fi.Mode().Perm())
	}
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = c.Write([]byte("hi"))
			c.Close()
		}
	}()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b, _ := io.ReadAll(c)
	if string(b) != "hi" {
		t.Fatalf("allowed peer got %q", b)
	}
}

func TestPeerCredDeny(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root is always allowed")
	}
	path := sockPath(t, "d.sock")
	ln, err := Listen(path, uint32(os.Getuid())+12345) // someone else
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("denied peer: read %d, %v (want EOF: the daemon hung up)", n, err)
	}
	ln.Close()
	select {
	case <-accepted:
		t.Fatal("a denied peer was handed to the server")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestProxyRoundTripsBytes(t *testing.T) {
	path := sockPath(t, "e.sock")
	ln, err := Listen(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { // echo until the proxy half-closes, then hang up
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = io.Copy(c, c)
		c.Close()
	}()
	in := "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"}\n\x00\xffnot json either\n"
	var out bytes.Buffer
	if err := Proxy(context.Background(), strings.NewReader(in), &out, path); err != nil {
		t.Fatal(err)
	}
	if out.String() != in {
		t.Fatalf("proxy changed the bytes: %q", out.String())
	}
	if err := Proxy(context.Background(), strings.NewReader(""), io.Discard, sockPath(t, "none.sock")); err == nil || !strings.Contains(err.Error(), "daemon isn't running") {
		t.Fatalf("no daemon: %v", err)
	}
}

func TestProxyMCP(t *testing.T) {
	red := redact.New()
	v, err := vault.Open(&vault.MemPersister{}, "pw", red)
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.New(engine.Config{Store: store.NewMemory(), Vault: v, Redactor: red, Executor: httpexec.New()})
	path := sockPath(t, "m.sock")
	ln, err := Listen(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ServeMCP(ctx, ln, mcp.NewServer(eng)) }()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- Proxy(ctx, inR, outW, path); outW.Close() }()
	rd := bufio.NewReader(outR)
	send := func(s string) {
		if _, err := io.WriteString(inW, s+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	recv := func() string {
		line, err := rd.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return line
	}
	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	if r := recv(); !strings.Contains(r, `"name":"teapot"`) || !strings.Contains(r, `"id":1`) {
		t.Fatalf("initialize: %s", r)
	}
	send(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if r := recv(); !strings.Contains(r, `"list_services"`) || !strings.Contains(r, `"id":2`) {
		t.Fatalf("tools/list: %s", r)
	}
	inW.Close() // the agent hangs up: the proxy ends
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("proxy didn't end after stdin closed")
	}
}

func TestEvents(t *testing.T) {
	path := sockPath(t, "ev.sock")
	ln, err := Listen(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hub := NewHub()
	go func() { _ = hub.Serve(ctx, ln) }()
	got := make(chan Event, 1)
	go WatchEvents(ctx, path, 10*time.Millisecond, func(ev Event) {
		select {
		case got <- ev:
		default:
		}
	})
	want := Event{Kind: "approval", Service: "web", Env: "prod", Detail: "rm -rf /tmp/x"}
	deadline := time.After(5 * time.Second)
	for {
		hub.Publish(want) // until the watcher has subscribed
		select {
		case ev := <-got:
			if ev != want {
				t.Fatalf("got %+v", ev)
			}
			return
		case <-deadline:
			t.Fatal("no event")
		case <-time.After(20 * time.Millisecond):
		}
	}
}
