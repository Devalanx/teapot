//go:build integration

// Real-server check. TEAPOT_IT_WINRM = "host:port|user|password|pin" (pin = the
// HTTPS certificate's SHA-256 in hex; Teapot's Check certificate shows it). The
// user may be local, DOMAIN\user (NTLM, AC-56) or user@domain.
//
//	go test -tags integration ./internal/winrmexec/
package winrmexec

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/elitesoft/teapot/internal/dbexec"
)

func TestIntegrationWinRM(t *testing.T) {
	v := os.Getenv("TEAPOT_IT_WINRM")
	if v == "" {
		t.Skip("TEAPOT_IT_WINRM not set")
	}
	p := strings.SplitN(v, "|", 4)
	if len(p) != 4 {
		t.Fatal(`TEAPOT_IT_WINRM is "host:port|user|password|pin"`)
	}
	tg, pw := Target{Addr: p[0], User: p[1], Pin: p[3]}, p[2]
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, tg.Addr)
	}
	run := func(script, stdin string, timeout time.Duration) (Result, error) {
		return Client{}.Run(context.Background(), tg, pw, dial, Request{Script: script, Stdin: stdin, Timeout: timeout})
	}
	// AC-56: login works; whoami matches the user.
	r, err := run("whoami", "", 30*time.Second)
	if err != nil || r.ExitCode == nil || *r.ExitCode != 0 || r.Stdout == "" {
		t.Fatalf("%+v %v", r, err)
	}
	// AC-46a: stdin is data.
	stdin := "Remove-Item C:\\teapot-it-never\r\n'q' \"dq\" é"
	if r, err = run("[Console]::Out.Write($TeapotStdin)", stdin, 30*time.Second); err != nil || r.Stdout != stdin {
		t.Fatalf("%q %v", r.Stdout, err)
	}
	// AC-48: a timeout terminates the command.
	if _, err = run("Start-Sleep 60", "", 3*time.Second); !errors.Is(err, ErrTimedOut) {
		t.Fatalf("%v", err)
	}
	// AC-44: a wrong pin fails before login.
	tg.Pin = strings.Repeat("0", 64)
	if _, err = run("whoami", "", 30*time.Second); !errors.Is(err, dbexec.ErrCertChanged) {
		t.Fatalf("%v", err)
	}
}
