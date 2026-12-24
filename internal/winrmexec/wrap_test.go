package winrmexec

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// localPS runs the wrapper line through this machine's Windows PowerShell with
// the same arguments Teapot sends over WinRM.
func localPS(t *testing.T) func(script, stdin string) (string, string, int) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("needs Windows PowerShell")
	}
	exe, err := exec.LookPath(psExe)
	if err != nil {
		t.Skip("powershell.exe not found")
	}
	return func(script, stdin string) (string, string, int) {
		cmd := exec.Command(exe, psArgs...)
		cmd.Stdin = bytes.NewReader(wrap(script, stdin))
		var o, e bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &e
		err := cmd.Run()
		var ee *exec.ExitError
		code := 0
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return o.String(), e.String(), code
	}
}

// AC-46a: stdin is data. Text that would delete a file doesn't run, and
// $TeapotStdin is the exact text (CRLF, quotes, $(...), non-ASCII).
func TestWrapperStdinIsData(t *testing.T) {
	run := localPS(t)
	keep := filepath.Join(t.TempDir(), "keep.txt")
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdin := "Remove-Item '" + keep + "'\r\nline2 'q' \"dq\" é $(whoami) `n"
	out, _, code := run("[Console]::Out.Write($TeapotStdin)", stdin)
	if out != stdin || code != 0 {
		t.Fatalf("exit %d, $TeapotStdin = %q", code, out)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("stdin ran as code: the file is gone")
	}
	big := strings.Repeat("x", MaxStdin)
	if out, _, _ := run("[Console]::Out.Write($TeapotStdin.Length)", big); out != "131072" {
		t.Fatalf("128 KiB stdin: %q", out)
	}
}

// Exit codes follow the script (decision 5).
func TestWrapperExitCodes(t *testing.T) {
	run := localPS(t)
	for _, c := range []struct {
		script, out string
		code        int
	}{
		{`"ok"`, "ok", 0},
		{"exit 3", "", 3},
		{`throw "boom"`, "", 1},
		{`Get-Item C:\definitely-not-here-teapot`, "", 1},
		{"cmd /c exit 7", "", 7},
		{"$x = 1\nif ($x) {\n  'multi'\n}", "multi", 0},
		{`Get-Item C:\definitely-not-here-teapot; "after"`, "after", 0},
	} {
		out, _, code := run(c.script, "")
		if code != c.code || strings.TrimSpace(out) != c.out {
			t.Errorf("%q: exit %d out %q, want %d %q", c.script, code, out, c.code, c.out)
		}
	}
}

// The line carries stdin and script as base64 only: their text never appears.
func TestWrapLineHidesText(t *testing.T) {
	line := string(wrap("Get-Date", "Remove-Item C:\\x"))
	if strings.Contains(line, "Remove-Item") || strings.Contains(line, "Get-Date") || !strings.HasSuffix(line, "\r\n") ||
		strings.Count(line, "\n") != 1 {
		t.Fatalf("%q", line)
	}
}
