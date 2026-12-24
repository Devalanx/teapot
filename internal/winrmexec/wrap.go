package winrmexec

import (
	"encoding/base64"
	"strings"
)

// The remote command: PowerShell reading one line of script from its input
// stream, so neither the script nor stdin shows in the process list (spec §5).
// -OutputFormat Text keeps errors as text (no CLIXML); -NonInteractive makes a
// prompt fail instead of hanging.
const psExe = "powershell.exe"

var psArgs = []string{"-NoProfile", "-NonInteractive", "-InputFormat", "Text", "-OutputFormat", "Text", "-Command", "-"}

var psCommand = psExe + " " + strings.Join(psArgs, " ")

// Limits on what one call sends (the line is base64, about 4/3 larger).
const (
	MaxScript = 64 << 10
	MaxStdin  = 128 << 10
)

// wrap builds the single line PowerShell reads. The script and the agent's
// stdin travel base64-encoded: stdin is only ever the string $TeapotStdin and
// never parsed as code (AC-46a). The script is dot-sourced from a script block
// (exit and variables work as at top level). Exit code: the script's exit, else a
// non-zero $LASTEXITCODE, else 1 if it threw or its last statement failed, else 0.
func wrap(script, stdin string) []byte {
	dec := func(s string) string {
		return "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.StdEncoding.EncodeToString([]byte(s)) + "'))"
	}
	return []byte("$ProgressPreference='SilentlyContinue';try{[Console]::OutputEncoding=[Text.Encoding]::UTF8}catch{};" +
		"$global:teapotOK=$true;$TeapotStdin=" + dec(stdin) + ";" +
		"try{. ([ScriptBlock]::Create(" + dec(script+"\n;$global:teapotOK=$?") + "))}catch{[Console]::Error.WriteLine($_);exit 1};" +
		"if($LASTEXITCODE){exit $LASTEXITCODE};if(-not $global:teapotOK){exit 1};exit 0\r\n")
}
