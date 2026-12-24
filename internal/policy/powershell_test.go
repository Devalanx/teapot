package policy

import (
	"errors"
	"strings"
	"testing"
	"unicode"
)

// AC-43
func TestClassifyPowerShell(t *testing.T) {
	cases := []struct {
		s    string
		want Effect
	}{
		{"Get-Service", Read},
		{`Test-Path C:\x`, Read},
		{"Get-Process | Sort-Object CPU | Select-Object -First 5", Read},
		{"get-process | where-object Name -eq 'svchost' | format-table -AutoSize", Read},
		{"Get-ChildItem 'C:\\Program Files' | Measure-Object", Read},
		{`Get-Item "C:\$env:USERNAME"`, Read},
		{"Get-Service \u2013Name Spooler", Read}, // en dash
		{"Get-Process; Stop-Process -Id 1", Write},
		{"Remove-Item C:\\x", Delete},
		{"rm C:\\x", Delete},
		{"del C:\\x", Delete},
		{"RD C:\\x", Delete},
		{"Uninstall-WindowsFeature Web-Server", Delete},
		{"Format-Volume -DriveLetter D", Delete},
		{"iex 'Remove-Item C:\\x'", Delete},
		{"[IO.File]::Delete('C:\\x')", Delete},
		{"Get-Item 'unterminated", Delete},
		{`Get-Item "unterminated`, Delete},
		{"Get-Process & calc", Write},
		{"Get-Process > out.txt", Write},
		{"Get-Process >> out.txt", Write},
		{"Get-Item $(Stop-Service Spooler)", Write},
		{`Get-Item "$(Stop-Service Spooler)"`, Write},
		{"Get-Item `n", Write},
		{"Get-Item (Stop-Service Spooler)", Write},
		{"Get-Process | Where-Object { Stop-Computer -Force }", Write},
		{"Get-Service\nStop-Service Spooler", Write},
		{"Get-Item 'a\nb'", Write},
		{"Get-Service # comment", Write},
		{"Invoke-Expression 'Get-Date'", Write},
		{"iex 'Get-Date'", Write},
		{"ls", Write},
		{"gps", Write},
		{"Get-Process |", Write},
		{"Get-Process || Get-Date", Write},
		{"Get-WindowsUpdate -Install", Write},
		{"Get-WindowsUpdate -inst", Write},
		{"Test-ComputerSecureChannel -Repair", Write},
		{`.\Get-Evil.ps1`, Write},
		{"Microsoft.PowerShell.Management\\Get-Item x", Write},
		{"Format-Table", Read},
		{"Stop-Service Spooler", Write},
		{"$x = Get-Date", Write},
	}
	for _, c := range cases {
		got, err := ClassifyPowerShell(c.s, nil)
		if err != nil || got != c.want {
			t.Errorf("%q: got %v %v, want %v", c.s, got, err, c.want)
		}
	}
	// Extra read cmdlets from the env.
	if got, _ := ClassifyPowerShell("Show-Report -Name x", []string{"Show-Report"}); got != Read {
		t.Errorf("extra read: %v", got)
	}
	if got, _ := ClassifyPowerShell("Show-Report -Name x", nil); got != Write {
		t.Errorf("not extra: %v", got)
	}
	for _, s := range []string{"", "  \t "} {
		if _, err := ClassifyPowerShell(s, nil); !errors.Is(err, ErrEmptyScript) {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// AC-47
func TestTouchesWinCredentials(t *testing.T) {
	for _, s := range []string{
		`reg save HKLM\SAM C:\sam.hiv`, `Get-Item HKLM:\SECURITY`, `Copy-Item C:\Windows\System32\config\SYSTEM x`,
		`Get-Item C:\Windows\NTDS\ntds.dit`, `ntdsutil "ac i ntds" ifm`, `Get-Content C:\Users\a\.ssh\id_rsa`,
		`$s | ConvertFrom-SecureString`, `Get-Credential`, `cmdkey /list`, `Get-Content C:\Windows\Panther\unattend.xml`,
		`vaultcmd /listcreds:"Windows Credentials"`, `Invoke-Mimikatz`, `rundll32 comsvcs.dll MiniDump`,
		`Get-Process lsass`, `Export-PfxCertificate -Cert x`, `Get-Content C:\x\db.kdbx`, `Get-Content .env`,
		// wildcards can name any credential file
		`Get-Content C:\Windows\Panther\unattend.*`, `gc C:\Windows\Panther\Unattend.x?l`,
		`Get-ChildItem C:\Users\*\.s*\id_*`, `Select-String -Path C:\inetpub\*\w*.config -Pattern pass`,
		`Copy-Item C:\x\[a-z]*.xml D:\`,
		// more credential stores
		`Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'`, `Get-LapsADPassword -Identity pc1`,
		`Get-ADComputer pc1 -Properties ms-Mcs-AdmPwd`, `Get-BitLockerVolume`, `(Get-BitLockerVolume C:).KeyProtector`,
		`Get-Content $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`,
		`Get-Content C:\inetpub\wwwroot\web.config`, `Select-String -Path \\dc\SYSVOL\x\Groups.xml -Pattern cpassword`,
		`Get-ChildItem $env:APPDATA\Microsoft\Protect`, `Get-ChildItem $env:LOCALAPPDATA\Microsoft\Vault`,
		`Get-ChildItem $env:APPDATA\Microsoft\Credentials`,
	} {
		if !TouchesWinCredentials(s) {
			t.Errorf("should touch credentials: %q", s)
		}
	}
	for _, s := range []string{"Get-Service", "Get-Process | Sort-Object CPU", "Test-Path C:\\temp", "Get-Content C:\\logs\\app.log"} {
		if TouchesWinCredentials(s) {
			t.Errorf("false positive: %q", s)
		}
	}
}

// AC-43: never panics; a Read has no newline, no Delete word, and starts with a
// read command. Checked without the classifier's own parser, so a parser bug
// can't hide itself.
func FuzzClassifyPowerShell(f *testing.F) {
	for _, s := range []string{"Get-Service", "Get-Item 'a'", "rm x", "Get-Item \"$(x)\"", "a|b", "'", "Get-X -Inst", "Get-Item 'a''b'"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		eff, err := ClassifyPowerShell(s, nil)
		if err != nil || eff != Read {
			return
		}
		n := strings.ToLower(psNorm.Replace(s))
		if strings.ContainsAny(n, "\n\r") {
			t.Fatalf("read with a newline: %q", s)
		}
		for _, w := range psWord.FindAllString(n, -1) {
			if psDeleteWord(strings.TrimLeft(w, "-")) {
				t.Fatalf("read with a delete word: %q", s)
			}
		}
		// The first command ends at a space or a pipe ("Get-0|Get-0" is two commands).
		if f := strings.FieldsFunc(n, func(r rune) bool { return r == '|' || unicode.IsSpace(r) }); len(f) == 0 || !psReadCmd(f[0], DefaultPSReadOnly) {
			t.Fatalf("read not starting with a read command: %q", s)
		}
	})
}

// PSWindowsUpdate's Get- cmdlets install, hide and schedule: writes.
func TestPSWindowsUpdateIsWrite(t *testing.T) {
	for _, s := range []string{"Get-WindowsUpdate", "Get-WindowsUpdate -Hide -KBArticleID KB1", "Get-WUInstall -AcceptAll",
		"Get-WUList", "Get-WindowsUpdate -ScheduleJob 2030-01-01", "Get-WindowsUpdateLog -LogPath C:\\x.log", "Get-WindowsUpdateLog -L:C:\\x.log"} {
		if got, _ := ClassifyPowerShell(s, nil); got != Write {
			t.Errorf("%q: %v", s, got)
		}
	}
	if got, _ := ClassifyPowerShell("Get-WindowsUpdateLog -ETLPath C:\\x", nil); got != Read {
		t.Errorf("no -LogPath: %v", got)
	}
}
