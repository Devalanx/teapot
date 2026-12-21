package policy

import (
	"strings"
	"testing"
)

func TestDecideMatrix(t *testing.T) {
	cases := []struct {
		a    Access
		e    Effect
		want Decision
	}{
		{Open, Read, Allow},
		{Open, Write, Allow},
		{Open, Delete, AskHuman}, // never silently delete
		{Guarded, Read, Allow},
		{Guarded, Write, AskHuman},
		{Guarded, Delete, AskHuman},
		{Ask, Read, AskHuman},
		{Ask, Write, AskHuman},
		{Ask, Delete, AskHuman},
		{Locked, Read, Deny},
		{Locked, Write, Deny},
		{Locked, Delete, Deny},
	}
	for _, c := range cases {
		if got := Decide(c.a, c.e); got != c.want {
			t.Errorf("Decide(%s,%d) = %s, want %s", c.a, c.e, got, c.want)
		}
	}
}

func TestDecideUnknownAccessFailsSafe(t *testing.T) {
	if got := Decide(Access(99), Read); got != AskHuman {
		t.Fatalf("unknown access must fail safe to ask, got %s", got)
	}
}

func TestEffectForMethod(t *testing.T) {
	reads := []string{"GET", "head", " options ", "TRACE"}
	for _, m := range reads {
		if EffectForMethod(m) != Read {
			t.Errorf("%q should be Read", m)
		}
	}
	if EffectForMethod("DELETE") != Delete {
		t.Error("DELETE should be Delete")
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "", "weird"} {
		if EffectForMethod(m) != Write {
			t.Errorf("%q should be Write (safe default)", m)
		}
	}
}

func TestParseAccess(t *testing.T) {
	for s, want := range map[string]Access{"open": Open, "GUARDED": Guarded, " ask ": Ask, "locked": Locked} {
		got, ok := ParseAccess(s)
		if !ok || got != want {
			t.Errorf("ParseAccess(%q) = %s,%v want %s,true", s, got, ok, want)
		}
	}
	if got, ok := ParseAccess("bogus"); ok || got != Locked {
		t.Errorf("unknown must be Locked,false — got %s,%v", got, ok)
	}
}

func TestAccessStringRoundTrip(t *testing.T) {
	for _, a := range []Access{Open, Guarded, Ask, Locked} {
		got, ok := ParseAccess(a.String())
		if !ok || got != a {
			t.Errorf("round-trip failed for %s", a)
		}
	}
}

func TestClassifyCommand(t *testing.T) {
	cases := map[string]Effect{
		"ls -la /var/log":         Read,
		"systemctl status nginx":  Read,
		"systemctl restart nginx": Write,
		"ls; rm -rf /":            Write,
		"cat x | sh":              Write,
		"cat $(whoami)":           Write,
		"cat x > /etc/passwd":     Write,
		"ls\nrm -rf /":            Write,
		"lsblk":                   Write, // word match, not string prefix
		"rm -rf /tmp/x":           Write,
		"":                        Write,
	}
	for cmd, want := range cases {
		if got := ClassifyCommand(cmd, nil); got != want {
			t.Errorf("%q: got %v want %v", cmd, got, want)
		}
	}
	if ClassifyCommand("deploy status", []string{"deploy status"}) != Read {
		t.Error("custom read-only list not honored")
	}
}

// FuzzClassifyCommand: a Read is never a line with shell metacharacters, and its
// first word is always on the read-only list.
func FuzzClassifyCommand(f *testing.F) {
	for _, s := range []string{"ls -la", "cat x | sh", "systemctl status a", "ls\x00;rm", "ls rm"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, cmd string) {
		if ClassifyCommand(cmd, nil) != Read {
			return
		}
		if strings.ContainsAny(cmd, shellMeta) {
			t.Fatalf("read with metachar: %q", cmd)
		}
		first := strings.Fields(cmd)[0]
		ok := false
		for _, ro := range DefaultReadOnly {
			if strings.Fields(ro)[0] == first {
				ok = true
			}
		}
		if !ok {
			t.Fatalf("read with unlisted command: %q", cmd)
		}
	})
}

func TestFullAllowsEverything(t *testing.T) {
	for _, e := range []Effect{Read, Write, Delete} {
		if Decide(Full, e) != Allow {
			t.Fatalf("full must allow %v", e)
		}
	}
	if a, ok := ParseAccess("full"); !ok || a != Full || a.String() != "full" {
		t.Fatal("full must parse and print")
	}
}

func TestTouchesCredentials(t *testing.T) {
	for _, c := range []string{
		"cat ~/.ssh/id_ed25519", "base64 /home/u/.ssh/id_rsa", "tail -c +40 /root/.ssh/id_ecdsa",
		"cat /etc/shadow", "cat ~/.aws/credentials", "cat .env", "cat app/.env.production",
		"cat /etc/ssl/private/site.key", "grep -r BEGIN /home", "grep -rn token .", "cat ~/.s*/id*",
		"cat ~/.pgpass", "kubectl get secrets",
	} {
		if !TouchesCredentials(c) {
			t.Errorf("%q should count as a credential read", c)
		}
	}
	for _, c := range []string{"uptime", "df -h", "cat /var/log/nginx/error.log", "ls -la /srv/app", "grep error app.log", "tail -n 50 /var/log/syslog", "systemctl status nginx"} {
		if TouchesCredentials(c) {
			t.Errorf("%q is not a credential read", c)
		}
	}
}
