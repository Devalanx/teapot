package redact

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestMaskReplacesRegisteredSecret(t *testing.T) {
	r := New()
	r.Add("s3cr3t-token")
	got := r.Mask(`{"authorization":"Bearer s3cr3t-token","ok":true}`)
	if strings.Contains(got, "s3cr3t-token") {
		t.Fatalf("secret leaked: %s", got)
	}
	if !strings.Contains(got, Mask) {
		t.Fatalf("expected mask, got: %s", got)
	}
}

func TestMaskMultipleAndRepeated(t *testing.T) {
	r := New()
	r.Add("AAA")
	r.Add("BBB")
	got := r.Mask("x AAA y BBB z AAA")
	if got != "x "+Mask+" y "+Mask+" z "+Mask {
		t.Fatalf("unexpected: %s", got)
	}
}

func TestLongestFirstNoFragmentLeak(t *testing.T) {
	// "tok" is a substring of "tok-secret-123". Masking must not leave a fragment
	// of the longer secret behind by masking the shorter one first.
	r := New()
	r.Add("tok")
	r.Add("tok-secret-123")
	got := r.Mask("value=tok-secret-123")
	if strings.Contains(got, "secret") {
		t.Fatalf("fragment of longer secret leaked: %s", got)
	}
	if got != "value="+Mask {
		t.Fatalf("unexpected: %s", got)
	}
}

func TestEmptyIgnoredAndDedup(t *testing.T) {
	r := New()
	r.Add("")
	if r.Len() != 0 {
		t.Fatal("empty value should be ignored")
	}
	r.Add("dup")
	r.Add("dup")
	if r.Len() != 1 {
		t.Fatalf("duplicate not collapsed: len=%d", r.Len())
	}
}

func TestMaskBytesDoesNotMutateInput(t *testing.T) {
	r := New()
	r.Add("zzz")
	in := []byte("a zzz b")
	out := r.MaskBytes(in)
	if string(in) != "a zzz b" {
		t.Fatal("input mutated")
	}
	if strings.Contains(string(out), "zzz") {
		t.Fatalf("not masked: %s", out)
	}
}

func TestConcurrentAddAndMask(t *testing.T) {
	r := New()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		go func(n int) { defer wg.Done(); r.Add(strings.Repeat("s", n%7+1)) }(i)
		go func() { defer wg.Done(); _ = r.Mask("sssss payload") }()
	}
	wg.Wait()
}

func TestEncodedFormsMasked(t *testing.T) {
	r := New()
	sec := "s3cr3t/+value"
	r.Add(sec)
	b64 := base64.StdEncoding.EncodeToString([]byte(sec + "\n")) // `echo $S | base64`
	for _, in := range []string{
		base64.StdEncoding.EncodeToString([]byte(sec)),
		hex.EncodeToString([]byte(sec)),
		url.QueryEscape(sec),
		b64,
	} {
		if got := r.Mask("x " + in + " y"); strings.Contains(got, in) {
			t.Fatalf("encoded form leaked: %q -> %q", in, got)
		}
	}
}

// FuzzNoLeak: whatever surrounds a registered secret, the text Mask leaves outside
// its masks must not contain the secret. (Letters of the mask itself don't count:
// a secret "A" is "in" "[REDACTED]" without leaking anything.)
func FuzzNoLeak(f *testing.F) {
	f.Add("s3cr3t-token", "Bearer ", "\n")
	f.Add("ab", "a", "b")
	f.Add("D]x", "[REDACTE", "")
	f.Fuzz(func(t *testing.T, secret, pre, post string) {
		if secret == "" {
			return
		}
		r := New()
		r.Add(secret)
		if strings.Contains(secret, "\x00") {
			return
		}
		got := strings.ReplaceAll(r.Mask(pre+secret+post), Mask, "\x00")
		if strings.Contains(got, secret) {
			t.Fatalf("leak: secret=%q in=%q out=%q", secret, pre+secret+post, got)
		}
	})
}

// base64 output wraps at 76 columns; a long secret split by the wrap must still be masked.
func TestMaskWrappedBase64(t *testing.T) {
	r := New()
	secret := "-----BEGIN KEY----- this is a long private value that spans lines 0123456789"
	r.Add(secret)
	enc := base64.StdEncoding.EncodeToString([]byte(secret))
	var wrapped strings.Builder
	for i := 0; i < len(enc); i += 76 {
		end := i + 76
		if end > len(enc) {
			end = len(enc)
		}
		wrapped.WriteString(enc[i:end] + "\n")
	}
	out := r.Mask(wrapped.String())
	if strings.Contains(out, enc[:20]) || !strings.Contains(out, Mask) {
		t.Fatalf("wrapped base64 not masked: %q", out)
	}
}
