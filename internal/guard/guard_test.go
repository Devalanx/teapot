package guard

import "testing"

func TestHostAllowed(t *testing.T) {
	cases := []struct {
		url   string
		allow []string
		host  string
		ok    bool
	}{
		{"https://api.acme.com/v1/x", []string{"api.acme.com"}, "api.acme.com", true},
		{"https://api.acme.com:5115/v1", []string{"api.acme.com"}, "api.acme.com", true}, // port ignored
		{"https://API.Acme.com/v1", []string{"api.acme.com"}, "api.acme.com", true},      // case-insensitive
		{"https://evil.com/v1", []string{"api.acme.com"}, "evil.com", false},
		{"https://api.acme.com.evil.com/v1", []string{"api.acme.com"}, "api.acme.com.evil.com", false}, // no suffix tricks
		{"https://anything.com/x", nil, "anything.com", true},                                          // empty allowlist = unrestricted
		{"https://anything.com/x", []string{}, "anything.com", true},
		{"://bad", []string{"x"}, "", false}, // malformed
		{"notaurl", []string{"x"}, "", false},
		{"https:///nohost", []string{"x"}, "", false},
	}
	for _, c := range cases {
		host, ok := HostAllowed(c.url, c.allow)
		if host != c.host || ok != c.ok {
			t.Errorf("HostAllowed(%q,%v) = %q,%v want %q,%v", c.url, c.allow, host, ok, c.host, c.ok)
		}
	}
}
