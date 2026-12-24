// Package sigv4 signs an HTTP request with AWS Signature Version 4 (header form).
// It is pure: the caller passes the time and the credentials and gets the
// headers to add. Covers AWS APIs and S3-compatible storage.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Credentials are the AWS keys (from the vault). SessionToken is optional.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// Request is what gets signed. Headers are the request's own headers (any case);
// Host comes from URL.
type Request struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    string
}

// Sign returns the headers to add: Authorization, X-Amz-Date, and when they apply
// X-Amz-Security-Token and X-Amz-Content-Sha256 (always for s3). Signed headers are
// host and every x-amz-* header (the request's own and the added ones).
func Sign(r Request, c Credentials, region, service string, now time.Time) (map[string]string, error) {
	if c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return nil, errors.New("sigv4: access key id and secret access key are required")
	}
	if region == "" || service == "" {
		return nil, errors.New("sigv4: region and service are required")
	}
	u, err := url.Parse(r.URL)
	if err != nil {
		return nil, err
	}
	amzDate := now.UTC().Format("20060102T150405Z")
	day := amzDate[:8]
	payload := hexSHA(r.Body)
	add := map[string]string{"X-Amz-Date": amzDate}
	if c.SessionToken != "" {
		add["X-Amz-Security-Token"] = c.SessionToken
	}
	if service == "s3" {
		add["X-Amz-Content-Sha256"] = payload
	}

	hdr := map[string]string{"host": u.Host}
	for k, v := range r.Headers {
		if lk := strings.ToLower(k); strings.HasPrefix(lk, "x-amz-") {
			hdr[lk] = v
		}
	}
	for k, v := range add {
		hdr[strings.ToLower(k)] = v
	}
	names := make([]string, 0, len(hdr))
	for k := range hdr {
		names = append(names, k)
	}
	sort.Strings(names)
	var ch strings.Builder
	for _, k := range names {
		ch.WriteString(k + ":" + strings.Join(strings.Fields(hdr[k]), " ") + "\n")
	}
	signed := strings.Join(names, ";")

	canon := strings.Join([]string{strings.ToUpper(r.Method), canonicalURI(u, service), canonicalQuery(u), ch.String(), signed, payload}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hexSHA(canon)
	k := hmacSHA([]byte("AWS4"+c.SecretAccessKey), day)
	k = hmacSHA(k, region)
	k = hmacSHA(k, service)
	k = hmacSHA(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA(k, toSign))
	add["Authorization"] = "AWS4-HMAC-SHA256 Credential=" + c.AccessKeyID + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + sig
	return add, nil
}

// canonicalURI: S3 signs the path as sent; every other service encodes each
// segment once more (AWS "double encoding").
func canonicalURI(u *url.URL, service string) string {
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	if service == "s3" {
		return p
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = awsEscape(s)
	}
	return strings.Join(segs, "/")
}

func canonicalQuery(u *url.URL) string {
	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), q[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, awsEscape(k)+"="+awsEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

// awsEscape is RFC 3986 encoding: only A-Z a-z 0-9 - _ . ~ stay as they are.
func awsEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
	}
	return b.String()
}

func hexSHA(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func hmacSHA(key []byte, s string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return m.Sum(nil)
}
