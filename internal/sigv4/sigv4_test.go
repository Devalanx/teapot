package sigv4

import (
	"strings"
	"testing"
	"time"
)

// AC-31: the AWS SigV4 test suite's get-vanilla vector.
func TestGetVanilla(t *testing.T) {
	now := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	h, err := Sign(Request{Method: "GET", URL: "https://example.amazonaws.com/"},
		Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}, "us-east-1", "service", now)
	if err != nil {
		t.Fatal(err)
	}
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if h["Authorization"] != want || h["X-Amz-Date"] != "20150830T123600Z" {
		t.Fatalf("got %q", h["Authorization"])
	}
	if strings.Contains(h["Authorization"], "wJalr") {
		t.Fatal("secret key in the header")
	}
}

// AC-31a: S3 signs the payload hash; a session token is sent and signed.
func TestS3AndSessionToken(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	c := Credentials{AccessKeyID: "AKID", SecretAccessKey: "SECRET", SessionToken: "TOKEN"}
	h, err := Sign(Request{Method: "PUT", URL: "https://bucket.s3.amazonaws.com/a%20b.txt", Body: "hi"}, c, "eu-west-1", "s3", now)
	if err != nil {
		t.Fatal(err)
	}
	if h["X-Amz-Content-Sha256"] != "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4" {
		t.Fatalf("payload hash %q", h["X-Amz-Content-Sha256"])
	}
	if h["X-Amz-Security-Token"] != "TOKEN" ||
		!strings.Contains(h["Authorization"], "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token,") {
		t.Fatalf("%v", h)
	}
	h2, _ := Sign(Request{Method: "PUT", URL: "https://bucket.s3.amazonaws.com/a%20b.txt", Body: "ho"}, c, "eu-west-1", "s3", now)
	if h2["Authorization"] == h["Authorization"] {
		t.Fatal("the signature must cover the body")
	}
	if _, err := Sign(Request{Method: "GET", URL: "https://x/"}, Credentials{AccessKeyID: "A"}, "r", "s", now); err == nil {
		t.Fatal("a missing secret key must be refused")
	}
}
