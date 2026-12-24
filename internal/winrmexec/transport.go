package winrmexec

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Azure/go-ntlmssp"
	"github.com/masterzen/winrm"
	"github.com/masterzen/winrm/soap"

	"github.com/elitesoft/teapot/internal/dbexec"
)

// transport is Teapot's winrm.Transporter: no proxy, every connection through the
// caller's pinned dialer, the pinned certificate checked in the TLS handshake
// (before any login header is sent), HTTP/1.1 only (NTLM authenticates a
// connection), NTLM through go-ntlmssp (never Basic) or Basic when asked.
type transport struct {
	url, user, pw string
	hc            *http.Client
	idle          func()

	mu      sync.Mutex
	ctx     context.Context
	lastErr error
}

func newTransport(t Target, pw string, dial DialFunc) (*transport, func() error, error) {
	host, port, err := net.SplitHostPort(t.Addr)
	if err != nil {
		return nil, nil, err
	}
	tr := &http.Transport{
		Proxy: nil, // never a proxy from the environment
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial(ctx, network, t.Addr)
		},
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{}, // HTTP/1.1 only
		MaxConnsPerHost:       1,
		MaxIdleConnsPerHost:   1,
		ResponseHeaderTimeout: time.Minute,
	}
	changed := func() error { return nil }
	scheme := "http"
	if !t.HTTP {
		cfg, ch, err := dbexec.PinnedTLS(t.Pin, host)
		if err != nil {
			return nil, nil, err
		}
		tr.TLSClientConfig, changed, scheme = cfg, ch, "https"
	}
	var rt http.RoundTripper = tr
	if t.Login != "basic" {
		rt = ntlmssp.Negotiator{RoundTripper: tr} // AllowBasicAuth false: never sends Basic
	}
	return &transport{
		url: scheme + "://" + net.JoinHostPort(host, port) + "/wsman", user: t.User, pw: pw,
		hc:   &http.Client{Transport: rt, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		idle: tr.CloseIdleConnections,
		ctx:  context.Background(),
	}, changed, nil
}

func (t *transport) setCtx(ctx context.Context) { t.mu.Lock(); t.ctx = ctx; t.mu.Unlock() }

// last is the most recent request error (the library reports a failed input
// send as a short write and drops the cause).
func (t *transport) last() error { t.mu.Lock(); defer t.mu.Unlock(); return t.lastErr }

// Transport is part of winrm.Transporter; everything is set up in newTransport.
func (t *transport) Transport(*winrm.Endpoint) error { return nil }

// Post sends one SOAP message. Errors follow the library's conventions: a non-200
// answer is "http error <status>: <body>" (it looks for OperationTimeout there),
// and a *url.Error is unwrapped, because the library retries a url.Error timeout
// forever.
func (t *transport) Post(_ *winrm.Client, msg *soap.SoapMessage) (string, error) {
	body, err := t.post(msg)
	if err != nil {
		t.mu.Lock()
		t.lastErr = err
		t.mu.Unlock()
	}
	return body, err
}

func (t *transport) post(msg *soap.SoapMessage) (string, error) {
	t.mu.Lock()
	ctx := t.ctx
	t.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url, strings.NewReader(msg.String()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	req.SetBasicAuth(t.user, t.pw) // NTLM: the Negotiator turns this into a handshake
	resp, err := t.hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return "", fmt.Errorf("winrm request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return "", fmt.Errorf("reading the response: %s", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("http error %d: %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/soap+xml") {
		return "", fmt.Errorf("unexpected content type %q", ct)
	}
	return string(body), nil
}
