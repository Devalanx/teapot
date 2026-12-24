package engine

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"
	"unicode/utf8"
)

const (
	resultTTL     = 30 * time.Minute
	maxResults    = 64
	maxPageLength = 64 << 10
)

// result is a stashed, already-masked output too long for one response.
type result struct {
	data string
	at   time.Time
}

// Page is one slice of a stashed result.
type Page struct {
	Data       string `json:"data"`
	Offset     int    `json:"offset"`
	NextOffset int    `json:"next_offset,omitempty"` // absent at the end
	Total      int    `json:"total"`
	EOF        bool   `json:"eof"`
	Untrusted  bool   `json:"untrusted"`
}

// page returns the preview of s and, when s is longer, a handle to the rest. The
// preview goes to the agent, so it enters the output ring.
func (e *Engine) page(s string) (string, string) {
	if len(s) <= e.maxPreview {
		e.remember(s)
		return s, ""
	}
	p := s[:runeCut(s, e.maxPreview)]
	e.remember(p)
	return p, e.stash(s)
}

// stash keeps s for result_read. Old and excess entries are evicted.
// ponytail: in-memory only; output is gone after a restart, which is fine for paging.
func (e *Engine) stash(s string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	h := "r_" + hex.EncodeToString(b)
	e.resMu.Lock()
	defer e.resMu.Unlock()
	now := e.now()
	var oldest string
	for k, v := range e.results {
		if now.Sub(v.at) > resultTTL {
			delete(e.results, k)
		} else if oldest == "" || v.at.Before(e.results[oldest].at) {
			oldest = k
		}
	}
	if len(e.results) >= maxResults && oldest != "" {
		delete(e.results, oldest)
	}
	e.results[h] = result{data: s, at: now}
	return h
}

// ReadResult returns up to limit bytes of a stashed result from offset. The data
// is masked again on the way out, so a secret captured after the stash is masked too.
func (e *Engine) ReadResult(handle string, offset, limit int) (Page, error) {
	e.resMu.Lock()
	r, ok := e.results[handle]
	e.resMu.Unlock()
	if !ok || e.now().Sub(r.at) > resultTTL {
		return Page{}, errors.New("unknown or expired handle — re-run the command")
	}
	if limit <= 0 {
		limit = e.maxPreview
	}
	limit = min(limit, maxPageLength)
	if offset < 0 || offset > len(r.data) {
		return Page{}, errors.New("offset out of range")
	}
	end := offset + runeCut(r.data[offset:], limit)
	p := Page{Data: e.red.Mask(r.data[offset:end]), Offset: offset, Total: len(r.data), EOF: end >= len(r.data), Untrusted: true}
	if !p.EOF {
		p.NextOffset = end
	}
	e.remember(p.Data)
	return p, nil
}

// runeCut returns the largest n' <= n that doesn't split a UTF-8 character.
func runeCut(s string, n int) int {
	if n >= len(s) {
		return len(s)
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return n
}
