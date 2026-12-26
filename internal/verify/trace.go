// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// The request log of a contract test run (verify -trace): what the test
// sent and what the instance answered, for finding out why a check failed
// or could not be tested. The report says what was concluded; only the
// log shows the requests that led there (which values a search tried,
// which entry another check deleted in between).

package verify

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

// traceLimit: request and response bodies are cut after this many bytes.
// Validation answers name several fields; 200 bytes (trunc) cut off the
// message that explained a refusal.
const traceLimit = 4000

// traceEntry is one line of the log (JSON Lines). A read records status
// and size only: the run reads every list many times, and what it read
// is in the report's evidence. A write records both bodies.
type traceEntry struct {
	Time     string `json:"time"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	Status   int    `json:"status,omitempty"`
	Millis   int64  `json:"ms"`
	Bytes    int    `json:"bytes"`
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`
	Error    string `json:"error,omitempty"`
}

// tracer writes the log. The test's own API key never reaches it: it
// travels in the Authorization header, which is not recorded. Secrets the
// instance creates during the run (an API key for a test user, a
// generated private key) are blacked out (redact): they are worthless
// once the throwaway instance is gone, but the log is kept as a CI
// artifact, and a file of keys trains nobody to look twice.
type tracer struct {
	mu  sync.Mutex
	w   io.Writer
	err error // the first write error; the log stops there
}

// Trace sends a line per request to w from now on (nil: no log).
func (c *Client) Trace(w io.Writer) {
	if w == nil {
		c.trace = nil
		return
	}
	c.trace = &tracer{w: w}
}

// TraceErr: why the log is incomplete, or nil.
func (c *Client) TraceErr() error {
	if c.trace == nil {
		return nil
	}
	c.trace.mu.Lock()
	defer c.trace.mu.Unlock()
	return c.trace.err
}

func (t *tracer) record(start time.Time, method, path string, body []byte, code int, raw []byte, err error) {
	if t == nil {
		return
	}
	e := traceEntry{Time: start.UTC().Format("15:04:05.000"), Method: method, Path: redactPath(path), Status: code,
		Millis: time.Since(start).Milliseconds(), Bytes: len(raw)}
	if method != http.MethodGet {
		e.Request, e.Response = cut(redactBody(body)), cut(redactBody(raw))
	}
	if err != nil {
		e.Error = err.Error()
	}
	line, _ := json.Marshal(e)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.err != nil {
		return
	}
	if _, werr := t.w.Write(append(line, '\n')); werr != nil {
		t.err = werr
	}
}

func cut(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > traceLimit {
		s = s[:traceLimit] + "..."
	}
	return s
}

// idLimit: a path segment longer than this is blacked out. Entries are
// addressed by UUID (36 characters) or a name; an API key is addressed by
// its key in base64 (auth/user_api_key/set/<id>, about 108 characters).
const idLimit = 64

func redactPath(p string) string {
	parts := strings.Split(p, "/")
	for i, s := range parts {
		if len(s) > idLimit {
			parts[i] = redacted(s)
		}
	}
	return strings.Join(parts, "/")
}

// redacted keeps length and a short fingerprint: whether two requests sent
// the same value stays visible (the test's own values are in samples.json;
// 32 bits of a hash give nothing of a key away).
func redacted(s string) string {
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("[redacted %d chars %x]", len(s), sum[:4])
}

// redactBody blacks out the values of secret fields (secretField) in a
// JSON body; anything else is returned as it is.
func redactBody(b []byte) []byte {
	var v any
	if len(b) == 0 || json.Unmarshal(b, &v) != nil {
		return b
	}
	out, err := json.Marshal(redactValue("", v))
	if err != nil {
		return b
	}
	return out
}

func redactValue(name string, v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if k == "validations" {
				// messages keyed by the field they are about
				// ("vip.password": "You must specify a CARP
				// password ..."): what a diagnosis needs, no secret
				continue
			}
			x[k] = redactValue(k, e)
		}
		return x
	case []any:
		for i, e := range x {
			x[i] = redactValue(name, e)
		}
		return x
	case string:
		if x != "" && secretField(name) {
			return redacted(x)
		}
	}
	return v
}

// secretWords: a field name with one of these words holds a secret.
var secretWords = []string{"secret", "password", "passwd", "psk", "token", "privkey", "statickey", "apikey", "apikeys"}

// keyQualifiers: "key" preceded by one of these is a secret key
// (privateKey, tls_key); alone it is too (an API key's answer, an OpenVPN
// static key). Other keys are not: keyType, pubkey, poolopts_sourcehashkey.
var keyQualifiers = []string{"", "private", "tls", "static", "shared", "secret"}

// secretField: by the words of the name (camelCase and snake_case split),
// not by substring, so that fields the diagnosis needs stay readable
// (rekey_time, a bridge's "private" member list, ddns_domain_key_name).
func secretField(name string) bool {
	w := words(name)
	if len(w) == 0 {
		return false
	}
	for _, s := range w {
		if slices.Contains(secretWords, s) {
			return true
		}
	}
	if w[len(w)-1] != "key" {
		return false
	}
	before := ""
	if len(w) > 1 {
		before = w[len(w)-2]
	}
	return slices.Contains(keyQualifiers, before)
}

func words(name string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for _, r := range name {
		switch {
		case r == '_' || r == '-' || r == '.':
			flush()
		case unicode.IsUpper(r):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	return out
}
