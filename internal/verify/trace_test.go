// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// traceServer answers like the instance: a test user's API key is created
// with key and secret in the answer, and addressed by its key in base64.
func traceServer(t *testing.T, key, secret string) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/auth/user/addApiKey/contracttest1":
			_, _ = io.WriteString(w, `{"result":"ok","key":"`+key+`","secret":"`+secret+`"}`)
		case r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"rows":[{"uuid":"a","descr":"list content"}]}`)
		default:
			_, _ = io.WriteString(w, `{"result":"failed","validations":{"vip.mode":"The current interface type does not support this mode.","vip.password":"You must specify a CARP password that is shared between the two VHID members."}}`)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL, "TESTKEY-OF-THE-RUN", "TESTSECRET-OF-THE-RUN", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func traceLines(t *testing.T, b []byte) []traceEntry {
	t.Helper()
	var out []traceEntry
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var e traceEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("not a JSON line: %q: %v", sc.Text(), err)
		}
		out = append(out, e)
	}
	return out
}

// Every request is one line: a write with both bodies (the validation
// message that explains a refusal), a read with status and size only.
// Secrets never reach the log: not the run's own API key (header), not a
// key the instance creates (answer), not that key as the id in a path.
// Fields the diagnosis needs stay readable.
func TestTraceRecordsRequestsWithoutSecrets(t *testing.T) {
	const key = "GYfxohTIuFQQ5knAZYLqYeAUEMGeCukii2ssItwCM6rOpCXfl8eVp5Z7bZCqTUDG5kd8hpBtRjKq4Q"
	const secret = "0QpzmZ2zrKR7dySTfhUxVs6YCaSpCBkUdNUYl61EkEKYe1jg0"
	c := traceServer(t, key, secret)
	var log bytes.Buffer
	c.Trace(&log)

	if _, _, _, err := c.do("GET", "/api/interfaces/vip_settings/searchItem", nil); err != nil {
		t.Fatal(err)
	}
	vip := map[string]any{"vip": map[string]any{"interface": "lo0", "mode": "carp", "password": "contracttest1", "vhid": "1"}}
	if _, _, _, err := c.do("POST", "/api/interfaces/vip_settings/addItem", vip); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := c.do("POST", "/api/auth/user/addApiKey/contracttest1", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	id := "R1lmeG9oVEl1RlFRNWtuQVpZTHErWWVBVUVNR2VDdWtpaTJzc0l0d0NNNnJPcENYZmw4ZVZwNVo3YlpDcVRVREc1a2Q4aC9wQnRSaktxNFE="
	keep := map[string]any{"x": map[string]any{"keyType": "rsa", "rekey_time": "3600", "private": "opt1,opt2",
		"ddns_domain_key_name": "ct", "privateKey": "PRIVATE-MATERIAL", "tls_key": "TLS-MATERIAL", "psk": "PSK-MATERIAL",
		"other": map[string]any{"password": "contracttest1"}}}
	if _, _, _, err := c.do("POST", "/api/auth/user_api_key/set/"+id, keep); err != nil {
		t.Fatal(err)
	}

	out := log.String()
	for _, s := range []string{key, secret, id, "TESTKEY-OF-THE-RUN", "TESTSECRET-OF-THE-RUN", "PRIVATE-MATERIAL", "TLS-MATERIAL", "PSK-MATERIAL", `password\":\"contracttest1`} {
		if strings.Contains(out, s) {
			t.Errorf("log contains %q:\n%s", s, out)
		}
	}
	for _, s := range []string{`\"keyType\":\"rsa\"`, `\"rekey_time\":\"3600\"`, `\"private\":\"opt1,opt2\"`, `\"ddns_domain_key_name\":\"ct\"`,
		`\"interface\":\"lo0\"`, "does not support this mode", "You must specify a CARP password", "/api/auth/user/addApiKey/contracttest1"} {
		if !strings.Contains(out, s) {
			t.Errorf("log lacks %s:\n%s", s, out)
		}
	}

	lines := traceLines(t, log.Bytes())
	if len(lines) != 4 {
		t.Fatalf("%d lines, want one per request (4):\n%s", len(lines), out)
	}
	get, add := lines[0], lines[1]
	if get.Method != "GET" || get.Status != 200 || get.Bytes == 0 || get.Request != "" || get.Response != "" {
		t.Errorf("read line = %+v, want status and size only", get)
	}
	if add.Method != "POST" || add.Path != "/api/interfaces/vip_settings/addItem" || !strings.Contains(add.Request, "carp") || !strings.Contains(add.Response, "vip.mode") {
		t.Errorf("write line = %+v, want both bodies", add)
	}
	// the same value gives the same mark: whether two requests sent the
	// same password stays visible
	if redacted("contracttest1") != redacted("contracttest1") || redacted("a") == redacted("b") {
		t.Error("redacted: equal values must give equal marks, different ones different")
	}
	if !strings.Contains(add.Request, redacted("contracttest1")) || !strings.Contains(lines[3].Request, redacted("contracttest1")) {
		t.Errorf("the test password is not marked the same in both requests:\n%s", out)
	}
}

// A log that cannot be written stops; the run goes on and the reason is
// there to report.
func TestTraceWriteErrorDoesNotStopTheRun(t *testing.T) {
	c := traceServer(t, "k", "s")
	broken := errors.New("disk full")
	c.Trace(failingWriter{broken})
	for range 2 {
		if code, _, _, err := c.do("GET", "/api/x/y/get", nil); err != nil || code != 200 {
			t.Fatalf("request failed with the log broken: %d %v", code, err)
		}
	}
	if !errors.Is(c.TraceErr(), broken) {
		t.Errorf("TraceErr = %v, want %v", c.TraceErr(), broken)
	}
	c.Trace(nil)
	if c.TraceErr() != nil {
		t.Error("TraceErr without a log must be nil")
	}
}

type failingWriter struct{ err error }

func (f failingWriter) Write([]byte) (int, error) { return 0, f.err }

func TestSecretField(t *testing.T) {
	for name, want := range map[string]bool{
		"password": true, "scrambled_password": true, "secret": true, "ddns_domain_key_secret": true,
		"psk": true, "privkey": true, "privateKey": true, "private_key": true, "tls_key": true, "key": true,
		"apikeys": true, "token": true, "statickey": true,
		"keyType": false, "key_type": false, "rekey_time": false, "pubkey": false, "pubkeys": false, "private": false,
		"priv": false, "keyPair": false, "poolopts_sourcehashkey": false, "ddns_domain_key_name": false,
		"ddns_domain_key_algorithm": false, "keyFingerprint": false, "authorizedkeys": false, "": false,
	} {
		if got := secretField(name); got != want {
			t.Errorf("secretField(%q) = %v, want %v", name, got, want)
		}
	}
}
