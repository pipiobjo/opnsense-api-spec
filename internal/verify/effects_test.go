// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// A toggle has to change what the entry shows; its answer is not enough.
func TestToggle(t *testing.T) {
	for name, c := range map[string]struct {
		params int
		stuck  bool
		want   Status
	}{
		"to a given state":        {2, false, StatusOK},
		"to the other state":      {1, false, StatusOK},
		"says so, changes it not": {2, true, StatusMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			on := "1"
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
				if strings.HasPrefix(r.URL.Path, "/api/x/s/get/") {
					reply(map[string]any{"x": map[string]any{"enabled": on}})
					return
				}
				_, arg, given := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/x/s/toggle/"), "/")
				if !given {
					arg = map[string]string{"0": "1", "1": "0"}[on]
				}
				if !c.stuck {
					on = arg
				}
				reply(map[string]any{"result": map[string]string{"0": "Disabled", "1": "Enabled"}[arg]})
			}))
			defer srv.Close()
			cl, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
			if err != nil {
				t.Fatal(err)
			}
			f := &family{get: &ir.Endpoint{Path: "/api/x/s/get", Wrapper: "x"}, entry: &model.Node{Children: []*model.Node{{Name: "enabled", Kind: model.KindField, Type: "BooleanField"}}}}
			r := &Result{}
			toggle(cl, &ir.Endpoint{Path: "/api/x/s/toggle", Params: make([]controller.Param, c.params)}, f, "id1", r)
			if r.Status != c.want {
				t.Errorf("%s %q", r.Status, r.Findings)
			}
		})
	}
}

// A form the data says stores nothing is written and read.
func TestNotStored(t *testing.T) {
	for _, keeps := range []bool{false, true} {
		host := ""
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(map[string]any{"ping": map[string]any{"host": host}})
				return
			}
			var in struct{ Ping struct{ Host string } }
			_ = json.NewDecoder(r.Body).Decode(&in)
			if keeps {
				host = in.Ping.Host
			}
			_, _ = w.Write([]byte(`{"result":"ok"}`))
		}))
		cl, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
		if err != nil {
			t.Fatal(err)
		}
		m := &model.Model{Class: `OPNsense\X\Ping`, Mount: model.MountMemory, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
			{Name: "host", Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString, Required: true}}}}
		rel := &ir.Release{Endpoints: []*ir.Endpoint{
			{Path: "/api/x/ping/get", Module: "x", Controller: "ping", Package: "p", Kind: ir.KindModelGet, Wrapper: "ping", Model: m.Class},
			{Path: "/api/x/ping/set", Module: "x", Controller: "ping", Package: "p", Kind: ir.KindModelSet, Wrapper: "ping", Model: m.Class},
		}}
		rs := notStored(cl, rel, map[string]*model.Model{m.Class: m}, map[string]bool{"p": true})
		want := map[bool]Status{false: StatusOK, true: StatusMismatch}[keeps]
		if len(rs) != 1 || rs[0].Status != want {
			t.Errorf("keeps %v: %+v", keeps, rs)
		}
		srv.Close()
	}
}

// Every input has to show in the certificate.
func TestIssuedDiffers(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse("https://example.com/")
	issue := func(change func(*x509.Certificate)) *x509.Certificate {
		now := time.Now()
		c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now, NotAfter: now.Add(50 * 24 * time.Hour), SignatureAlgorithm: x509.SHA512WithRSA,
			Subject: pkix.Name{CommonName: "www.example.com", Country: []string{"NL"}, Province: []string{"ct-state"}, Locality: []string{"ct-city"}, Organization: []string{"ct-org"}, OrganizationalUnit: []string{"ct-unit"},
				ExtraNames: []pkix.AttributeTypeAndValue{{Type: emailName, Value: "ct@example.com"}}}, OCSPServer: []string{"http://ocsp.example.com/"},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"a.example.com"}, EmailAddresses: []string{"ct@example.com"},
			IPAddresses: []net.IP{net.ParseIP("192.0.2.10")}, URIs: []*url.URL{uri}}
		change(c)
		der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		x, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	if d := issuedDiffers(issue(func(*x509.Certificate) {}), issuedWith); len(d) != 0 {
		t.Errorf("as asked for: %q", d)
	}
	d := issuedDiffers(issue(func(c *x509.Certificate) {
		c.Subject.CommonName, c.DNSNames, c.NotAfter = "other", nil, c.NotBefore.Add(24*time.Hour)
	}), issuedWith)
	if len(d) != 3 || !slices.ContainsFunc(d, func(s string) bool { return strings.HasPrefix(s, "lifetime:") }) {
		t.Errorf("three inputs ignored: %q", d)
	}
}
