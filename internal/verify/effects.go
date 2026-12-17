// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Checks of statements no write cycle touches: an entry switched on and off by
// the endpoint made for it, a form that stores nothing, and the data a
// certificate is issued with.

package verify

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"maps"
	"slices"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// toggles creates an entry of every list that has a toggle and switches it.
func toggles(w *writer, rel *ir.Release, packages map[string]bool) []*Result {
	var out []*Result
	for _, e := range rel.Endpoints {
		if e.Kind != ir.KindItemToggle || !packages[e.Package] {
			continue
		}
		r := &Result{Path: e.Path, Method: "POST", Check: CheckToggle}
		f := w.byList[listKey(e.Model, e.ModelPath)]
		if f == nil || f.get == nil {
			r.Status, r.Findings = StatusSkipped, []string{"no entry can be added to switch"}
			out = append(out, r)
			continue
		}
		id, why, drop := w.create(f, nil, 1)
		if id == "" {
			r.Status, r.Findings = StatusSkipped, []string{"no entry was created: " + why}
			out = append(out, r)
			continue
		}
		toggle(w.c, e, f, id, r)
		r.Notes = append(r.Notes, drop()...)
		out = append(out, w.c.noted(r))
	}
	return out
}

func toggle(c *Client, e *ir.Endpoint, f *family, id string, r *Result) {
	state := func() string {
		got, err := getEntry(c, f.get, id)
		if err != nil {
			return "?"
		}
		return wireString(got["enabled"])
	}
	shown := node(f.entry, "enabled") != nil
	was := state()
	// to the other state and back
	turns := []string{"0", "1"}
	if was == "0" {
		turns = []string{"1", "0"}
	}
	for _, want := range turns {
		path := e.Path + "/" + id
		if len(e.Params) > 1 {
			path += "/" + want
		}
		code, v, raw, err := c.do("POST", path, map[string]any{})
		r.HTTP = code
		said, _ := asMap(v)["result"].(string)
		switch {
		case err != nil || code != 200:
			r.Status, r.Findings = StatusMismatch, []string{fmt.Sprintf("switching to %s: HTTP %d %s", want, code, trunc(raw))}
			return
		case shown && state() != want:
			r.Findings = append(r.Findings, fmt.Sprintf("switched to %s, reads %q (answer %s)", want, state(), trunc(raw)))
		case said != map[string]string{"0": "Disabled", "1": "Enabled"}[want]:
			r.Notes = append(r.Notes, fmt.Sprintf("switched to %s, answers %s", want, trunc(raw)))
		}
	}
	if !shown {
		r.Notes = append(r.Notes, "the entry has no field enabled; only the answer tells")
	}
	r.Status = status(r.Findings)
}

// notStored: the set of a form the data says stores nothing. Another value must
// not show on the next read.
func notStored(c *Client, rel *ir.Release, models map[string]*model.Model, packages map[string]bool) []*Result {
	pairs := settingsPairs(rel)
	var out []*Result
	for _, id := range slices.Sorted(maps.Keys(pairs)) {
		p := pairs[id]
		if p.get == nil || p.set == nil || !packages[p.set.Package] || !models[p.set.Model].FormOnly() {
			continue
		}
		r := &Result{Path: p.set.Path, Method: "POST", Check: CheckNotStored, Status: StatusSkipped}
		out = append(out, r)
		t := settingsTarget(c, p.get, p.set)
		before, err := t.read()
		if err != nil {
			r.Findings = []string{"read: " + err.Error()}
			continue
		}
		// a form is refused as a whole while one of its required fields is empty
		filled := map[string]string{}
		for _, f := range settingsFields(models[p.set.Model].Root) {
			if vs := candidates(f.node, nil); f.node.Required && len(vs) > 0 && wireString(lookup(before, f.path)) == "" {
				filled[f.path] = vs[0]
			}
		}
		for _, f := range settingsFields(models[p.set.Model].Root) {
			was := wireString(lookup(before, f.path))
			for _, v := range otherValues(f.node, was) {
				vals := maps.Clone(filled)
				vals[f.path] = v
				// not every form says "saved"; what counts is that no field was refused
				a := t.write(vals)
				if v == "" || a.code != 200 || len(a.own)+len(a.others) > 0 {
					continue
				}
				after, err := t.read()
				if err != nil {
					continue
				}
				r.Status, r.Sample = StatusOK, map[string]any{f.path: v}
				if got := wireString(lookup(after, f.path)); got != was {
					r.Status, r.Findings = StatusMismatch, []string{fmt.Sprintf("%s: %q was written and reads %q: the form is stored", f.path, v, got)}
				}
			}
			if r.Status != StatusSkipped {
				break
			}
		}
		if r.Status == StatusSkipped {
			r.Findings = []string{"no value was accepted"}
		}
	}
	return out
}

// issuedWith: what a certificate is issued with, and how it shows in it.
var issuedWith = map[string]string{
	"action": "internal", "commonname": "www.example.com", "country": "NL", "state": "ct-state", "city": "ct-city", "organization": "ct-org",
	"organizationalunit": "ct-unit", "key_type": "3072", "digest": "sha512", "lifetime": "50", "cert_type": "server_cert",
	"altnames_dns": "a.example.com", "altnames_ip": "192.0.2.10", "altnames_uri": "https://example.com/", "altnames_email": "ct@example.com",
}

// issuing adds an authority and a certificate with chosen inputs and compares
// the certificate that comes out (model.Node.Input).
func issuing(w *writer, packages map[string]bool) []*Result {
	ca, cert := w.byList[listKey(`OPNsense\Trust\Ca`, "ca")], w.byList[listKey(`OPNsense\Trust\Cert`, "cert")]
	if ca == nil || cert == nil || !packages[cert.add.Package] {
		return nil
	}
	r := &Result{Path: cert.add.Path, Method: "POST", Check: CheckInput}
	fail := func(why string) []*Result {
		r.Status, r.Findings = StatusMismatch, append(r.Findings, why)
		return []*Result{r}
	}
	caID, why, dropCA := w.create(ca, nil, 1)
	if caID == "" {
		r.Status, r.Findings = StatusSkipped, []string{"no authority: " + why}
		return []*Result{r}
	}
	defer dropCA()
	issuer, err := getEntry(w.c, ca.get, caID)
	if err != nil {
		return fail(err.Error())
	}
	vals := map[string]string{"descr": "contracttest-issued", "caref": wireString(issuer["refid"])}
	maps.Copy(vals, issuedWith)
	body := map[string]any{}
	for k, v := range vals {
		body[k] = v
	}
	code, v, raw, err := w.c.do("POST", cert.add.Path, cert.add.Request(body))
	id, _ := asMap(v)["uuid"].(string)
	if err != nil || code != 200 || id == "" {
		return fail(fmt.Sprintf("add: HTTP %d %s", code, trunc(raw)))
	}
	defer func() { _, _, _, _ = w.c.do("POST", cert.del.Path+"/"+id, map[string]any{}) }()
	got, err := getEntry(w.c, cert.get, id)
	if err != nil {
		return fail(err.Error())
	}
	text := []byte(wireString(got["crt_payload"]))
	if b, err := base64.StdEncoding.DecodeString(wireString(got["crt"])); err == nil && len(b) > 0 {
		text = b
	}
	block, _ := pem.Decode(text)
	if block == nil {
		return fail("the entry shows no certificate")
	}
	x, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fail("the certificate does not parse: " + err.Error())
	}
	r.HTTP, r.Findings = 200, issuedDiffers(x)
	r.Status = status(r.Findings)
	return []*Result{r}
}

// issuedDiffers names the inputs the certificate does not show.
func issuedDiffers(x *x509.Certificate) []string {
	first := func(l []string) string {
		if len(l) == 0 {
			return ""
		}
		return l[0]
	}
	have := map[string]string{
		"commonname": x.Subject.CommonName, "country": first(x.Subject.Country), "state": first(x.Subject.Province), "city": first(x.Subject.Locality),
		"organization": first(x.Subject.Organization), "organizationalunit": first(x.Subject.OrganizationalUnit),
		"digest": map[bool]string{true: "sha512"}[x.SignatureAlgorithm == x509.SHA512WithRSA], "lifetime": fmt.Sprint(int(x.NotAfter.Sub(x.NotBefore).Hours() / 24)),
		"cert_type":    map[bool]string{true: "server_cert"}[slices.Contains(x.ExtKeyUsage, x509.ExtKeyUsageServerAuth)],
		"altnames_dns": first(x.DNSNames), "altnames_email": first(x.EmailAddresses),
	}
	if k, ok := x.PublicKey.(*rsa.PublicKey); ok {
		have["key_type"] = fmt.Sprint(k.N.BitLen())
	}
	if len(x.IPAddresses) > 0 {
		have["altnames_ip"] = x.IPAddresses[0].String()
	}
	if len(x.URIs) > 0 {
		have["altnames_uri"] = x.URIs[0].String()
	}
	var out []string
	for _, k := range slices.Sorted(maps.Keys(issuedWith)) {
		if k != "action" && have[k] != issuedWith[k] {
			out = append(out, fmt.Sprintf("%s: issued with %q, the certificate has %q", k, issuedWith[k], have[k]))
		}
	}
	return out
}
