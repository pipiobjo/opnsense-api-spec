// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Checks of statements no write cycle touches: an entry switched on and off by
// the endpoint made for it, a form that stores nothing, and the data a
// certificate is issued with.

package verify

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"time"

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

// issue is one way an authority or a certificate comes about (its "action"),
// and what the inputs have to lead to. differs names those that did not.
type issue struct {
	list    string // "ca" or "cert"
	vals    map[string]string
	differs func(x *x509.Certificate, entry map[string]any, vals map[string]string) []string
}

// subject: the inputs of a certificate's name, for an authority and a
// certificate alike.
var subject = map[string]string{"country": "NL", "state": "ct-state", "city": "ct-city", "organization": "ct-org",
	"organizationalunit": "ct-unit", "email": "ct@example.com"}

func withSubject(vals map[string]string) map[string]string {
	out := maps.Clone(subject)
	maps.Copy(out, vals)
	return out
}

// issuedWith: a certificate with every input the firewall issues one with.
var issuedWith = withSubject(map[string]string{
	"action": "internal", "commonname": "www.example.com", "key_type": "3072", "digest": "sha512", "lifetime": "50", "cert_type": "server_cert",
	"altnames_dns": "a.example.com", "altnames_ip": "192.0.2.10", "altnames_uri": "https://example.com/", "altnames_email": "ct@example.com",
	"ocsp_uri": "http://ocsp.example.com/",
})

// issues: every action that makes an authority or a certificate here. Not
// among them: import_csr, which wants a certificate signed by a trusted
// authority, and reissue, which takes the same inputs as internal.
func issues(caref string) ([]issue, error) {
	own := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "ct-import.example.com"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(240 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, own, own, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	req, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ct-csr.example.com"}}, key)
	if err != nil {
		return nil, err
	}
	text := func(kind string, b []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
	}
	crt, prv, csr := text("CERTIFICATE", der), text("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)), text("CERTIFICATE REQUEST", req)
	imported := func(x *x509.Certificate, entry map[string]any, _ map[string]string) []string {
		var out []string
		if !bytes.Equal(x.Raw, der) {
			out = append(out, "crt_payload: another certificate than the imported one")
		}
		if b, _ := base64.StdEncoding.DecodeString(wireString(entry["prv"])); strings.TrimSpace(string(b)) != strings.TrimSpace(prv) {
			out = append(out, "prv_payload: another key than the imported one")
		}
		return out
	}
	shown := func(x *x509.Certificate, _ map[string]any, vals map[string]string) []string {
		return issuedDiffers(x, vals)
	}
	caInputs := withSubject(map[string]string{"action": "internal", "commonname": "ct-ca2.example.com", "key_type": "3072", "digest": "sha512", "lifetime": "60", "ocsp_uri": "http://ocsp.example.com/"})
	return []issue{
		{"ca", caInputs, shown},
		{"ca", map[string]string{"action": "existing", "crt_payload": crt, "prv_payload": prv}, imported},
		{"cert", with1(issuedWith, "caref", caref), shown},
		{"cert", map[string]string{"action": "import", "crt_payload": crt, "prv_payload": prv}, imported},
		{"cert", map[string]string{"action": "sign_csr", "csr_payload": csr, "caref": caref, "digest": "sha256", "lifetime": "30", "cert_type": "usr_cert", "key_type": "2048"},
			func(x *x509.Certificate, _ map[string]any, _ map[string]string) []string {
				if !key.PublicKey.Equal(x.PublicKey) {
					return []string{"csr_payload: the certificate is for another key than the request"}
				}
				return nil
			}},
		{"cert", with1(map[string]string{"action": "internal", "commonname": "local.example.com", "country": "NL", "key_type": "2048", "digest": "sha256", "lifetime": "30", "cert_type": "usr_cert", "private_key_location": "local"}, "caref", caref),
			func(_ *x509.Certificate, entry map[string]any, _ map[string]string) []string {
				if wireString(entry["prv"]) != "" {
					return []string{"private_key_location: the key was to be downloaded only, and is stored"}
				}
				return nil
			}},
	}, nil
}

func with1(m map[string]string, k, v string) map[string]string {
	out := maps.Clone(m)
	out[k] = v
	return out
}

// issuing lets the firewall make authorities and certificates and compares what
// comes out with the inputs (model.Node.Input). The sample of a result names the
// inputs it confirms.
func issuing(w *writer, packages map[string]bool) []*Result {
	lists := map[string]*family{"ca": w.byList[listKey(`OPNsense\Trust\Ca`, "ca")], "cert": w.byList[listKey(`OPNsense\Trust\Cert`, "cert")]}
	if lists["ca"] == nil || lists["cert"] == nil || !packages[lists["cert"].add.Package] {
		return nil
	}
	result := func(list string) *Result {
		return &Result{Path: lists[list].add.Path, Method: "POST", Check: CheckInput, Status: StatusMismatch}
	}
	caID, why, dropCA := w.create(lists["ca"], nil, 1)
	if caID == "" {
		r := result("cert")
		r.Status, r.Findings = StatusSkipped, []string{"no authority: " + why}
		return []*Result{r}
	}
	defer dropCA()
	issuer, err := getEntry(w.c, lists["ca"].get, caID)
	if err != nil {
		r := result("cert")
		r.Findings = []string{err.Error()}
		return []*Result{r}
	}
	all, err := issues(wireString(issuer["refid"]))
	if err != nil {
		r := result("cert")
		r.Status, r.Findings = StatusError, []string{err.Error()}
		return []*Result{r}
	}
	var out []*Result
	for _, i := range all {
		r := result(i.list)
		i.run(w.c, lists[i.list], r)
		out = append(out, w.c.noted(r))
	}
	return out
}

func (i issue) run(c *Client, f *family, r *Result) {
	// a release that does not use an input ignores it, and the data says so
	vals := maps.Clone(i.vals)
	maps.DeleteFunc(vals, func(k, _ string) bool {
		n := node(f.entry, k)
		return n == nil || n.Volatile && !n.Input
	})
	body := map[string]any{"descr": "contracttest-issued"}
	for k, v := range vals {
		body[k] = v
	}
	code, v, raw, err := c.do("POST", f.add.Path, f.add.Request(body))
	r.HTTP = code
	id, _ := asMap(v)["uuid"].(string)
	if err != nil || code != 200 || id == "" {
		r.Findings = []string{fmt.Sprintf("%s: HTTP %d %s", i.vals["action"], code, trunc(raw))}
		return
	}
	defer func() { _, _, _, _ = c.do("POST", f.del.Path+"/"+id, map[string]any{}) }()
	got, err := getEntry(c, f.get, id)
	if err != nil {
		r.Findings = []string{err.Error()}
		return
	}
	b, _ := base64.StdEncoding.DecodeString(wireString(got["crt"]))
	block, _ := pem.Decode(b)
	if block == nil {
		r.Findings = []string{i.vals["action"] + ": the entry has no certificate"}
		return
	}
	x, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		r.Findings = []string{i.vals["action"] + ": the certificate does not parse: " + err.Error()}
		return
	}
	r.Findings = i.differs(x, got, vals)
	if r.Status = status(r.Findings); r.Status == StatusOK {
		// names only: keys made for the run stay out of the report
		r.Sample = map[string]any{}
		for k := range vals {
			r.Sample[k] = "compared"
		}
		r.Steps = []string{i.vals["action"]}
	}
}

// emailName is the object id of an e-mail address in a certificate's name.
var emailName = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}

// issuedDiffers names the inputs the certificate does not show.
func issuedDiffers(x *x509.Certificate, want map[string]string) []string {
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
		"altnames_dns": first(x.DNSNames), "altnames_email": first(x.EmailAddresses), "ocsp_uri": first(x.OCSPServer),
	}
	for _, n := range x.Subject.Names {
		if n.Type.Equal(emailName) {
			have["email"] = fmt.Sprint(n.Value)
		}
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
	for _, k := range slices.Sorted(maps.Keys(want)) {
		if k != "action" && k != "caref" && have[k] != want[k] {
			out = append(out, fmt.Sprintf("%s: issued with %q, the certificate has %q", k, want[k], have[k]))
		}
	}
	return out
}

// scrambled: the input of a user that asks for a random password. The entry does
// not show the password, only when it changed.
func scrambled(w *writer, packages map[string]bool) []*Result {
	f := w.byList[listKey(`OPNsense\Auth\User`, "user")]
	if f == nil || f.set == nil || !packages[f.add.Package] {
		return nil
	}
	r := &Result{Path: f.add.Path, Method: "POST", Check: CheckInput, Status: StatusSkipped}
	id, why, drop := w.create(f, nil, 1)
	if id == "" {
		r.Findings = []string{"no user: " + why}
		return []*Result{r}
	}
	defer drop()
	t := entryTarget(w.c, f.get, f.set, id, f.entry)
	changed := func() string {
		got, err := t.read()
		if err != nil {
			return ""
		}
		return wireString(got["pwd_changed_at"])
	}
	before := changed()
	t.write(map[string]string{"descr": "contracttest2"})
	still := changed()
	t.write(map[string]string{"scrambled_password": "1"})
	if now := changed(); now == "" {
		r.Findings = []string{"the entry does not show when the password changed"}
	} else if still != before || now == still {
		r.Status, r.Findings = StatusMismatch, []string{fmt.Sprintf("scrambled_password: the password changed at %q, then with another change %q, then with it %q", before, still, now)}
	} else {
		r.Status, r.Sample, r.Steps = StatusOK, map[string]any{"scrambled_password": "compared"}, []string{"set"}
	}
	return []*Result{w.c.noted(r)}
}
