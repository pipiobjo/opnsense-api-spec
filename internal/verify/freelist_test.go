// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// listRun probes settings with one list of free texts on a firewall with the
// given fault.
func listRun(t *testing.T, fault string) *Result {
	t.Helper()
	stored := ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			var in map[string]map[string]map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			v := in["x"]["general"]["names"]
			if fault == "first only" {
				v, _, _ = strings.Cut(v, ",")
			}
			stored = v
			_ = json.NewEncoder(w).Encode(map[string]string{"result": "saved"})
			return
		}
		keys := strings.Split(stored, ",")
		if fault == "sorts" {
			slices.Sort(keys)
		}
		out := orderedChoice{}
		for _, k := range keys {
			out = append(out, choice{k, true})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"x": map[string]any{"general": map[string]any{"names": out}}})
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	root := &model.Node{Kind: model.KindContainer, Children: []*model.Node{{Name: "general", Kind: model.KindContainer,
		Children: []*model.Node{freeListNode()}}}}
	get := &ir.Endpoint{Path: "/api/x/settings/get", Kind: ir.KindModelGet, Wrapper: "x"}
	set := &ir.Endpoint{Path: "/api/x/settings/set", Kind: ir.KindModelSet, Wrapper: "x"}
	return probeResult(set, settingsTarget(c, get, set), root)
}

func freeListNode() *model.Node {
	return &model.Node{Name: "names", Kind: model.KindField, Type: "CSVListField", BaseType: "BaseSetField", Shape: model.ShapeSelect,
		Multiple: true, List: &model.List{Separator: ",", Ordered: true}}
}

// Claim: a list the data puts no limit on is tried with two texts, and a
// settings list that loses an element or its order is found.
func TestFreeList(t *testing.T) {
	r := listRun(t, "")
	if r.Status != StatusOK || !slices.Equal(ConfirmedFields(r.Probes), []string{"general.names"}) {
		t.Errorf("%s %v %+v", r.Status, r.Findings, r.Probes)
	}
	for _, fault := range []string{"sorts", "first only"} {
		if r := listRun(t, fault); r.Status != StatusMismatch || len(ConfirmedFields(r.Probes)) != 0 {
			t.Errorf("%s: %s %+v", fault, r.Status, r.Probes)
		}
	}
}

// A list the data says more about is not free: its values have other rules.
func TestNotAFreeList(t *testing.T) {
	for name, change := range map[string]func(*model.Node){
		"options":  func(n *model.Node) { n.Options = []model.Option{{Value: "a"}} },
		"relation": func(n *model.Node) { n.Relations = []model.Relation{{Source: "M"}} },
		"limits":   func(n *model.Node) { n.Rules = &model.Limits{Offered: true} },
		"unknown":  func(n *model.Node) { n.Gaps = []gap.Gap{gap.New(gap.ValidationUnknown, "x")} },
		"single":   func(n *model.Node) { n.List = nil },
		"class":    func(n *model.Node) { n.BaseType = "BaseListField" },
	} {
		n := freeListNode()
		change(n)
		if freeList(n) {
			t.Errorf("%s: counts as free", name)
		}
	}
	n := freeListNode()
	n.Gaps = []gap.Gap{gap.New(gap.ModelValidation, "x")}
	if !freeList(n) {
		t.Error("a rule over several fields leaves the list free")
	}
}

// Claim: the values around a numeric or Base64 pattern agree with it.
func TestTextVectors(t *testing.T) {
	lo, hi := int64(1), int64(28)
	for base, l := range map[string]*model.Limits{
		"NumericField": {Minimum: &lo, Maximum: &hi, Pattern: `^-?([0-9]+(\.[0-9]*)?|\.[0-9]+)\n?$`, Bytes: true},
		"Base64Field":  {Pattern: `^\n*(([A-Za-z0-9+/]\n*){4})*(([A-Za-z0-9+/]\n*)[AQgw]\n*=\n*=\n*|([A-Za-z0-9+/]\n*){2}[AEIMQUYcgkosw048]\n*=\n*)?$`, Bytes: true},
	} {
		vs := textVectors(&model.Node{BaseType: base}, l)
		if len(vs) < 4 {
			t.Fatalf("%s: %d values", base, len(vs))
		}
		for _, v := range vs {
			if l.TextAccepts(v.value) != v.accept {
				t.Errorf("%s %q: predicted %v", base, v.value, v.accept)
			}
		}
	}
	if vs := textVectors(&model.Node{BaseType: "TextField"}, &model.Limits{Pattern: "^a$"}); vs != nil {
		t.Errorf("text: %v", vs)
	}
}

// authorities has certificate authorities and one revocation list for each.
type authorities struct {
	fault string
	n     int
	ca    map[string]string // uuid -> refid
	crl   map[string]bool   // refid
}

func (f *authorities) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	do, id, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/trust/"), "/")
	do2, id, _ := strings.Cut(id, "/")
	switch do + " " + do2 {
	case "ca get":
		reply(map[string]any{"ca": map[string]string{"descr": "", "refid": f.ca[id]}})
	case "ca add":
		f.n++
		id = "uuid" + string(rune('0'+f.n))
		f.ca[id] = "ref" + string(rune('0'+f.n))
		reply(map[string]string{"result": "saved", "uuid": id})
	case "ca del":
		if f.crl[f.ca[id]] {
			w.WriteHeader(500)
			return
		}
		delete(f.ca, id)
		reply(map[string]string{"result": "deleted"})
	case "crl set":
		if f.fault == "refuses" {
			reply(map[string]string{"status": "failed"})
			return
		}
		f.crl[id] = true
		reply(map[string]string{"status": "saved"})
	case "crl del":
		delete(f.crl, id)
		reply(map[string]string{"status": "deleted"})
	default:
		http.NotFound(w, r)
	}
}

// Claim: a field for certificates names no list in the model; authorities and
// revocation lists are created for it all the same, found by the key the
// field offers, and deleted again.
func TestRelatedCertificates(t *testing.T) {
	for _, c := range []struct {
		kind, fault string
		want        []string
	}{{"ca", "", []string{"ref1", "ref2"}}, {"crl", "", []string{"ref1", "ref2"}}, {"crl", "refuses", nil}} {
		f := &authorities{fault: c.fault, ca: map[string]string{}, crl: map[string]bool{}}
		srv := httptest.NewTLSServer(f)
		cl, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
		if err != nil {
			t.Fatal(err)
		}
		cl.HTTP = srv.Client()
		text := func(n string) *model.Node {
			return &model.Node{Name: n, Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString}
		}
		ca := &model.Model{Class: `OPNsense\Trust\Ca`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
			{Name: "ca", Kind: model.KindArray, Children: []*model.Node{text("descr"), text("refid")}}}}}
		var eps []*ir.Endpoint
		for do, k := range map[string]ir.Kind{"get": ir.KindItemGet, "add": ir.KindItemAdd, "del": ir.KindItemDel} {
			eps = append(eps, &ir.Endpoint{Path: "/api/trust/ca/" + do, Module: "trust", Controller: "ca", Package: "opnsense",
				Kind: k, Source: ir.SourceBaseCall, Wrapper: "ca", Model: ca.Class, ModelPath: "ca"})
		}
		w := newWriter(cl, &ir.Release{Endpoints: eps}, map[string]*model.Model{ca.Class: ca}, map[string]bool{"opnsense": true})
		root := &model.Node{Kind: model.KindContainer, Children: []*model.Node{{Name: "cert", Kind: model.KindField, Type: "CertificateField",
			BaseType: "BaseListField", Shape: model.ShapeSelect, Rules: &model.Limits{Offered: true}, Props: map[string]string{"type": c.kind}}}}
		tg := target{read: func() (map[string]any, error) {
			opts := map[string]any{}
			for _, ref := range f.ca {
				if c.kind == "ca" || f.crl[ref] {
					opts[ref] = map[string]any{"value": "x", "selected": 0.0}
				}
			}
			return map[string]any{"cert": opts}, nil
		}}
		cleanups, notes := w.relate(&tg, root)
		if !slices.Equal(tg.own["cert"], c.want) || (len(notes) == 0) != (c.want != nil) {
			t.Errorf("%s %s: created %v, notes %v", c.kind, c.fault, tg.own["cert"], notes)
		}
		for _, cleanup := range cleanups {
			if fs := cleanup(); len(fs) > 0 {
				t.Errorf("%s: %v", c.kind, fs)
			}
		}
		if len(f.ca)+len(f.crl) != 0 {
			t.Errorf("%s %s: left behind %v %v", c.kind, c.fault, f.ca, f.crl)
		}
		srv.Close()
	}
}

// Claim: which entries a class lists follows from its Type, a certificate
// where it has none; other classes name no entries.
func TestNaming(t *testing.T) {
	for _, c := range []struct {
		typ, kind, want string
	}{
		{"CertificateField", "", `OPNsense\Trust\Cert`}, {"CertificateField", "CA", `OPNsense\Trust\Ca`}, {"CertificateField", "crl", revocationLists},
		{"CertificateField", "other", `OPNsense\Trust\Cert`}, {"VirtualIPField", "carp", `OPNsense\Interfaces\Vip`}, {"VirtualIPField", "", ""}, {"InterfaceField", "", ""},
	} {
		n := &model.Node{Name: "f", Type: c.typ, Props: map[string]string{"Type": c.kind}}
		got := ""
		if r := naming(n); r != nil {
			got = r.Relations[0].Source
		}
		if got != c.want || len(n.Relations) != 0 {
			t.Errorf("%s %q: %q, want %q", c.typ, c.kind, got, c.want)
		}
	}
}

// Claim: a field whose checks the data does not describe is tried with a value
// read from its class, unless the class converts it; a described one is not.
func TestClassValue(t *testing.T) {
	plain := func(n *model.Node) string {
		ps, _ := probes("f", n, nil)
		if i := slices.IndexFunc(ps, func(p Probe) bool { return p.Claim == ClaimPlain }); i >= 0 {
			return ps[i].Value
		}
		return ""
	}
	node := func(typ string, codes ...gap.Code) *model.Node {
		n := &model.Node{Name: "f", Kind: model.KindField, Type: typ, BaseType: "BaseField", Shape: model.ShapeString}
		for _, c := range codes {
			n.Gaps = append(n.Gaps, gap.New(c, "x"))
		}
		return n
	}
	masked := node("TextField", gap.ValidationUnknown)
	masked.Props = map[string]string{"Mask": "/^(?!any$)x/"}
	for _, c := range []struct {
		n    *model.Node
		want string
	}{
		{node(".\\KeaPoolsField", gap.ValidationUnknown), "192.0.2.100-192.0.2.110"}, {masked, "ct-1"},
		{node(".\\KeaPoolsField", gap.ValidationUnknown, gap.CustomWrite), "192.0.2.100-192.0.2.110"}, {node(".\\KeaPoolsField", gap.CustomWrite), "192.0.2.100-192.0.2.110"}, {node(".\\OtherField", gap.ValidationUnknown), ""},
	} {
		if got := plain(c.n); got != c.want {
			t.Errorf("%s %v: %q, want %q", c.n.Type, c.n.Gaps, got, c.want)
		}
	}
}

// Claim: the value a sample names for a field is tried also where the data
// gives other probes, once.
func TestSampledValue(t *testing.T) {
	ws := []with{{Values: map[string]string{"a": "1"}}, {Value: "60"}}
	if got := sampled("f", []Probe{{Field: "f", Claim: ClaimMinimum, Value: "1", Accept: true}}, ws); len(got) != 1 || got[0].Value != "60" || !got[0].Accept {
		t.Errorf("%+v", got)
	}
	if got := sampled("f", []Probe{{Field: "f", Claim: ClaimPlain, Value: "x"}}, ws); got != nil {
		t.Errorf("tried twice: %+v", got)
	}
	if got := sampled("f", nil, ws[:1]); got != nil {
		t.Errorf("no value named: %+v", got)
	}
}

// Claim: a number the firewall hands out can be written: it is no field the
// firewall sets, and its limits are tried.
func TestNumberedField(t *testing.T) {
	lo, hi := int64(1), int64(9)
	n := &model.Node{Name: "sequence", Kind: model.KindField, Type: ".\\FilterSequenceField", BaseType: "AutoNumberField", Shape: model.ShapeString,
		Rules: &model.Limits{Minimum: &lo, Maximum: &hi}}
	if n.ServerSet() || !n.Numbered() {
		t.Fatal("counts as set by the firewall")
	}
	ps, _ := probes("sequence", n, nil)
	for _, want := range []Probe{{Value: "1", Accept: true}, {Value: "0"}, {Value: "9", Accept: true}, {Value: "10"}, {Value: "contract-test"}} {
		if !slices.ContainsFunc(ps, func(p Probe) bool { return p.Value == want.Value && p.Accept == want.Accept }) {
			t.Errorf("%q not tried: %+v", want.Value, ps)
		}
	}
}
