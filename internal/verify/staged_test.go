// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// stagedFirewall: interface assignments that keep writes until
// reconfigure, as NetworkInterface does on 26.7.11p3: an add stores at
// once only what stores lists (descr and if), the rest is queued. A monit
// service offers assignments whose enable is not "0" (a missing element
// read as "0"), a firewall rule those that are not dynamic. stores
// "all" stores every field at once, "none" nothing, "noapply" lets the
// apply store nothing.
type stagedFirewall struct {
	mu      sync.Mutex
	stores  string
	next    int
	stored  map[string]map[string]string // what other lists see
	queued  map[string]map[string]string // what the apply stores
	applied int
}

func (f *stagedFirewall) seen(fields map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range fields {
		if f.stores == "all" || (f.stores == "" || f.stores == "noapply") && (k == "descr" || k == "if") {
			out[k] = v
		}
	}
	return out
}

func (f *stagedFirewall) offered(pass func(map[string]string) bool) map[string]any {
	opts := map[string]any{}
	for id, e := range f.stored {
		if pass(e) {
			opts[id] = map[string]any{"value": id, "selected": 0}
		}
	}
	return opts
}

func (f *stagedFirewall) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	answer := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	elem := func(e map[string]string, k string) string {
		if v, ok := e[k]; ok {
			return v
		}
		return "0"
	}
	p := r.URL.Path
	switch {
	case p == "/api/interfaces/assignment/addItem":
		var body map[string]map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.next++
		id := fmt.Sprintf("opt%d", f.next)
		f.queued[id] = body["interface"]
		if f.stores != "none" {
			f.stored[id] = f.seen(body["interface"])
		}
		answer(map[string]any{"result": "saved", "uuid": id})
	case p == "/api/interfaces/assignment/getItem":
		answer(map[string]any{"interface": map[string]any{"descr": "", "if": map[string]any{"vtnet2": map[string]any{"value": "vtnet2", "selected": 1}}, "enable": "0"}})
	case strings.HasPrefix(p, "/api/interfaces/assignment/getItem/"):
		id := strings.TrimPrefix(p, "/api/interfaces/assignment/getItem/")
		e, ok := f.queued[id]
		if !ok {
			answer([]any{})
			return
		}
		answer(map[string]any{"interface": e})
	case strings.HasPrefix(p, "/api/interfaces/assignment/delItem/"):
		id := strings.TrimPrefix(p, "/api/interfaces/assignment/delItem/")
		delete(f.queued, id)
		delete(f.stored, id)
		answer(map[string]any{"result": "deleted"})
	case p == "/api/interfaces/assignment/reconfigure":
		f.applied++
		for id, e := range f.queued {
			if f.stores != "noapply" {
				f.stored[id] = e
			}
		}
		answer(map[string]any{"status": "ok"})
	case p == "/api/monit/settings/getService":
		answer(map[string]any{"service": map[string]any{"interface": f.offered(func(e map[string]string) bool { return elem(e, "enable") != "0" })}})
	case p == "/api/firewall/filter/getRule":
		answer(map[string]any{"rule": map[string]any{"interface": f.offered(func(e map[string]string) bool { return elem(e, "internal_dynamic") == "0" })}})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// stagedRelease: the assignments, a monit service and a firewall rule as
// the data describes them.
func stagedRelease(s *model.Staged) (*ir.Release, map[string]*model.Model) {
	field := func(name, typ string) *model.Node {
		return &model.Node{Name: name, Kind: model.KindField, Type: typ, BaseType: typ, Shape: model.ShapeString}
	}
	naming := func(filter model.Filter) *model.Node {
		n := field("interface", "InterfaceField")
		n.BaseType, n.Shape = "BaseListField", model.ShapeSelect
		n.Relations = []model.Relation{{Source: "OPNsense.Interfaces.NetworkInterface", Items: "interface", Filters: []model.Filter{filter}}}
		return n
	}
	ifs := &model.Model{Class: `OPNsense\Interfaces\NetworkInterface`, Mount: model.MountMemory, Staged: s, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "interface", Kind: model.KindArray, Children: []*model.Node{field("descr", "TextField"), field("if", "TextField"), field("enable", "BooleanField")}}}}}
	monit := &model.Model{Class: `OPNsense\Monit\Monit`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "service", Kind: model.KindArray, Children: []*model.Node{naming(model.NewFilter("enable", "/^(?!0).*$/"))}}}}}
	rules := &model.Model{Class: `OPNsense\Firewall\Filter`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "rule", Kind: model.KindArray, Children: []*model.Node{naming(model.NewFilter("internal_dynamic", "/^0?$/"))}}}}}
	var eps []*ir.Endpoint
	list := func(m *model.Model, module, ctl, items, noun, wrapper, apply string) {
		for _, k := range []ir.Kind{ir.KindItemGet, ir.KindItemAdd, ir.KindItemDel} {
			action := map[ir.Kind]string{ir.KindItemGet: "get", ir.KindItemAdd: "add", ir.KindItemDel: "del"}[k] + noun
			eps = append(eps, &ir.Endpoint{Path: "/api/" + module + "/" + ctl + "/" + action, Module: module, Controller: ctl, Action: action, Package: "opnsense",
				Kind: k, Source: ir.SourceBaseCall, Wrapper: wrapper, Model: m.Class, ModelPath: items, Apply: apply})
		}
	}
	list(ifs, "interfaces", "assignment", "interface", "Item", "interface", "/api/interfaces/assignment/reconfigure")
	list(monit, "monit", "settings", "service", "Service", "service", "/api/monit/service/reconfigure")
	list(rules, "firewall", "filter", "rule", "Rule", "rule", "/api/firewall/filter/apply")
	return &ir.Release{Endpoints: eps}, map[string]*model.Model{ifs.Class: ifs, monit.Class: monit, rules.Class: rules}
}

// TestStagedCheck: an assignment added and not applied is offered by the
// firewall rule (its filter needs only what the add stores) and not by
// monit (enable, stored by the apply), both after the apply: ok. A
// firewall that stores everything at once, or nothing, or whose apply
// stores nothing, refutes the data;
// a form nobody reviewed is skipped. The entry is deleted again.
func TestStagedCheck(t *testing.T) {
	reviewed := &model.Staged{Items: "interface", Config: "interfaces", AddStores: []string{"descr", "if"}, SetStores: []string{"descr", "lock"}}
	for _, c := range []struct {
		stores string
		staged *model.Staged
		want   Status
		find   string
	}{
		{"", reviewed, StatusOK, ""},
		{"all", reviewed, StatusMismatch, "monit/settings/addService interface offers opt1 before the apply"},
		{"none", reviewed, StatusMismatch, "firewall/filter/addRule interface does not offer opt1 before the apply"},
		{"noapply", reviewed, StatusMismatch, "monit/settings/addService interface does not offer opt1 after the apply"},
		{"", &model.Staged{Items: "interface", Config: "interfaces", Unreviewed: `OPNsense\Interfaces\NetworkInterface::serializeToConfig 1`}, StatusSkipped, ""},
	} {
		f := &stagedFirewall{stores: c.stores, stored: map[string]map[string]string{}, queued: map[string]map[string]string{}}
		srv := httptest.NewTLSServer(f)
		cl, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
		if err != nil {
			t.Fatal(err)
		}
		cl.HTTP = srv.Client()
		rel, models := stagedRelease(c.staged)
		w := newWriter(cl, rel, models, map[string]bool{"opnsense": true})
		fams, keys := cycleFamilies(rel, models, map[string]bool{"opnsense": true})
		out := w.stagedChecks(fams, keys)
		srv.Close()
		if len(out) != 1 {
			t.Fatalf("%s: %d results, want one (the assignments only)", c.stores, len(out))
		}
		r := out[0]
		if r.Check != CheckStaged || r.Path != "/api/interfaces/assignment/addItem" || r.Status != c.want ||
			c.find != "" && !slices.ContainsFunc(r.Findings, func(s string) bool { return strings.HasPrefix(s, c.find) }) {
			t.Errorf("%s %v: %s %s, findings %q, notes %q", c.stores, c.staged.Unreviewed != "", r.Check, r.Status, r.Findings, r.Notes)
		}
		if c.want == StatusOK && (!slices.Equal(r.Steps, []string{"add", "offered-before-apply", "apply", "offered-after-apply"}) || len(r.Notes) != 2) {
			t.Errorf("steps %v, notes %q", r.Steps, r.Notes)
		}
		if len(f.queued)+len(f.stored) != 0 {
			t.Errorf("%s: left behind %v", c.stores, f.queued)
		}
	}
}
