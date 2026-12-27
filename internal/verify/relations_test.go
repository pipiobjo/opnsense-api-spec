// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// relatedInstance has zones and items. An item names one zone, and several
// outer ones in the order written. A zone an item names cannot be deleted.
type relatedInstance struct {
	fault string
	n     int
	zones map[string]map[string]string
	items map[string]map[string]string
}

func (f *relatedInstance) offered(field string) []string {
	var out []string
	for id, z := range f.zones {
		if field == "one" || z["type"] == "outer" {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func (f *relatedInstance) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	part := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/x/settings/"), "/")
	id := ""
	if len(part) > 1 {
		id = part[1]
	}
	var in map[string]map[string]string
	if r.Method == "POST" {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}
	failed := func(k, msg string) {
		reply(map[string]any{"result": "failed", "validations": map[string]string{k: msg}})
	}
	store := func(list map[string]map[string]string, vals map[string]string) {
		if id == "" {
			f.n++
			id = "id" + strconv.Itoa(f.n)
			list[id] = map[string]string{}
		}
		for k, v := range vals {
			list[id][k] = v
		}
		reply(map[string]string{"result": "saved", "uuid": id})
	}
	switch part[0] {
	case "getZone":
		typ := map[string]any{}
		for _, k := range []string{"inner", "outer"} {
			typ[k] = map[string]any{"value": k, "selected": map[bool]int{k == "inner": 1}[true]}
		}
		reply(map[string]any{"zone": map[string]any{"name": "", "type": typ}})
	case "addZone":
		name := in["zone"]["name"]
		for _, z := range f.zones {
			if z["name"] == name {
				name = ""
			}
		}
		if name == "" {
			failed("zone.name", "unique and required")
			return
		}
		store(f.zones, in["zone"])
	case "delZone":
		for _, it := range f.items {
			if strings.Contains(it["one"]+","+it["many"], id) {
				w.WriteHeader(500)
				reply(map[string]string{"errorMessage": "in use"})
				return
			}
		}
		delete(f.zones, id)
		reply(map[string]string{"result": "deleted"})
	case "getItem":
		sel := func(field string) orderedChoice {
			have := strings.Split(f.items[id][field], ",")
			out := orderedChoice{}
			if field == "many" && f.fault != "sorts" {
				for _, k := range have {
					if k != "" {
						out = append(out, choice{k, true})
					}
				}
			}
			for _, k := range f.offered(field) {
				if !slices.ContainsFunc(out, func(c choice) bool { return c.key == k }) {
					out = append(out, choice{k, slices.Contains(have, k)})
				}
			}
			return out
		}
		reply(map[string]any{"item": map[string]any{"description": f.items[id]["description"], "one": sel("one"), "many": sel("many")}})
	case "addItem", "setItem":
		for _, k := range []string{"one", "many"} {
			v := in["item"][k]
			if v == "" {
				continue
			}
			keys := strings.Split(v, ",")
			if k == "one" && len(keys) > 1 && f.fault != "takes two" {
				failed("item.one", "one only")
				return
			}
			for _, key := range keys {
				if !slices.Contains(f.offered(k), key) && f.fault != "takes any" {
					failed("item."+k, "not in list")
					return
				}
			}
		}
		if f.fault == "drops" {
			delete(in["item"], "one")
		}
		store(f.items, in["item"])
	case "delItem":
		delete(f.items, id)
		reply(map[string]string{"result": "deleted"})
	default:
		http.NotFound(w, r)
	}
}

type choice struct {
	key      string
	selected bool
}

// orderedChoice is a select map in this order (encoding/json sorts keys).
type orderedChoice []choice

func (o orderedChoice) MarshalJSON() ([]byte, error) {
	var b strings.Builder
	b.WriteString("{")
	for i, c := range o {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(strconv.Quote(c.key) + `:{"value":"x","selected":` + map[bool]string{true: "1", false: "0"}[c.selected] + "}")
	}
	b.WriteString("}")
	return []byte(b.String()), nil
}

func relatedRun(t *testing.T, fault string) (cycle, probe *Result, f *relatedInstance) {
	t.Helper()
	f = &relatedInstance{fault: fault, zones: map[string]map[string]string{}, items: map[string]map[string]string{}}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	c, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	text := func(name string) *model.Node {
		return &model.Node{Name: name, Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString}
	}
	rel := func(name string, filters ...model.Filter) *model.Node {
		return &model.Node{Name: name, Kind: model.KindField, Type: "ModelRelationField", BaseType: "BaseListField", Shape: model.ShapeSelect,
			Rules: &model.Limits{Offered: true}, Relations: []model.Relation{{Source: "M", Items: "zones", Filters: filters}}}
	}
	many := rel("many", model.Filter{Field: "type", PHP: "/^outer$/", Pattern: "^outer$"})
	many.Multiple, many.List = true, &model.List{Separator: ",", Ordered: true}
	mdl := &model.Model{Class: "M", Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "zones", Kind: model.KindArray, Children: []*model.Node{text("name"),
			{Name: "type", Kind: model.KindField, Type: "OptionField", BaseType: "BaseListField", Shape: model.ShapeSelect,
				Options: []model.Option{{Value: "inner"}, {Value: "outer"}}}}},
		{Name: "items", Kind: model.KindArray, Children: []*model.Node{text("description"), rel("one"), many}},
	}}}
	var eps []*ir.Endpoint
	for _, l := range []struct{ name, wrap, path string }{{"Zone", "zone", "zones"}, {"Item", "item", "items"}} {
		for _, a := range []struct {
			do   string
			kind ir.Kind
		}{{"get", ir.KindItemGet}, {"add", ir.KindItemAdd}, {"del", ir.KindItemDel}, {"set", ir.KindItemSet}} {
			if l.name == "Zone" && a.do == "set" {
				continue
			}
			ep := &ir.Endpoint{Path: "/api/x/settings/" + a.do + l.name, Module: "x", Controller: "settings", Package: "p",
				Kind: a.kind, Source: ir.SourceBaseCall, Wrapper: l.wrap, Model: "M", ModelPath: l.path}
			if l.name == "Zone" && a.do == "del" {
				// the instance refuses a zone an item names
				ep.InUse = &ir.InUse{Fields: []ir.FieldEffect{{Model: "M", Items: "items", Field: "many", Effect: model.EffectRefused},
					{Model: "M", Items: "items", Field: "one", Effect: model.EffectRefused}}}
			}
			eps = append(eps, ep)
		}
	}
	for _, r := range writeCycles(c, &ir.Release{Endpoints: eps}, map[string]*model.Model{"M": mdl}, map[string]bool{"p": true}) {
		switch r.Path + " " + string(r.Check) {
		case "/api/x/settings/addItem " + string(CheckWriteCycle):
			cycle = r
		case "/api/x/settings/setItem " + string(CheckFieldProbe):
			probe = r
		}
	}
	if cycle == nil || probe == nil {
		t.Fatal("no results for the items")
	}
	return cycle, probe, f
}

// Claim: a field that names entries of another list is tried although the
// firewall has none: two are created, also where only some are offered, the
// field takes one or both as described and keeps their order, and nothing is
// left behind.
func TestRelatedEntries(t *testing.T) {
	cycle, probe, f := relatedRun(t, "")
	if cycle.Status != StatusOK || probe.Status != StatusOK {
		t.Fatalf("cycle %s %v, probe %s %v", cycle.Status, cycle.Findings, probe.Status, probe.Findings)
	}
	if got := ConfirmedFields(probe.Probes); !slices.Contains(got, "one") || !slices.Contains(got, "many") {
		t.Errorf("confirmed %v", got)
	}
	for field, claim := range map[string]Claim{"one": ClaimSingle, "many": ClaimMultiple} {
		if !slices.ContainsFunc(probe.Probes, func(p Probe) bool { return p.Field == field && p.Claim == claim && p.Outcome == OutcomeAgreed }) {
			t.Errorf("%s: %s not tried", field, claim)
		}
	}
	if !slices.Contains(cycle.Steps, "list-order") {
		t.Errorf("order not tried: %v %v", cycle.Steps, cycle.Notes)
	}
	if len(f.zones)+len(f.items) != 0 {
		t.Errorf("left behind: %v %v", f.zones, f.items)
	}
}

func TestRelatedEntriesFaults(t *testing.T) {
	for fault, want := range map[string]string{
		"takes two": "one=", "takes any": notAnOption, "drops": "one=", "sorts": "list order of many",
	} {
		cycle, probe, _ := relatedRun(t, fault)
		if all := strings.Join(append(slices.Clone(cycle.Findings), probe.Findings...), "; "); !strings.Contains(all, want) {
			t.Errorf("%s: want %q in findings: %s", fault, want, all)
		}
	}
}

// Claim: an entry created for a relation passes its filters; a value of the
// sample that passes stays.
func TestFilterNeed(t *testing.T) {
	entry := &model.Node{Kind: model.KindArray, Children: []*model.Node{
		{Name: "enabled", Kind: model.KindField, BaseType: "BooleanField"},
		{Name: "type", Kind: model.KindField, Shape: model.ShapeSelect, Options: []model.Option{{Value: "host"}, {Value: "external"}}},
		{Name: "name", Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString},
	}}
	on := model.Filter{Field: "enabled", PHP: "/^(?!0).*$/"}
	ext := model.Filter{Field: "type", Pattern: "^[Ee]xternal.*"}
	open := model.Filter{Field: "name", PHP: "/^(?!bogons$).*/"} // not in Go's syntax
	got := filterNeed([]model.Filter{on, ext, open}, entry, nil)
	if got == nil || len(got.Values) != 2 || got.Values["enabled"] != "1" || got.Values["type"] != "external" {
		t.Errorf("got %+v", got)
	}
	if got := filterNeed([]model.Filter{{Field: "type", Pattern: "host|external"}}, entry, map[string]string{"type": "external"}); got != nil {
		t.Errorf("the sample's value passes: %+v", got)
	}
	if got := filterNeed(nil, entry, nil); got != nil {
		t.Errorf("no filter: %+v", got)
	}
}

// Claim: a filter that is part of a value gets a whole one the field takes.
func TestFilterNeedWholeValue(t *testing.T) {
	entry := &model.Node{Kind: model.KindArray, Children: []*model.Node{{Name: "bind", Kind: model.KindField, Type: "CSVListField",
		BaseType: "BaseSetField", Shape: model.ShapeSelect, Rules: &model.Limits{Pattern: `^unix@[0-9a-z]+$`}}}}
	if got := filterNeed([]model.Filter{{Field: "bind", Pattern: "unix@"}}, entry, nil); got == nil || got.Values["bind"] != "unix@ct1" {
		t.Errorf("got %+v", got)
	}
}

// Claim: of a relation whose class offers fewer entries than it takes, an
// offered one is tried and nothing is claimed about the others.
func TestGroupedRelationProbed(t *testing.T) {
	n := &model.Node{Name: "list", Kind: model.KindField, Type: "GroupedModelRelationField", BaseType: "BaseListField", Shape: model.ShapeSelect,
		Relations: []model.Relation{{Source: "M", Items: "lists"}}, Gaps: []gap.Gap{{Code: gap.CustomReadShape}}}
	if fs := probeFields(&model.Node{Children: []*model.Node{n}}, ""); len(fs) != 1 {
		t.Fatalf("not probed: %v", fs)
	}
	ps, _ := probes("list", n, []string{"", "a", "b"})
	var offered []string
	for _, p := range ps {
		switch p.Claim {
		case ClaimOffered:
			offered = append(offered, p.Value)
		case ClaimNotOffered:
			t.Errorf("claims that %q is refused", p.Value)
		}
	}
	if !slices.Equal(offered, []string{"a"}) {
		t.Errorf("offered tried: %v", offered)
	}
}

// Claim: a model kept in memory only is not written: its set answers "saved"
// and stores nothing, so neither agreement nor difference says anything.
func TestFormIsNotWritten(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { t.Errorf("asked for %s", r.URL.Path) }))
	defer srv.Close()
	c, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	m := &model.Model{Class: "M", Mount: model.MountMemory, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "on", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField", Shape: model.ShapeString}}}}
	ep := func(do string, kind ir.Kind) *ir.Endpoint {
		return &ir.Endpoint{Path: "/api/x/form/" + do, Module: "x", Controller: "form", Package: "p", Kind: kind, Wrapper: "f", Model: "M"}
	}
	rs := settingsWriteBacks(c, &ir.Release{Endpoints: []*ir.Endpoint{ep("get", ir.KindModelGet), ep("set", ir.KindModelSet)}},
		map[string]*model.Model{"M": m}, map[string]bool{"p": true})
	if len(rs) != 2 {
		t.Fatalf("%d results", len(rs))
	}
	for _, r := range rs {
		if r.Status != StatusSkipped || !slices.Equal(r.Findings, []string{formOnly}) {
			t.Errorf("%s: %s %v", r.Check, r.Status, r.Findings)
		}
	}
}

// Claim: the entries created for a field are tried before those the firewall
// has: a rule can refuse one of these, and their order is chance.
func TestOwnEntriesFirst(t *testing.T) {
	tg := target{own: map[string][]string{"tests": {"x", "c"}}}
	if got := tg.ownFirst("tests", []string{"a", "b", "c", "x"}); !slices.Equal(got, []string{"x", "c", "a", "b"}) {
		t.Errorf("got %v", got)
	}
	if got := tg.ownFirst("other", []string{"a"}); !slices.Equal(got, []string{"a"}) {
		t.Errorf("got %v", got)
	}
	// fields naming interface assignments take one order, the spare first,
	// whatever was made for each (a bridge's stp and members pick the same)
	ifs := &model.Node{Relations: []model.Relation{{Source: "OPNsense.Interfaces.NetworkInterface", Items: "interface"}}}
	tg.own["stp"] = []string{"opt4", "opt5"}
	if got := tg.probeOrder("stp", ifs, []string{"lan", "opt2", "opt4", "opt5", "opt1"}); !slices.Equal(got, []string{"opt1", "opt2", "opt4", "opt5"}) {
		t.Errorf("assignments: got %v", got)
	}
	if got := tg.probeOrder("tests", &model.Node{}, []string{"a", "b", "c", "x"}); !slices.Equal(got, []string{"x", "c", "a", "b"}) {
		t.Errorf("others: got %v", got)
	}
}

// TestGatewayValues: a gateway made as a prerequisite lies beyond WAN's
// network with an address and a monitor of its own each time (a second
// gateway with the same monitor is refused, measured on 26.7.11p3); an
// interface a filter asks for stays; IPv6 gets IPv6 addresses.
func TestGatewayValues(t *testing.T) {
	gw := sourceValues[model.ClassKey(`OPNsense\Routing\Gateways`)]
	a, b := gw(map[string]string{}), gw(map[string]string{"ipprotocol": "inet"})
	if a["interface"] != "wan" || a["fargw"] != "1" || a["ipprotocol"] != "inet" || a["gateway"] == b["gateway"] || a["monitor"] == b["monitor"] || a["gateway"] == a["monitor"] {
		t.Errorf("two gateways: %v %v", a, b)
	}
	if c := gw(map[string]string{"interface": "opt1", "ipprotocol": "inet6"}); c["interface"] != "opt1" || !strings.HasPrefix(c["gateway"], "2001:db8::") || c["ipprotocol"] != "" {
		t.Errorf("IPv6 on opt1: %v", c)
	}
}

// TestAssignmentValues: an interface assignment a filter wants with an IPv6
// type (ipaddrv6 dhcp6, 6rd or 6to4, as track6-interface offers it) is made
// with that type through the API's type6; without such a filter nothing is
// added.
func TestAssignmentValues(t *testing.T) {
	ni := sourceValues[model.ClassKey(`OPNsense\Interfaces\NetworkInterface`)]
	if got := ni(map[string]string{"ipaddrv6": "6rd"}); got["type6"] != "dhcp6" || got["ipaddrv6"] != "" {
		t.Errorf("filtered: %v", got)
	}
	if got := ni(map[string]string{"descr": "x"}); got != nil {
		t.Errorf("unfiltered: %v", got)
	}
}
