// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"reflect"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// TestEffectOf: what a rule of a delete's code does to a field, as measured
// on 26.7.11p3 (2026-12-25): delBase's check finds only the uuid directly in
// an entry of a model under its own node; a whole-text comparison refuses
// a field with several values only while the deleted entry is its only one
// (an IPsec local's certs: refused alone, kept beside another); the
// assignment's apply deletes a rule on the interface alone and removes it
// from a rule on several; the first rule that applies counts.
func TestEffectOf(t *testing.T) {
	uuidRef := referring{class: "M", items: "a.b", field: "ref", cfgList: "M.a.b", mvc: true}
	byName := uuidRef
	byName.key = "name"
	legacy := uuidRef
	legacy.mvc = false
	certs := referring{class: "S", items: "locals.local", field: "certs", cfgList: "OPNsense.Swanctl.locals.local", key: "refid", multiple: true}
	userCert := referring{class: "U", items: "user", field: "cert", cfgList: "system.user", key: "refid"}
	ruleIf := referring{class: "F", items: "rules.rule", field: "interface", cfgList: "OPNsense.Firewall.Filter.rules.rule", multiple: true}
	snatIf := ruleIf
	snatIf.multiple = false
	gw := referring{class: "F", items: "rules.rule", field: "gateway", cfgList: "OPNsense.Firewall.Filter.rules.rule", key: "name"}
	reply := gw
	reply.field = "replyto"
	required := referring{class: "R", items: "virtualserver", field: "transport_table", cfgList: "OPNsense.relayd.virtualserver", required: true}
	optional := required
	optional.required = false
	cert := model.Rule{Effect: model.EffectRefused, Lists: []string{"*"}, Key: "refid", Exact: true, Except: []string{"cert", "system.user"}}
	clean := model.Rule{Effect: model.EffectDeleted, Else: model.EffectCleared, Apply: true, Lists: []string{"OPNsense.Firewall.Filter.rules.rule"}, Fields: []string{"interface"}}
	group := model.Rule{Effect: model.EffectRefused, Lists: []string{"*"}, Leaf: "gateway", Key: "name", Exact: true}
	relayd := model.Rule{Effect: model.EffectCleared, RefusesEmpty: true, Lists: []string{"*"}, Fields: []string{"transport_table"}}
	member := model.Rule{Effect: model.EffectDeleted, Lists: []string{"*"}, Key: "refid"}
	for _, c := range []struct {
		name  string
		rules []model.Rule
		f     referring
		want  FieldEffect
	}{
		{"uuid in an entry", []model.Rule{model.BaseRule}, uuidRef, FieldEffect{Effect: model.EffectRefused}},
		{"by name", []model.Rule{model.BaseRule}, byName, FieldEffect{Effect: model.EffectKept}},
		{"legacy list", []model.Rule{model.BaseRule}, legacy, FieldEffect{Effect: model.EffectKept}},
		{"no rule", nil, uuidRef, FieldEffect{Effect: model.EffectKept}},
		{"whole text, several values", []model.Rule{cert}, certs, FieldEffect{Effect: model.EffectRefused, OnlyValue: true, Otherwise: model.EffectKept}},
		{"whole text, then a member", []model.Rule{cert, member}, certs, FieldEffect{Effect: model.EffectRefused, OnlyValue: true, Otherwise: model.EffectDeleted}},
		{"left out", []model.Rule{cert}, userCert, FieldEffect{Effect: model.EffectKept}},
		{"apply, several", []model.Rule{clean}, ruleIf, FieldEffect{Effect: model.EffectDeleted, OnlyValue: true, Otherwise: model.EffectCleared, Apply: true}},
		{"apply, one", []model.Rule{clean}, snatIf, FieldEffect{Effect: model.EffectDeleted, Apply: true}},
		{"leaf", []model.Rule{group}, gw, FieldEffect{Effect: model.EffectRefused}},
		{"other leaf", []model.Rule{group}, reply, FieldEffect{Effect: model.EffectKept}},
		{"required left empty", []model.Rule{relayd}, required, FieldEffect{Effect: model.EffectRefused, OnlyValue: true, Otherwise: model.EffectCleared}},
		{"optional cleared", []model.Rule{relayd}, optional, FieldEffect{Effect: model.EffectCleared}},
		{"first counts", []model.Rule{member, cert}, certs, FieldEffect{Effect: model.EffectDeleted}},
	} {
		got := effectOf(c.rules, c.f)
		c.want.Model, c.want.Items, c.want.Field = c.f.class, c.f.items, c.f.field
		if got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// TestCompleteInUse: the gateway's delete on 26.7.11 states, for every field
// naming a gateway: refused by an assignment's IPv4 gateway and a static
// route, kept by its IPv6 gateway and a firewall rule's gateway (measured
// 2026-12-25); delBase's check counts only where the class switches it on;
// a referrer the code handles and a field stored in the deleted entries
// come first; a delete whose code was not reviewed says nothing and has the
// gap in-use-unknown.
func TestCompleteInUse(t *testing.T) {
	gwRel := []model.Relation{{Source: "OPNsense.Routing.Gateways", Items: "gateway_item", Key: "name"}}
	uuidRel := []model.Relation{{Source: "OPNsense.Routing.Gateways", Items: "gateway_item"}}
	field := func(name string, rels []model.Relation) *model.Node {
		return &model.Node{Name: name, Kind: model.KindField, Relations: rels}
	}
	list := func(name, entry string, fields ...*model.Node) *model.Node {
		n := &model.Node{Name: entry, Kind: model.KindArray, Children: fields}
		if name == "" {
			return n
		}
		return &model.Node{Name: name, Kind: model.KindContainer, Children: []*model.Node{n}}
	}
	stored := field("servers", uuidRel)
	stored.StoredIn = "peers of the gateway"
	models := map[string]*model.Model{
		`opnsense\routing\gateways`: {Class: `OPNsense\Routing\Gateways`, Mount: "//OPNsense/Gateways",
			Root: &model.Node{Children: []*model.Node{list("", "gateway_item")}}},
		`opnsense\interfaces\networkinterface`: {Class: `OPNsense\Interfaces\NetworkInterface`, Mount: ":memory:", Staged: &model.Staged{Items: "interface", Config: "interfaces"},
			Root: &model.Node{Children: []*model.Node{list("", "interface", field("gateway", gwRel), field("gatewayv6", gwRel))}}},
		`opnsense\routes\route`: {Class: `OPNsense\Routes\Route`, Mount: "//staticroutes",
			Root: &model.Node{Children: []*model.Node{list("", "route", field("gateway", gwRel))}}},
		// on a legacy list (/nat/rule+): delBase's check does not find its uuid
		`opnsense\firewall\dnat`: {Class: `OPNsense\Firewall\DNat`, Mount: "/nat/rule+",
			Root: &model.Node{Children: []*model.Node{list("", "rule", field("gw", uuidRel))}}},
		`opnsense\firewall\filter`: {Class: `OPNsense\Firewall\Filter`, Mount: "//OPNsense/Firewall/Filter",
			Root: &model.Node{Children: []*model.Node{list("rules", "rule", field("gateway", gwRel), field("byuuid", uuidRel), stored, field("handled", uuidRel))}}},
	}
	check := &model.DeleteCheck{Base: true, Referrers: true, Note: "n", Rules: []model.Rule{
		{Effect: model.EffectRefused, Lists: []string{"interfaces"}, Fields: []string{"gateway"}, Key: "name", Exact: true},
		{Effect: model.EffectRefused, Lists: []string{"staticroutes.route"}, Fields: []string{"gateway"}, Key: "name", Exact: true},
	}}
	handled := controller.Referrer{Model: `OPNsense\Firewall\Filter`, Items: "rules.rule", Field: "handled", Effect: model.EffectDeleted}
	del := &Endpoint{Model: `OPNsense\Routing\Gateways`, ModelPath: "gateway_item",
		del: &deletion{check: check, known: true, refuses: true, referrers: []controller.Referrer{handled}}}
	unknown := &Endpoint{Model: `OPNsense\Routing\Gateways`, ModelPath: "gateway_item", del: &deletion{form: "f00"}}
	completeInUse([]*Endpoint{del, unknown}, models)
	fe := func(m, items, field, eff string) FieldEffect {
		return FieldEffect{Model: m, Items: items, Field: field, Effect: eff}
	}
	want := &InUse{Note: "n", Fields: []FieldEffect{
		fe(`OPNsense\Firewall\DNat`, "rule", "gw", model.EffectKept),
		fe(`OPNsense\Firewall\Filter`, "rules.rule", "byuuid", model.EffectRefused),
		fe(`OPNsense\Firewall\Filter`, "rules.rule", "gateway", model.EffectKept),
		fe(`OPNsense\Firewall\Filter`, "rules.rule", "handled", model.EffectDeleted),
		fe(`OPNsense\Firewall\Filter`, "rules.rule", "servers", model.EffectCleared),
		fe(`OPNsense\Interfaces\NetworkInterface`, "interface", "gateway", model.EffectRefused),
		fe(`OPNsense\Interfaces\NetworkInterface`, "interface", "gatewayv6", model.EffectKept),
		fe(`OPNsense\Routes\Route`, "route", "gateway", model.EffectRefused),
	}}
	if !reflect.DeepEqual(del.InUse, want) {
		t.Errorf("got %+v", del.InUse)
	}
	if got, ok := del.InUse.Effect(`opnsense.routes.route`, "route", "gateway"); !ok || got.Effect != model.EffectRefused {
		t.Errorf("effect: %+v %v", got, ok)
	}
	if _, ok := del.InUse.Effect(`OPNsense\Routes\Route`, "route", "other"); ok {
		t.Error("a field the data does not name has an effect")
	}
	if unknown.InUse != nil || !gap.Has(unknown.Gaps, gap.InUseUnknown) {
		t.Errorf("unreviewed: %+v %v", unknown.InUse, unknown.Gaps)
	}
	// without the class's check the uuid field keeps the reference; the
	// referrer the code reads counts only where the review says so
	check.Referrers = false
	del.del.refuses = false
	completeInUse([]*Endpoint{del}, models)
	if f, _ := del.InUse.Effect(`OPNsense\Firewall\Filter`, "rules.rule", "byuuid"); f.Effect != model.EffectKept {
		t.Errorf("without the check: %+v", f)
	}
	if f, _ := del.InUse.Effect(`OPNsense\Firewall\Filter`, "rules.rule", "handled"); f.Effect != model.EffectKept {
		t.Errorf("referrer not reviewed: %+v", f)
	}
}

// TestDeletionOf: the lists a delete's code handles get the controller's
// model where the code names none; without the code index nothing is
// described.
func TestDeletionOf(t *testing.T) {
	c := &controller.Controller{ModelClass: `OPNsense\Unbound\Unbound`, DelRefuses: true}
	a := &controller.Action{Name: "delHostOverride", DeclaredIn: `OPNsense\Unbound\Api\SettingsController`, Referrers: []controller.Referrer{
		{Items: "aliases.alias", Field: "host", Effect: model.EffectDeleted},
		{Model: `OPNsense\Wireguard\Server`, Items: "servers.server", Field: "peers", Effect: model.EffectCleared},
	}}
	d := deletionOf(c, a, nil)
	want := []controller.Referrer{
		{Model: `OPNsense\Unbound\Unbound`, Items: "aliases.alias", Field: "host", Effect: model.EffectDeleted},
		{Model: `OPNsense\Wireguard\Server`, Items: "servers.server", Field: "peers", Effect: model.EffectCleared},
	}
	if !reflect.DeepEqual(d.referrers, want) || !d.refuses || d.known || d.check != nil {
		t.Errorf("got %+v", d)
	}
}
