// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"slices"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// A toggle is an operation only where the entry has the field it switches.
func TestBrokenToggles(t *testing.T) {
	list := func(name string, fields ...string) *model.Node {
		n := &model.Node{Name: name, Kind: model.KindArray}
		for _, f := range fields {
			n.Children = append(n.Children, &model.Node{Name: f, Kind: model.KindField})
		}
		return n
	}
	m := &model.Model{Class: `OPNsense\Demo\Demo`, Root: &model.Node{Children: []*model.Node{list("host", "enabled", "name"), list("key", "name")}}}
	good := &Endpoint{Path: "/api/demo/s/toggleHost", Kind: KindItemToggle, Model: m.Class, ModelPath: "host"}
	bad := &Endpoint{Path: "/api/demo/s/toggleKey", Kind: KindItemToggle, Model: m.Class, ModelPath: "key"}
	dropBrokenToggles([]*Endpoint{good, bad}, map[string]*model.Model{`opnsense\demo\demo`: m})
	if good.Kind != KindItemToggle || bad.Kind != KindCustom || len(bad.Gaps) == 0 {
		t.Errorf("with enabled %s, without %s %v", good.Kind, bad.Kind, bad.Gaps)
	}
}

// What a change must send besides the changed fields, and what is always
// overwritten, belongs to the set (or add) it was read for.
func TestRequestNeeds(t *testing.T) {
	peer := &Endpoint{Path: "/api/wireguard/client/setClient", Kind: KindItemSet}
	cert := &Endpoint{Path: "/api/trust/cert/set", Kind: KindItemSet, MayCompute: []string{"crt", "csr", "prv"}}
	other := &Endpoint{Path: "/api/wireguard/server/setServer", Kind: KindItemSet}
	addRequestNeeds([]*Endpoint{peer, cert, other})
	if !slices.Equal(peer.Needs, []string{"servers"}) || other.Needs != nil {
		t.Errorf("needs %v, %v", peer.Needs, other.Needs)
	}
	if cert.Sends["action"] != "manual" || !slices.Equal(cert.MayCompute, []string{"csr"}) || !slices.Equal(cert.Computed, []string{"crt", "prv"}) {
		t.Errorf("certificate: sends %v, may compute %v, computes %v", cert.Sends, cert.MayCompute, cert.Computed)
	}
}

// A name that is made up only when none was sent is no computed field.
func TestTakenWhenSent(t *testing.T) {
	vlan := &model.Node{Name: "vlan", Kind: model.KindArray, Children: []*model.Node{{Name: "tag", Kind: model.KindField}, {Name: "vlanif", Kind: model.KindField}}}
	m := &model.Model{Class: `OPNsense\Interfaces\Vlan`, Root: &model.Node{Children: []*model.Node{vlan}}}
	e := &Endpoint{Path: "/api/interfaces/vlan_settings/setItem", Kind: KindItemSet, Model: m.Class, ModelPath: "vlan", Computed: []string{"vlanif"}}
	markTaken([]*Endpoint{e}, map[string]*model.Model{`opnsense\interfaces\vlan`: m})
	if len(e.Computed) != 0 || !vlan.Children[1].EmptyFilled || vlan.Children[0].EmptyFilled {
		t.Errorf("computed %v, filled when empty: vlanif %v, tag %v", e.Computed, vlan.Children[1].EmptyFilled, vlan.Children[0].EmptyFilled)
	}
}

// Where the controller misspells its model the inherited get and set can only
// fail; its own actions stay.
func TestBrokenModelActions(t *testing.T) {
	ctl := &controller.Controller{Class: `OPNsense\Demo\Api\SettingsController`, Module: "demo", Name: "settings", ModelClass: `OPNsense\Demo\Relay`, ModelBroken: true,
		Actions: []*controller.Action{{Name: "get", DeclaredIn: baseModelCtl}, {Name: "set", DeclaredIn: baseModelCtl}, {Name: "getRelay", DeclaredIn: `OPNsense\Demo\Api\SettingsController`}}}
	eps := Build(nil, []*controller.Controller{ctl})
	if len(eps) != 1 || eps[0].Path != "/api/demo/settings/getRelay" {
		t.Errorf("%d endpoints", len(eps))
	}
}
