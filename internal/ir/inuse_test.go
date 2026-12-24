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

// TestInUse: a delete through delBase refuses while its controller's
// delBase does or its own code checks first; the lists its own code handles
// get the controller's model where the code names none; a delete that does
// not check leaves every other entry naming it (kept).
func TestInUse(t *testing.T) {
	c := &controller.Controller{ModelClass: `OPNsense\Unbound\Unbound`, DelRefuses: true}
	a := &controller.Action{Referrers: []controller.Referrer{
		{Items: "aliases.alias", Field: "host", Effect: controller.ReferrerDeleted},
		{Model: `OPNsense\Wireguard\Server`, Items: "servers.server", Field: "peers", Effect: controller.ReferrerCleared},
	}}
	got := inUse(c, a)
	want := &InUse{Refused: true, Referrers: []controller.Referrer{
		{Model: `OPNsense\Unbound\Unbound`, Items: "aliases.alias", Field: "host", Effect: controller.ReferrerDeleted},
		{Model: `OPNsense\Wireguard\Server`, Items: "servers.server", Field: "peers", Effect: controller.ReferrerCleared},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
	if e := got.Handles("opnsense.unbound.unbound", "aliases.alias", "host"); e != controller.ReferrerDeleted {
		t.Errorf("handles: %q", e)
	}
	if e := got.Handles(`OPNsense\Unbound\Unbound`, "aliases.alias", "other"); e != "" {
		t.Errorf("another field: %q", e)
	}
	if u := inUse(&controller.Controller{}, &controller.Action{}); u == nil || u.Refused || !u.Kept {
		t.Errorf("no check: %+v", u)
	}
	if got.Kept {
		t.Errorf("refused and kept: %+v", got)
	}
	// the action's own check refuses, whether or not delBase does
	if u := inUse(&controller.Controller{}, &controller.Action{RefusesInUse: true}); u == nil || !u.Refused {
		t.Errorf("own check: %+v", u)
	}
}

// TestCompleteInUse: a field of another list that names the deleted entry and
// keeps its value in it (a WireGuard client's servers are the servers' peers)
// is cleared with it, listed once and in order; a field stored in its own
// entry is left to Kept; a delete with the gap custom-logic does not say
// Kept, and keeps a refusal its code shows.
func TestCompleteInUse(t *testing.T) {
	field := func(name, storedIn string) *model.Node {
		return &model.Node{Name: name, Kind: model.KindField, StoredIn: storedIn,
			Relations: []model.Relation{{Source: "OPNsense.Wireguard.Server", Items: "servers.server"}}}
	}
	list := func(name, entry string, fields ...*model.Node) *model.Node {
		return &model.Node{Name: name, Kind: model.KindContainer, Children: []*model.Node{{Name: entry, Kind: model.KindArray, Children: fields}}}
	}
	models := map[string]*model.Model{
		`opnsense\wireguard\client`: {Class: `OPNsense\Wireguard\Client`, Root: &model.Node{Children: []*model.Node{
			list("clients", "client", field("servers", "peers of wireguard/server#servers.server"), field("other", ""))}}},
		`opnsense\wireguard\server`: {Class: `OPNsense\Wireguard\Server`, Root: &model.Node{Children: []*model.Node{list("servers", "server")}}},
	}
	own := controller.Referrer{Model: `OPNsense\Wireguard\Server`, Items: "servers.server", Field: "peers", Effect: controller.ReferrerCleared}
	del := &Endpoint{Model: `OPNsense\Wireguard\Server`, ModelPath: "servers.server", InUse: &InUse{Kept: true, Referrers: []controller.Referrer{own}}}
	custom := &Endpoint{Model: `OPNsense\Wireguard\Client`, ModelPath: "clients.client", InUse: &InUse{Refused: true, Kept: true},
		Gaps: []gap.Gap{gap.New(gap.CustomLogic, "test")}}
	other := &Endpoint{Model: `OPNsense\Wireguard\Client`, ModelPath: "clients.client", InUse: &InUse{Kept: true},
		Gaps: []gap.Gap{gap.New(gap.CustomLogic, "test")}}
	completeInUse([]*Endpoint{del, custom, other}, models)
	completeInUse([]*Endpoint{del}, models) // once only
	want := []controller.Referrer{
		{Model: `OPNsense\Wireguard\Client`, Items: "clients.client", Field: "servers", Effect: controller.ReferrerCleared},
		own,
	}
	if !reflect.DeepEqual(del.InUse.Referrers, want) || !del.InUse.Kept {
		t.Errorf("stored referrer: %+v", del.InUse)
	}
	if !custom.InUse.Refused || custom.InUse.Kept || other.InUse.Kept || other.InUse.Refused {
		t.Errorf("custom-logic: %+v, %+v", custom.InUse, other.InUse)
	}
}
