// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// TestApplyOthers: a follow-up of a model reaches the lists in the sections
// its producer reads and the settings when they hold a value of such a
// section, not other lists; its conditions name the consumer's settings
// resource, and one whose model no settings resource describes is dropped.
func TestApplyOthers(t *testing.T) {
	field := &model.Node{Name: "enabled", Kind: model.KindField}
	kea := &model.Model{Class: `OPNsense\Kea\KeaDhcpv4`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "general", Kind: model.KindContainer, Children: []*model.Node{field}},
		{Name: "reservations", Kind: model.KindContainer, Children: []*model.Node{{Name: "reservation", Kind: model.KindArray, Children: []*model.Node{field}}}},
		{Name: "ha_peers", Kind: model.KindContainer, Children: []*model.Node{{Name: "peer", Kind: model.KindArray}}},
	}}, FollowUps: []model.FollowUp{
		{Sections: []string{"general", "reservations"}, Apply: "/api/unbound/service/reconfigure", Because: "kea_staticmap (static_mapping)",
			When: []model.Cond{{Class: `OPNsense\Unbound\Unbound`, Field: "general.regdhcpstatic", Value: "1"}}},
		{Sections: []string{"reservations"}, Apply: "/api/other/service/reconfigure", Because: "x",
			When: []model.Cond{{Class: `OPNsense\Gone\Gone`, Field: "enabled", Value: "1"}}},
	}}
	paths := func(a []*ApplyOther) (out []string) {
		for _, o := range a {
			out = append(out, o.Path)
		}
		return out
	}
	if got := paths(applyOthers(kea, "entries", "reservations.reservation")); len(got) != 2 {
		t.Errorf("reservations: %v, want both", got)
	}
	if got := paths(applyOthers(kea, "entries", "ha_peers.peer")); got != nil {
		t.Errorf("ha peers: %v, want none (not read)", got)
	}
	if got := paths(applyOthers(kea, "settings", "")); len(got) != 1 || got[0] != "/api/unbound/service/reconfigure" {
		t.Errorf("settings: %v, want only the one whose sections hold a setting (general)", got)
	}
	docs := map[string]*Doc{
		"opnsense": {Resources: map[string]*Resource{
			"kea/dhcpv4#reservations.reservation": {Kind: "entries", API: []*API{{Model: kea.Class, ApplyOthers: applyOthers(kea, "entries", "reservations.reservation")}}},
			"unbound/settings":                    {Kind: "settings", API: []*API{{Model: `OPNsense\Unbound\Unbound`}}},
			"unbound/settings#hosts.host":         {Kind: "entries", API: []*API{{Model: `OPNsense\Unbound\Unbound`}}},
		}},
	}
	resolveConditions(docs)
	a := docs["opnsense"].Resources["kea/dhcpv4#reservations.reservation"].API[0].ApplyOthers
	if len(a) != 1 || len(a[0].When) != 1 || a[0].When[0].Resource != "unbound/settings" || a[0].When[0].Field != "general.regdhcpstatic" || a[0].When[0].Equals != "1" {
		t.Errorf("resolved: %+v, want Unbound's settings resource; the unresolvable one dropped", a)
	}
}
