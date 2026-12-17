// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"reflect"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
)

// Fields that go and come as one value: the request has the value in their
// place, the answer is read back into them, and the key is no longer called
// unknown.
func TestJoins(t *testing.T) {
	get := &Endpoint{Path: "/api/interfaces/vip_settings/getItem", Kind: KindItemGet, Wrapper: "vip", Adds: []string{"network"}}
	set := &Endpoint{Path: "/api/interfaces/vip_settings/setItem", Kind: KindItemSet, Wrapper: "vip",
		Gaps: []gap.Gap{gap.New(gap.OverlayUnknown, "x"), gap.New(gap.CustomLogic, "y")}}
	other := &Endpoint{Path: "/api/interfaces/vlan_settings/setItem", Kind: KindItemSet, Wrapper: "vlan"}
	addJoins([]*Endpoint{get, set, other})
	if get.Adds != nil || len(set.Gaps) != 1 || len(set.Joins) != 1 || other.Joins != nil {
		t.Fatalf("get adds %v, set gaps %v, joins %v, other %v", get.Adds, set.Gaps, set.Joins, other.Joins)
	}
	for _, tc := range []struct{ fields, sent map[string]any }{
		{map[string]any{"subnet": "192.0.2.1", "subnet_bits": "24", "descr": "a"}, map[string]any{"network": "192.0.2.1/24", "descr": "a"}},
		{map[string]any{"subnet": "fe80::10", "subnet_bits": "64"}, map[string]any{"network": "fe80::10/64"}},
		{map[string]any{"subnet": "", "subnet_bits": ""}, map[string]any{"network": ""}},
	} {
		if got := set.Request(tc.fields); !reflect.DeepEqual(got, map[string]any{"vip": tc.sent}) {
			t.Errorf("%v is sent as %v", tc.fields, got)
		}
		if got := get.Split(tc.sent); !reflect.DeepEqual(got, tc.fields) {
			t.Errorf("%v is read as %v", tc.sent, got)
		}
	}
	if got := set.Request(map[string]any{"descr": "a"}); !reflect.DeepEqual(got, map[string]any{"vip": map[string]any{"descr": "a"}}) {
		t.Errorf("without the fields: %v", got)
	}
	if set.Named("network") != "subnet" || set.Named("descr") != "descr" {
		t.Error("a message about the joined value is not about its first field")
	}
}
