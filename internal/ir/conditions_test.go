// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// A condition about a field of the entry holds only for releases that have it.
func TestConditionsOfRelease(t *testing.T) {
	entry := &model.Node{Name: "subnet4", Kind: model.KindArray, Children: []*model.Node{{Name: "subnet", Kind: model.KindField}}}
	m := &model.Model{Class: `OPNsense\Kea\KeaDhcpv4`, Root: &model.Node{Children: []*model.Node{entry}}}
	count := func() int {
		e := &Endpoint{Path: "/api/kea/dhcpv4/addSubnet", Kind: KindItemAdd, Model: m.Class, ModelPath: "subnet4"}
		del := &Endpoint{Path: "/api/zerotier/network/del", Kind: KindItemDel, Model: "x"}
		addConditions([]*Endpoint{e, del}, map[string]*model.Model{`opnsense\kea\keadhcpv4`: m})
		if len(del.Requires) != 1 {
			t.Errorf("a condition about settings alone needs no field of the entry: %v", del.Requires)
		}
		return len(e.Requires)
	}
	if n := count(); n != 0 {
		t.Errorf("without the field: %d", n)
	}
	entry.Children = append(entry.Children, &model.Node{Name: "interface", Kind: model.KindField})
	if n := count(); n != 1 {
		t.Errorf("with the field: %d", n)
	}
}
