// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// TestRowsOnModel: a field its controller treats as rows gets their members
// from the list they are stored in, and the set says that replaced rows stay.
// A member the model does not know leaves the field as it is.
func TestRowsOnModel(t *testing.T) {
	for _, c := range []struct {
		members []string
		shape   model.Shape
	}{{[]string{"action", "network"}, model.ShapeRows}, {[]string{"network", "other"}, model.ShapeString}} {
		field := func(name string) *model.Node {
			return &model.Node{Name: name, Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString}
		}
		action := field("action")
		def := "deny"
		action.Shape, action.Default, action.Gaps = model.ShapeSelect, &def, []gap.Gap{gap.New(gap.CustomReadShape, "x"), gap.New(gap.OptionsDynamic, "x")}
		m := &model.Model{Class: `OPNsense\Demo\Demo`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
			{Name: "acl", Kind: model.KindArray, Children: []*model.Node{field("data"), field("name")}},
			{Name: "acl_item", Kind: model.KindArray, Children: []*model.Node{field("network"), action, field("unused")}}}}}
		const ctl = `OPNsense\Demo\Api\SettingsController`
		rows := &controller.Rows{Key: "acl", Field: "data", Items: "acl_item", Fields: c.members}
		act := func(name, fn string) *controller.Action {
			return &controller.Action{Name: name, DeclaredIn: ctl, Lines: 3, Calls: []controller.BaseCall{{Func: fn, Key: "acl", Path: "acl", Rows: rows}}}
		}
		eps := Build([]*model.Model{m}, []*controller.Controller{{Class: ctl, Module: "demo", Name: "settings", ModelClass: m.Class,
			Actions: []*controller.Action{act("getAcl", "getBase"), act("addAcl", "addBase"), act("setAcl", "setBase")}}}, nil)

		data := m.Find("acl").Children[0]
		if data.Shape != c.shape || (data.Rows != nil) != (c.shape == model.ShapeRows) || m.Find("acl").Children[1].Rows != nil {
			t.Errorf("%v: shape %s, rows %v", c.members, data.Shape, data.Rows)
		}
		for _, e := range eps {
			if want := e.Kind == KindItemSet && c.shape == model.ShapeRows; gap.Has(e.Gaps, gap.RowsLeft) != want {
				t.Errorf("%v %s: rows-left %v, want %v", c.members, e.Path, !want, want)
			}
		}
		if data.Rows == nil {
			continue
		}
		// shown as plain strings without a default; the list itself keeps both
		ms := data.Rows.Members()
		if len(ms) != 2 || ms[1].Name != "action" || ms[1].Shape != model.ShapeString || ms[1].Default != nil ||
			gap.Has(ms[1].Gaps, gap.CustomReadShape) || !gap.Has(ms[1].Gaps, gap.OptionsDynamic) {
			t.Errorf("members %+v", ms)
		}
		if action.Shape != model.ShapeSelect || action.Default == nil || len(action.Gaps) != 2 {
			t.Errorf("the list's own field changed: %+v", action)
		}
	}
}
