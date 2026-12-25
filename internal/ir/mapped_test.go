// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// TestMappedOnModel: a list read as one object is read by GET and shows
// plain text, and the read says that empty values are not shown; its set
// sends the entry under its wrapper. A list of single values keeps the
// shape of its field.
func TestMappedOnModel(t *testing.T) {
	for _, values := range []bool{true, false} {
		host := &model.Node{Name: "host", Kind: model.KindField, Type: "HostnameField", BaseType: "HostnameField", Shape: model.ShapeSelect}
		id := &model.Node{Name: "id", Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString}
		m := &model.Model{Class: `OPNsense\Demo\Demo`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
			{Name: "server", Kind: model.KindArray, Children: []*model.Node{id, host}}}}}
		const ctl = `OPNsense\Demo\Api\ExportController`
		read := controller.BaseCall{Func: "searchBase", Path: "server", KeyField: "id", Map: true, HidesEmpty: true, Legacy: true}
		write := controller.BaseCall{Func: "setBase", Path: "server", Key: "preset", KeyField: "id", Legacy: true}
		if values {
			read.MapField, read.HidesEmpty, read.Key = "host", false, "props"
		}
		eps := Build([]*model.Model{m}, []*controller.Controller{{Class: ctl, Module: "demo", Name: "export", ModelClass: m.Class,
			Actions: []*controller.Action{{Name: "providers", DeclaredIn: ctl, Adds: []string{"id", "name"}, Calls: []controller.BaseCall{read}},
				{Name: "store", DeclaredIn: ctl, Calls: []controller.BaseCall{write}}}}}, nil)

		if want := map[bool]model.Shape{true: model.ShapeSelect, false: model.ShapeString}[values]; host.Shape != want {
			t.Errorf("values=%v: shape %s, want %s", values, host.Shape, want)
		}
		for _, e := range eps {
			switch e.Kind {
			case KindItemSearch:
				if !e.Map || len(e.Methods) != 1 || e.Methods[0] != "GET" || gap.Has(e.Gaps, gap.EmptyNotShown) == values || len(e.Adds) != 1 || e.Adds[0] != "name" {
					t.Errorf("values=%v: read %+v", values, e)
				}
			case KindItemSet:
				if body := e.Request(map[string]any{"host": "x"}); body["preset"] == nil {
					t.Errorf("body %v", body)
				}
			default:
				t.Errorf("%s is %s", e.Path, e.Kind)
			}
		}
	}
}
