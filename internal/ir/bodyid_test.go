// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"fmt"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// TestBodyIDOnModel: an update with the id in the body serves as the add
// too, then without id; what its code does with a value is noted on the field.
// An action moved to another controller keeps its path and is there once.
func TestBodyIDOnModel(t *testing.T) {
	text := func(n string) *model.Node {
		return &model.Node{Name: n, Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString}
	}
	content := text("content")
	m := &model.Model{Class: `OPNsense\Demo\Demo`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "tpl", Kind: model.KindArray, Children: []*model.Node{text("name"), content}}}}}
	const ctl = `OPNsense\Demo\Api\XController`
	save := controller.BaseCall{Func: "setBase", Path: "tpl", Legacy: true, Creates: true, NoID: true, IDField: "uuid", Needs: []string{"name"}, Replaces: "name",
		Keeps: []string{"content"}, Overlay: []controller.Overlay{{Field: "content", FromRequest: true}}}
	issue := controller.BaseCall{Func: "addBase", Path: "tpl", Legacy: true, Takes: []string{"name"}, Once: []string{"secret"}}
	eps := WithAdds(Build([]*model.Model{m}, []*controller.Controller{
		{Class: ctl, Module: "demo", Name: "x", ModelClass: m.Class, Actions: []*controller.Action{{Name: "save", DeclaredIn: ctl, Calls: []controller.BaseCall{save}}, {Name: "issue", Moved: true}}},
		{Class: ctl, Module: "demo", Name: "y", ModelClass: m.Class, Actions: []*controller.Action{{Name: "add", At: "/api/demo/x/issue", DeclaredIn: ctl, Adds: []string{"host", "name"}, Calls: []controller.BaseCall{issue}}}}}, nil))
	got := map[string]*Endpoint{}
	for _, e := range eps {
		got[e.Controller+" "+string(e.Kind)] = e
	}
	if len(eps) != 3 || got["x item.set"] == nil || got["x item.add"] == nil || got["y item.add"] == nil {
		t.Fatalf("endpoints %v", got)
	}
	path, body := got["x item.set"].For("7", map[string]any{"name": "a"})
	if s := fmt.Sprint(path, body); s != "/api/demo/x/savemap[name:a uuid:7]" {
		t.Errorf("update: %s", s)
	}
	if path, _ := (&Endpoint{Path: "/p", Wrapper: "w"}).For("7", nil); path != "/p/7" {
		t.Errorf("id in the path: %s", path)
	}
	if a := got["x item.add"]; a.IDField != "" || a.Needs != nil || a.Replaces != "name" || fmt.Sprint(a.Request(map[string]any{"name": "a"})) != "map[name:a]" {
		t.Errorf("add: %+v", a)
	}
	if !content.EmptyIgnored || !gap.Has(content.Gaps, gap.ValidationUnknown) {
		t.Errorf("content: %+v", content)
	}
	if y := got["y item.add"]; y.Path != "/api/demo/x/issue" || fmt.Sprint(y.Takes, y.Once, y.Adds) != "[name] [secret] [host]" {
		t.Errorf("issued: %+v", y)
	}
}
