// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"slices"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/model"
	"github.com/pipiobjo/opnsense-api-spec/internal/pages"
)

// A call a page makes when it saves is noted on what the page edits, unless the
// data has it as an activation, it only reads, or it is none of the actions.
func TestLinkPages(t *testing.T) {
	set := &Endpoint{Path: "/api/demo/settings/set", Kind: KindModelSet, Apply: "/api/demo/service/reconfigure"}
	elsewhere := &Endpoint{Path: "/api/other/settings/set", Kind: KindModelSet}
	eps := []*Endpoint{set, elsewhere,
		{Path: "/api/demo/service/reconfigure", Kind: KindServiceAction, Methods: []string{"POST"}},
		{Path: "/api/demo/settings/fetchCron", Kind: KindCustom, Methods: []string{"POST"}},
		{Path: "/api/demo/service/status", Action: "status", Kind: KindCustom, Methods: []string{"GET", "POST"}},
		{Path: "/api/demo/service/version", Kind: KindCustom, Methods: []string{"GET"}},
	}
	LinkPages(eps, []pages.Page{{File: "views/x.volt",
		Names:  []string{"api/demo/settings/set"},
		Follow: []string{"api/demo/service/reconfigure", "api/demo/settings/fetchcron", "api/demo/service/status", "api/demo/service/version", "api/demo/unknown/x"}}})
	if want := []string{"/api/demo/settings/fetchCron"}; !slices.Equal(set.PageCalls, want) {
		t.Errorf("calls %v, want %v", set.PageCalls, want)
	}
	if elsewhere.PageCalls != nil {
		t.Errorf("a resource of another page: %v", elsewhere.PageCalls)
	}
}

// A model with settings and no set is a page the data does not know.
func TestUnwrittenSettings(t *testing.T) {
	field := func(n string) *model.Node { return &model.Node{Name: n, Kind: model.KindField, Type: "TextField"} }
	m := func(class, mount string, cs ...*model.Node) *model.Model {
		return &model.Model{Class: class, Mount: mount, Root: &model.Node{Children: cs}}
	}
	list := &model.Node{Name: "item", Kind: model.KindArray, Children: []*model.Node{field("x")}}
	in := &model.Node{Name: "general", Kind: model.KindContainer, Children: []*model.Node{field("x")}}
	got := UnwrittenSettings([]*model.Model{m("A", "//a", in), m("B", "//b", in), m("List", "//l", list), m("Tool", model.MountMemory, in)},
		[]*Endpoint{{Kind: KindModelSet, Model: "B"}})
	if !slices.Equal(got, []string{"A"}) {
		t.Errorf("%v", got)
	}
}
