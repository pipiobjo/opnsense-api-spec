// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package pipeline

import (
	"slices"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// TestUnwritten: a list counts as written by an add, set or del of its own,
// or as the objects of a field; a get or search alone does not write it.
func TestUnwritten(t *testing.T) {
	list := func(name string, fields ...*model.Node) *model.Node {
		return &model.Node{Name: name, Kind: model.KindArray, Children: fields}
	}
	data := &model.Node{Name: "data", Kind: model.KindField, Rows: &model.Rows{Items: "acl_item"}}
	rel := &ir.Release{
		Models: []*model.Model{{Class: "X", Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
			// the objects' list before and after the field that holds them
			list("acl_item"), list("acl", data), list("read"),
			{Name: "deep", Kind: model.KindContainer, Children: []*model.Node{list("none")}}}}}},
		Endpoints: []*ir.Endpoint{{Kind: ir.KindItemAdd, Model: "X", ModelPath: "acl"}, {Kind: ir.KindItemGet, Model: "X", ModelPath: "read"}},
	}
	if got, want := Unwritten(rel), []string{"X deep.none", "X read"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	data.Rows = nil
	if got := Unwritten(rel); !slices.Contains(got, "X acl_item") {
		t.Errorf("a list nothing writes is not named: %v", got)
	}
}
