// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// TestWithoutAdds: a key the data says the get action adds is no
// difference; any other extra key, or one in another place, still is.
func TestWithoutAdds(t *testing.T) {
	diffs := []shapeDiff{
		{kind: diffExtra, msg: "Connections.Connection.uuid: not in model"},
		{kind: diffExtra, msg: "Connections.Connection.other: not in model"},
		{kind: diffMissing, msg: "Connections.Connection.uuid: missing in response"},
	}
	got := withoutAdds(slices.Clone(diffs), "Connections.Connection", []string{"uuid"})
	if len(got) != 2 || got[0].msg != diffs[1].msg || got[1].msg != diffs[2].msg {
		t.Errorf("left %+v", got)
	}
	if got := withoutAdds(slices.Clone(diffs), "Connections.Connection", nil); len(got) != 3 {
		t.Errorf("without adds: %+v", got)
	}
}

// TestItemGetAdds: an item get whose answer has a key the data says the
// action adds passes; the same key without that description is a
// difference.
func TestItemGetAdds(t *testing.T) {
	m := &model.Model{Class: `OPNsense\X\X`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "items", Kind: model.KindContainer, Children: []*model.Node{
			{Name: "item", Kind: model.KindArray, Children: []*model.Node{
				{Name: "name", Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString},
			}},
		}},
	}}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"item": map[string]any{"name": "", "uuid": "x"}})
	}))
	defer srv.Close()
	cl, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	cl.HTTP = srv.Client()
	e := &ir.Endpoint{Path: "/api/x/x/getItem", Kind: ir.KindItemGet, Wrapper: "item", ModelPath: "items.item"}
	if r := checkItemGet(cl, e, m); r.Status == StatusOK {
		t.Errorf("an undescribed key passed: %v", r.Findings)
	}
	e.Adds = []string{"uuid"}
	if r := checkItemGet(cl, e, m); r.Status != StatusOK {
		t.Errorf("a described key: %s %v", r.Status, r.Findings)
	}
}
