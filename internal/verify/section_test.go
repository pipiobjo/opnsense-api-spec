// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// TestSectionShape: a get that shows one section is compared with that
// section, strictly; without the mark the missing rest is a difference.
func TestSectionShape(t *testing.T) {
	field := func(n string) *model.Node {
		return &model.Node{Name: n, Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString}
	}
	m := &model.Model{Class: "M", Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "general", Kind: model.KindContainer, Children: []*model.Node{field("a"), field("b")}}, {Name: "other", Kind: model.KindContainer, Children: []*model.Node{field("c")}}}}}
	answer := `{"w":{"general":{"a":"","b":""}}}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, answer) }))
	defer srv.Close()
	c, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	e := &ir.Endpoint{Path: "/api/x/y/get", Kind: ir.KindModelGet, Wrapper: "w", Section: "general"}
	if r := checkModelGet(c, e, m); r.Status != StatusOK {
		t.Errorf("section: %s %v", r.Status, r.Findings)
	}
	answer = `{"w":{"general":{"a":""}}}`
	if r := checkModelGet(c, e, m); r.Status != StatusMismatch {
		t.Errorf("a field is missing in the section: %s", r.Status)
	}
	answer = `{"w":{"general":{"a":"","b":""}}}`
	e.Section = ""
	if r := checkModelGet(c, e, m); r.Status != StatusMismatch {
		t.Errorf("the whole model expected: %s", r.Status)
	}
	if len(m.Root.Children) != 2 {
		t.Error("the model was changed")
	}
}
