// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// A statement that a value has no effect is tried like any other, and a gap
// that explains differing values does not explain it away.
func TestInertFields(t *testing.T) {
	find := func(r *Result, s string) bool {
		return slices.ContainsFunc(r.Findings, func(f string) bool { return strings.Contains(f, s) })
	}
	set := &ir.Endpoint{Path: "/api/x/settings/set"}
	own := []gap.Gap{gap.New(gap.CustomSave, "own code")}

	o := honest()
	if r := probeResult(set, o.target(), probeModel(), own); r.Status != StatusOK || len(r.Inert) == 0 || r.Inert[0].Effect != "none" {
		t.Errorf("an ignored field: %s %q %+v", r.Status, r.Findings, r.Inert)
	}
	o = honest()
	o.ignores = nil
	if r := probeResult(set, o.target(), probeModel(), own); r.Status != StatusMismatch || !find(r, "uid (server-set) takes a value") {
		t.Errorf("a server-set field that takes a value: %s %q", r.Status, r.Findings)
	}
	// a refusal shows that the value is looked at, whatever the statement says
	o = honest()
	o.validate["uid"] = func(string, map[string]string) string { return "bad name" }
	if r := probeResult(set, o.target(), probeModel(), own); r.Status != StatusMismatch || !find(r, "uid (server-set) is checked") {
		t.Errorf("a refused value: %s %q", r.Status, r.Findings)
	}
	// a field the endpoint uses while it stores is said to be one
	m := probeModel()
	m.Children = append(m.Children, &model.Node{Name: "action", Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString, Volatile: true})
	o = honest()
	if r := probeResult(set, o.target(), m); !find(r, "action (volatile) takes a value") {
		t.Errorf("a volatile field that takes a value: %q", r.Findings)
	}
	m.Children[len(m.Children)-1].Input = true
	if r := probeResult(set, honest().target(), m); find(r, "action") {
		t.Errorf("an input: %q", r.Findings)
	}
}

// A field that loses its value when a change leaves it out is found, unless
// the data says that every change must send it.
func TestOmittedFields(t *testing.T) {
	set := &ir.Endpoint{Path: "/api/x/settings/set"}
	run := func(clears, needs []string) *Result {
		o := honest()
		o.clears = clears
		tg := o.target()
		tg.bare, tg.needs = tg.write, needs
		if needs != nil {
			bare := tg.write
			tg.write = func(v map[string]string) answer { return bare(withNeeds(needs, tg.read, v)) }
		}
		return probeResult(set, tg, probeModel())
	}
	says := func(r *Result) bool {
		return slices.ContainsFunc(r.Findings, func(f string) bool { return strings.HasPrefix(f, "general.mode loses its value") })
	}
	if r := run(nil, nil); says(r) {
		t.Errorf("nothing is lost: %q", r.Findings)
	}
	if r := run([]string{"general.mode"}, nil); r.Status != StatusMismatch || !says(r) {
		t.Errorf("lost without a word: %s %q", r.Status, r.Findings)
	}
	if r := run([]string{"general.mode"}, []string{"general.mode"}); r.Status != StatusOK {
		t.Errorf("sent with every change: %s %q", r.Status, r.Findings)
	}
}

// A setting that never takes a value is none, also where own code explains that
// a value can read back differently. One value that is taken is enough.
func TestNeverTaken(t *testing.T) {
	set := &ir.Endpoint{Path: "/api/x/settings/set"}
	own := []gap.Gap{gap.New(gap.CustomSave, "own code")}
	says := func(r *Result) bool {
		return slices.ContainsFunc(r.Findings, func(f string) bool { return strings.HasPrefix(f, "general.mode never takes a value") })
	}
	o := honest()
	o.readAs = map[string]string{"general.mode": "c"}
	o.validate["general.mode"] = oneOf("a", "b", "c")
	if r := probeResult(set, o.target(), probeModel(), own); r.Status != StatusMismatch || !says(r) {
		t.Errorf("always the same: %s %q", r.Status, r.Findings)
	}
	o = honest()
	o.readAs = map[string]string{"general.mode": "a"}
	if r := probeResult(set, o.target(), probeModel(), own); says(r) {
		t.Errorf("one of two values is taken: %q", r.Findings)
	}
	o = honest()
	o.readAs = map[string]string{"general.mode": "c"}
	o.validate["general.mode"] = oneOf("a", "b", "c")
	if r := probeResult(&ir.Endpoint{Path: set.Path, MayCompute: []string{"general.mode"}}, o.target(), probeModel(), own); says(r) {
		t.Errorf("the data says that the endpoint can fill it: %q", r.Findings)
	}
}

// A field the endpoint can change itself may read back otherwise, but at least
// one value has to be taken.
func TestMayComputeTakesOne(t *testing.T) {
	set := &ir.Endpoint{Path: "/api/x/settings/set", MayCompute: []string{"general.mode"}}
	o := honest()
	o.readAs = map[string]string{"general.mode": "a"}
	if r := probeResult(set, o.target(), probeModel()); r.Status != StatusOK {
		t.Errorf("one of two values taken: %s %q", r.Status, r.Findings)
	}
	o = honest()
	o.readAs = map[string]string{"general.mode": "c"}
	o.validate["general.mode"] = oneOf("a", "b", "c")
	if r := probeResult(set, o.target(), probeModel()); r.Status != StatusMismatch {
		t.Errorf("no value taken: %s %q", r.Status, r.Findings)
	}
}
