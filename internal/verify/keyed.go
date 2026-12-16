// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Write cycles of lists whose entries have a fixed key (ir.Endpoint.Key):
// the firewall knows the entries, nothing adds or deletes one. The first
// entry the search shows is changed, read back and restored like settings.

package verify

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// noSuchKey is the key of no entry.
const noSuchKey = "contract-test-no-such-entry"

func keyedCycles(c *Client, rel *ir.Release, models map[string]*model.Model, packages map[string]bool) []*Result {
	type list struct{ get, set, search *ir.Endpoint }
	lists := map[string]*list{}
	var order []string
	for _, e := range rel.Endpoints {
		if e.Key == "" || !packages[e.Package] {
			continue
		}
		id := resourceID(e)
		l := lists[id]
		if l == nil {
			l = &list{}
			lists[id] = l
			order = append(order, id)
		}
		switch e.Kind {
		case ir.KindItemGet:
			l.get = e
		case ir.KindItemSet:
			l.set = e
		case ir.KindItemSearch:
			l.search = e
		}
	}
	slices.Sort(order)
	var out []*Result
	for _, id := range order {
		l := lists[id]
		if l.get == nil || l.set == nil || l.search == nil {
			continue
		}
		var entry *model.Node
		if m := models[l.set.Model]; m != nil {
			entry = m.Find(l.set.ModelPath)
		}
		for _, r := range keyedCycle(c, l.get, l.set, l.search, entry) {
			out = append(out, c.noted(r))
		}
	}
	return out
}

func keyedCycle(c *Client, get, set, search *ir.Endpoint, entry *model.Node) []*Result {
	shape := &Result{Path: get.Path, Method: "GET", Check: CheckShape}
	skip := func(why string) []*Result {
		return []*Result{{Path: set.Path, Method: "POST", Check: CheckWriteCycle, Status: StatusSkipped, Findings: []string{why}}}
	}
	if entry == nil {
		return skip("model unknown")
	}
	code, v, raw, err := searchAll(c, search)
	if err != nil || code != 200 {
		return []*Result{fail(shape, code, raw, err)}
	}
	rows, _ := asMap(v)["rows"].([]any)
	if len(rows) == 0 {
		return skip("the search shows no entry")
	}
	key, _ := asMap(rows[0])[get.Key].(string)
	if key == "" {
		shape.Status, shape.Findings = StatusMismatch, []string{fmt.Sprintf("a search row has no %s, the key of its entry", get.Key)}
		return []*Result{shape}
	}

	// the entry has the shape the data says, and says which one it is
	at := func(e *ir.Endpoint, k string) *ir.Endpoint {
		one := *e
		one.Path += "/" + url.PathEscape(k)
		return &one
	}
	code, v, raw, err = c.do("GET", at(get, key).Path, nil)
	if err != nil || code != 200 {
		return []*Result{fail(shape, code, raw, err)}
	}
	shape.HTTP = code
	c.schema(get, "GET", get.Path+"/{"+get.Params[0].Name+"}", v)
	compareNode(&model.Node{Kind: model.KindContainer, Children: entry.Children}, v, "", false, &shape.diffs)
	shape.diffs = withoutAdds(shape.diffs, "", get.Adds)
	shape.Findings, shape.Notes = messages(shape.diffs)
	if got, _ := asMap(v)[get.Key].(string); got != key {
		shape.Findings = append(shape.Findings, fmt.Sprintf("asked for %s %q, got %q", get.Key, key, got))
	}
	// an unknown key reads as nothing and stores nothing
	if _, none, _, err := c.do("GET", at(get, noSuchKey).Path, nil); err != nil || asMap(none)[get.Key] != nil {
		shape.Findings = append(shape.Findings, "a key no entry has is answered with an entry")
	}
	shape.Status = status(shape.Findings)

	// the key is the entry's name, not a value to write
	m := &model.Model{Root: &model.Node{Kind: model.KindContainer}, Gaps: entry.Gaps}
	for _, ch := range entry.Children {
		if ch.Name != get.Key {
			m.Root.Children = append(m.Root.Children, ch)
		}
	}
	one := at(set, key)
	cycle := settingsWriteBack(c, at(get, key), one, m)
	probe := probeResult(one, settingsTarget(c, at(get, key), one), m.Root, set.Gaps, m.Gaps)
	cycle.Path, probe.Path = set.Path, set.Path
	if _, v, _, err := c.do("POST", at(set, noSuchKey).Path, map[string]any{}); err == nil && stored(set, asMap(v)) {
		cycle.Findings = append(cycle.Findings, "a set of a key no entry has answers that it stored")
		cycle.Status = StatusMismatch
	}
	return []*Result{keyedGap(shape, get), cycle, probe}
}

// keyedGap: the actions are the controller's own code (custom-logic), read
// closely enough to name every key; only a key more than that is explained
// by the gap, not one that is missing or of another type.
func keyedGap(r *Result, get *ir.Endpoint) *Result {
	if r.Status != StatusMismatch || slices.ContainsFunc(r.diffs, func(d shapeDiff) bool { return d.kind != diffExtra }) ||
		len(r.Findings) > len(r.diffs) {
		return r
	}
	g, ok := gap.First(get.Gaps, gap.MayDiffer)
	if !ok {
		return r
	}
	r.Status = StatusKnownGap
	r.Findings = append(r.Findings, "expected ("+string(g.Code)+"): "+strings.TrimSpace(g.Detail))
	return r
}
