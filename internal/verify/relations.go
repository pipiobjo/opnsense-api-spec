// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Fields that name entries of another list (model.Relation). The firewall
// offers the entries there are, and a fresh one has none: before such a field
// is probed, the entries it can name are created.

package verify

import (
	"fmt"
	"regexp"
	"slices"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// relatedEntries: two, so that a list's separator and order show, and that a
// field for one entry refuses two.
const relatedEntries = 2

// relate creates the entries the relation fields of root can name, where the
// object t reads offers fewer than two or a rule over several fields decides. It returns what deletes them again,
// newest first, and a note for every field left without any.
func (w *writer) relate(t *target, root *model.Node) (cleanups []func() []string, notes []string) {
	if root == nil {
		return nil, nil
	}
	for _, f := range probeFields(root, "") {
		if len(f.node.Relations) == 0 {
			continue
		}
		offered := func() ([]string, bool) {
			got, err := t.read()
			return optionKeys(lookup(got, f.path)), err == nil
		}
		keys, ok := offered()
		if !ok {
			continue // the probing says why
		}
		missing := relatedEntries - min(len(keys), relatedEntries)
		if gap.Has(f.node.Gaps, gap.ModelValidation) {
			missing = relatedEntries
		}
		for range missing {
			id, _, cleanup := w.prerequisite(f.node, 1)
			if id == "" {
				break
			}
			if keys, ok = offered(); !ok || !slices.Contains(keys, id) {
				// the relation's filter leaves it out, or the list is another
				cleanup()
				break
			}
			if t.own == nil {
				t.own = map[string][]string{}
			}
			t.own[f.path] = append(t.own[f.path], id)
			cleanups = append([]func() []string{cleanup}, cleanups...)
		}
		if len(keys) == 0 {
			notes = append(notes, fmt.Sprintf("%s: no entry it can name was created", f.path))
		}
	}
	return cleanups, notes
}

// filterNeed: values for a new entry of list entry that the filters of a
// relation let through, on top of those its sample has. What no value is known
// for is left to the entry's own values.
func filterNeed(filters []model.Filter, entry *model.Node, own map[string]string) *need {
	vals := map[string]string{}
	for _, f := range filters {
		n := node(entry, f.Field)
		if n == nil {
			continue
		}
		if n.BaseType == "BooleanField" {
			vals[f.Field] = "1"
			continue
		}
		re, err := regexp.Compile(f.Pattern)
		if f.Pattern == "" || err != nil || own[f.Field] != "" && re.MatchString(own[f.Field]) {
			continue
		}
		var tries []string
		for _, o := range n.Options {
			tries = append(tries, o.Value)
		}
		if len(n.Options) == 0 {
			tries = candidates(n, nil)
			for _, v := range examples(f.Pattern) {
				// the pattern may be a part only: "unix@" of a socket's name
				tries = append(tries, v+"ct1", v)
			}
			tries = filterRules(tries, n.Limits())
		}
		if i := slices.IndexFunc(tries, func(v string) bool { return v != "" && re.MatchString(v) }); i >= 0 {
			vals[f.Field] = tries[i]
		}
	}
	if len(vals) == 0 {
		return nil
	}
	return &need{Values: vals}
}
