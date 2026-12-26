// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// stagedChecks tries the data's statement that writes to a list wait for
// its apply endpoint (model.Staged, the capability data's api.staged):
// other lists see an entry added and not applied with only the fields the
// add stores at once, a missing one read as "0" (InterfaceField). Per such
// list, an entry is added and not applied; a field of another list whose
// relation to it filters only on what the entry already shows must offer
// it, one whose filter needs a field the apply stores must not; after the
// apply both offer it. One field of each kind, the first in list order.
func (w *writer) stagedChecks(fams map[string]*family, keys []string) []*Result {
	var out []*Result
	for _, k := range keys {
		f := fams[k]
		m := w.models[f.add.Model]
		if m == nil || m.Staged == nil || m.Staged.Items != f.add.ModelPath {
			continue
		}
		out = append(out, w.stagedCheck(f, m.Staged))
	}
	return out
}

// stagedField: a field of another list that names entries of the staged
// one, and what it should offer for the entry added.
type stagedField struct {
	of    *family
	path  string
	rel   model.Relation
	key   string // the value it names the entry by
	early bool   // offered before the apply, from the fields the add stores
}

func (sf stagedField) String() string {
	return fmt.Sprintf("%s %s", strings.TrimPrefix(sf.of.add.Path, "/api/"), sf.path)
}

func (w *writer) stagedCheck(f *family, s *model.Staged) *Result {
	r := &Result{Path: f.add.Path, Method: "POST", Check: CheckStaged, Status: StatusSkipped}
	if s.Unreviewed != "" {
		r.Notes = []string{"the fields stored at once are not reviewed (" + s.Unreviewed + "): nothing to compare"}
		return r
	}
	if f.add.Apply == "" {
		r.Findings = []string{"the data says writes wait for the apply endpoint, and names none"}
		r.Status = StatusMismatch
		return r
	}
	fields := w.namingFields(f)
	if len(fields) == 0 {
		r.Notes = []string{"no list of this run names its entries with a relation filter Go can match"}
		return r
	}
	// the values the filters ask for (enable 1), so the entry passes them
	// once applied
	with := &need{Values: map[string]string{}}
	for _, sf := range fields {
		if n := filterNeed(sf.rel.Filters, f.entry, nil); n != nil {
			for k, v := range n.Values {
				if _, ok := with.Values[k]; !ok {
					with.Values[k] = v
				}
			}
		}
	}
	id, note, cleanup := w.create(f, with, 1)
	if id == "" {
		r.Notes = []string{"no entry added: " + note}
		return r
	}
	defer func() { r.Findings = append(r.Findings, cleanup()...); r.Status = stagedStatus(r) }()
	r.Steps = []string{"add"}
	row, err := getEntry(w.c, f.get, id)
	if err != nil {
		r.Findings = []string{"reading the entry added: " + err.Error()}
		return r
	}
	early, late := pickStaged(fields, id, row, s.AddStores)
	if early == nil && late == nil {
		r.Notes = append(r.Notes, "no field names the entry added once applied (its values do not pass a filter)")
		return r
	}
	var chosen []stagedField
	for _, sf := range []*stagedField{early, late} {
		if sf != nil {
			chosen = append(chosen, *sf)
		}
	}
	if early == nil {
		r.Notes = append(r.Notes, "no field filters only on what the add stores at once")
	}
	if late == nil {
		r.Notes = append(r.Notes, "no field filters on a field only the apply stores")
	}
	offers := func(sf stagedField) bool { return slices.Contains(w.templateOffers(sf.of, sf.path), sf.key) }
	r.Steps = append(r.Steps, "offered-before-apply")
	for _, sf := range chosen {
		switch got := offers(sf); {
		case got && !sf.early:
			r.Findings = append(r.Findings, fmt.Sprintf("%s offers %s before the apply, although its filter needs a field the data says only the apply stores (add_stores %v)", sf, sf.key, s.AddStores))
		case !got && sf.early:
			r.Findings = append(r.Findings, fmt.Sprintf("%s does not offer %s before the apply, although its filter needs only fields the data says the add stores at once (add_stores %v)", sf, sf.key, s.AddStores))
		default:
			r.Notes = append(r.Notes, fmt.Sprintf("before the apply %s offers it: %v, as the data says", sf, got))
		}
	}
	code, _, raw, err := w.c.do("POST", f.add.Apply, map[string]any{})
	if err != nil || code != 200 {
		r.Findings = append(r.Findings, fmt.Sprintf("apply %s: HTTP %d %s", f.add.Apply, code, trunc(raw)))
		return r
	}
	r.Steps = append(r.Steps, "apply", "offered-after-apply")
	for _, sf := range chosen {
		if !offers(sf) {
			r.Findings = append(r.Findings, fmt.Sprintf("%s does not offer %s after the apply", sf, sf.key))
		}
	}
	return r
}

// stagedStatus: ok or mismatch once something was compared, else skipped.
func stagedStatus(r *Result) Status {
	if len(r.Steps) < 2 && len(r.Findings) == 0 {
		return StatusSkipped
	}
	return status(r.Findings)
}

// namingFields: the fields of other lists (in list order) whose relation
// names entries of f and filters on fields of it, every filter one Go can
// match.
func (w *writer) namingFields(f *family) []stagedField {
	lk := listKey(f.add.Model, f.add.ModelPath)
	var out []stagedField
	for _, k := range slices.Sorted(maps.Keys(w.byList)) {
		g := w.byList[k]
		if g == f || g.entry == nil || g.get == nil {
			continue
		}
		for _, pf := range probeFields(g.entry, "") {
			for _, rel := range pf.node.Relations {
				if listKey(rel.Source, rel.Items) != lk || len(rel.Filters) == 0 ||
					slices.ContainsFunc(rel.Filters, func(fl model.Filter) bool { _, ok := fl.Match("x"); return !ok }) {
					continue
				}
				out = append(out, stagedField{of: g, path: pf.path, rel: rel})
			}
		}
	}
	return out
}

// pickStaged: among fields, the first that names entry id (its values
// row, read in full) before the apply, from the fields the add stores at
// once, and the first that names it only after; nil where there is none.
// A field the entry does not have is missing (model.Relation.Admits):
// internal_dynamic, kept in the configuration only, and before the apply
// every field the add does not store.
func pickStaged(fields []stagedField, id string, row map[string]any, stores []string) (early, late *stagedField) {
	full, held := map[string]string{}, map[string]string{}
	for k, v := range row {
		full[k] = wireString(v)
		if slices.Contains(stores, k) {
			held[k] = full[k]
		}
	}
	for _, sf := range fields {
		after, ok := sf.rel.Admits(full)
		key, keyed := keyIn(sf.rel, id, row)
		if !after || !ok || !keyed {
			continue
		}
		before, _ := sf.rel.Admits(held)
		sf.key, sf.early = key, before
		switch {
		case before && early == nil:
			early = &sf
		case !before && late == nil:
			late = &sf
		}
	}
	return early, late
}
