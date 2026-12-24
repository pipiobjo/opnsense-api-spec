// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// What a delete does with the entries that refer to the deleted one
// (ir.InUse): for each relation field of a list, an entry of the list it
// names is created, an entry of this list naming it is added, and the named
// entry is deleted. The firewall refuses, deletes the referring entry with
// it, or removes the reference from it; which, the data says.

package verify

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
)

// What a delete did with an entry that refers to the deleted one.
const (
	inUseRefused = "refused"
	inUseKept    = "kept" // deleted, and the referring entry still names it
)

// How one check of a delete compared with the data (Result.InUse, counted by
// Summarize): as the data says; a refusal or a deletion the data does not
// state (a finding), or does not state where the delete carries the gap
// custom-logic (its own code runs around the helper); a cleared or kept
// reference the data does not state; not tested; otherwise than said.
const (
	InUseConfirmed  = "confirmed"
	InUseUndeclared = "undeclared"
	InUseExplained  = "explained"
	InUseSilent     = "silent"
	InUseNotTested  = "not-tested"
	InUseMismatch   = "mismatch"
)

// inUseStep runs the check for each relation field of f's entries; a is the
// add of the cycle, whose values the referring entry takes.
func (w *writer) inUseStep(f *family, a *added, r *Result) {
	if f.entry == nil || len(f.add.Takes) > 0 || a.body == nil || gap.Has(f.add.Gaps, gap.IDNotReturned) {
		// an entry added without its uuid could not be deleted again
		return
	}
	for _, pf := range probeFields(f.entry, "") {
		named := naming(pf.node)
		if named == nil {
			continue
		}
		note, findings, outcome := w.inUse(f, a.body, pf)
		if outcome != "" {
			if r.InUse == nil {
				r.InUse = map[string]int{}
			}
			r.InUse[outcome]++
		}
		if note != "" {
			r.Notes = append(r.Notes, note)
		}
		r.Findings = append(r.Findings, findings...)
	}
}

// inUse checks one relation field; a note, or a finding when the firewall
// does otherwise than the data says, and how it compared ("" when the field
// names no list the check can delete from).
func (w *writer) inUse(f *family, sample map[string]any, pf probeField) (note string, findings []string, outcome string) {
	named := naming(pf.node)
	var to *family
	for _, rel := range named.Relations {
		if t := w.byList[listKey(rel.Source, rel.Items)]; t != nil && t.del != nil && t.get != nil && t != f {
			to = t
			break
		}
	}
	if to == nil {
		return "", nil, ""
	}
	what := fmt.Sprintf("deleting an entry of %s that %s names", to.add.ModelPath, pf.path)
	id, _, cleanup := w.prerequisite(named, 1)
	if id == "" {
		return what + ": not tested (no entry of it created)", nil, InUseNotTested
	}
	if !w.exists(to, id) {
		// another relation of the field made it
		return what + ": not tested (the entry created is of another list)", w.after(cleanup), InUseNotTested
	}
	// the value that names it: the uuid, or a certificate's or an
	// authority's refid (the firewall offers those by refid)
	key := id
	if strings.TrimPrefix(named.Type, `.\`) == "CertificateField" {
		if e, err := getEntry(w.c, to.get, id); err == nil && wireString(e["refid"]) != "" {
			key = wireString(e["refid"])
		}
	}
	body := cloneBody(sample)
	assign(body, pf.path, key)
	code, v, raw, err := w.c.do("POST", f.add.Path, f.add.Request(wireBody(f.entry, body)))
	ref, _ := asMap(v)["uuid"].(string)
	if saved, _ := f.add.Answer.Judge(asMap(v)); err != nil || code != 200 || !saved || ref == "" {
		return fmt.Sprintf("%s: not tested (an entry naming it was not added: HTTP %d %s)", what, code, trunc(raw)), w.after(cleanup), InUseNotTested
	}
	if held, _ := getEntry(w.c, f.get, ref); strings.Trim(wireString(lookup(held, pf.path)), ",") == "" {
		// the other values make the entry drop it (dnsmasq's set_tag of an
		// option of type "set"): nothing refers to it. Any value is the one
		// written: some fields show their entries by another key (os-frr's
		// prefix lists on 26.7 by name)
		fs := w.after(func() []string {
			if d := w.remove(f, ref, held, false); d.err != nil || d.code != 200 {
				return []string{fmt.Sprintf("deleting the entry of %s added for this check: HTTP %d %s", f.add.ModelPath, d.code, trunc(d.raw))}
			}
			return nil
		})
		return what + ": not tested (the entry added does not keep it)", append(fs, w.after(cleanup)...), InUseNotTested
	}
	dc, dv, draw, _ := w.c.do("POST", to.del.Path+"/"+id, map[string]any{})
	aStays, bStays := w.exists(to, id), w.exists(f, ref)
	var now map[string]any
	if bStays {
		now, _ = getEntry(w.c, f.get, ref)
	}
	got := inUseOutcome(aStays, bStays, dc, asMap(dv), wireString(lookup(now, pf.path)), key)
	if bStays {
		if d := w.remove(f, ref, now, false); d.err != nil || d.code != 200 {
			findings = append(findings, fmt.Sprintf("deleting the entry of %s added for this check: HTTP %d %s", f.add.ModelPath, d.code, trunc(d.raw)))
		}
	}
	if !aStays {
		if w.gone == nil {
			w.gone = map[string]bool{}
		}
		w.gone[id] = true
	}
	findings = append(findings, w.after(cleanup)...)
	want := to.del.InUse.Handles(f.add.Model, f.add.ModelPath, pf.path)
	if want == "" && to.del.InUse != nil && to.del.InUse.Refused {
		want = inUseRefused
	}
	if got == "" {
		got = fmt.Sprintf("not deleted, HTTP %d %s", dc, trunc(draw))
	}
	// a refusal or a deletion the data does not state is what a consumer
	// cannot plan for; a reference cleared or kept is what happens to any
	// entry without the check, and the data has no value for it
	loud := got == inUseRefused || got == controller.ReferrerDeleted
	switch {
	case got == want:
		return fmt.Sprintf("%s: %s, as the data says", what, got), findings, InUseConfirmed
	case want == "" && loud && gap.Has(to.del.Gaps, gap.CustomLogic):
		return fmt.Sprintf("%s: %s; the data does not say, its gap %s does", what, got, gap.CustomLogic), findings, InUseExplained
	case want == "" && loud:
		return "", append(findings, fmt.Sprintf("%s: %s; the data does not say", what, got)), InUseUndeclared
	case want == "":
		return fmt.Sprintf("%s: %s; the data does not say", what, got), findings, InUseSilent
	}
	return "", append(findings, fmt.Sprintf("%s: %s, the data says %s", what, got, want)), InUseMismatch
}

// inUseOutcome: what the delete did, from whether the deleted entry (named)
// and the referring one still exist, the delete's answer and what the
// referring entry's field holds now; "" when it is none of these.
func inUseOutcome(named, referring bool, code int, answer map[string]any, field, id string) string {
	switch {
	case named && code >= 500 && answer["errorMessage"] != nil:
		return inUseRefused
	case named:
		return ""
	case !referring:
		return controller.ReferrerDeleted
	case slices.Contains(strings.Split(field, ","), id):
		return inUseKept
	}
	// the referring entry no longer shows it: removed, or (a get shows only
	// the entries there are) left behind; OPNsense checks only the fields a
	// write changes, so writing the entry again would not tell
	return controller.ReferrerCleared
}

// after runs a prerequisite's cleanup and returns its findings.
func (w *writer) after(cleanup func() []string) []string {
	if cleanup == nil {
		return nil
	}
	return cleanup()
}

func cloneBody(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	out := map[string]any{}
	_ = json.Unmarshal(b, &out)
	return out
}

// exists: the search lists the entry, or without a search its get answers
// with it. Some controllers answer the get of an entry that is gone with a
// blank one; the get is not checked against the schema, since an entry that
// is gone answers [] where the schema describes an object.
func (w *writer) exists(f *family, uuid string) bool {
	if f.search != nil {
		if ids := searchIDs(w.c, f); ids != nil {
			return ids[uuid]
		}
	}
	get := f.get
	code, v, _, err := w.c.do("GET", get.Path+"/"+uuid, nil)
	if err != nil || code != 200 {
		return false
	}
	root := asMap(v)
	if get.Outer != "" {
		root = asMap(root[get.Outer])
	}
	_, ok := root[get.Wrapper].(map[string]any)
	return ok
}
