// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Write cycles of lists with one action that adds and updates, the id in the
// body (ir.Endpoint.IDField). They have no get: an entry is read from its row
// of the search.

package verify

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

func (w *writer) bodyIDCycles(rel *ir.Release, packages map[string]bool) []*Result {
	fams := map[string]*family{}
	for _, e := range rel.Endpoints {
		if !packages[e.Package] || e.ModelPath == "" {
			continue
		}
		f := fams[resourceID(e)]
		if f == nil {
			f = &family{}
			fams[resourceID(e)] = f
		}
		switch {
		case e.Kind == ir.KindItemSearch:
			f.search = e
		case e.Kind == ir.KindItemDel:
			f.del = e
		case e.Kind == ir.KindItemSet && e.IDField != "":
			f.set = e
		}
	}
	var out []*Result
	for _, id := range slices.Sorted(maps.Keys(fams)) {
		f := fams[id]
		if f.set == nil || f.del == nil || f.search == nil {
			continue
		}
		for _, e := range ir.WithAdds([]*ir.Endpoint{f.set}) {
			if e.Kind == ir.KindItemAdd {
				f.add = e
			}
		}
		if m := w.models[f.set.Model]; m != nil {
			f.entry = m.Find(f.set.ModelPath)
		}
		if f.add == nil || f.entry == nil {
			continue
		}
		for _, r := range w.bodyIDCycle(f) {
			out = append(out, w.c.noted(r))
		}
	}
	return out
}

// searchRows: the rows of the search by uuid.
func searchRows(c *Client, search *ir.Endpoint) (map[string]map[string]any, error) {
	code, v, raw, err := searchAll(c, search)
	if err != nil || code != 200 {
		return nil, fmt.Errorf("search: HTTP %d %s", code, trunc(raw))
	}
	out := map[string]map[string]any{}
	rows, _ := asMap(v)["rows"].([]any)
	for _, r := range rows {
		if id, _ := asMap(r)["uuid"].(string); id != "" {
			out[id] = asMap(r)
		}
	}
	return out, nil
}

func (w *writer) bodyIDCycle(f *family) []*Result {
	c, set := w.c, f.set
	r := &Result{Path: set.Path, Method: "POST", Check: CheckWriteCycle}
	end := func(s Status, why string) []*Result {
		r.Status, r.Findings = s, append(r.Findings, why)
		return []*Result{r}
	}
	given := &added{chosen: map[string]bool{}, injected: map[string]bool{}, tried: map[string]int{}}
	body := map[string]any{}
	w.applySample(f, nil, body, nil, 0, given)
	name := wireString(body[set.Replaces])
	if name == "" {
		return end(StatusSkipped, "no sample with a "+set.Replaces)
	}
	post := func(path string, body map[string]any) (bool, bool, []byte) {
		code, v, raw, err := c.do("POST", path, body)
		if err != nil || code != 200 {
			return false, false, raw
		}
		if v != nil { // null: a key it needs is missing
			c.schema(set, "POST", set.Path, v)
		}
		saved, refused := set.Answer.Judge(asMap(v))
		return saved, refused, raw
	}
	before, err := searchRows(c, f.search)
	if err != nil {
		return end(StatusError, err.Error())
	}
	fresh := func() ([]string, map[string]map[string]any) {
		rows, _ := searchRows(c, f.search)
		var ids []string
		for _, id := range slices.Sorted(maps.Keys(rows)) {
			if before[id] == nil {
				ids = append(ids, id)
			}
		}
		return ids, rows
	}
	defer func() { // whatever is left after a failure
		ids, _ := fresh()
		for _, id := range ids {
			_, _, _, _ = c.do("POST", f.del.Path+"/"+id, map[string]any{})
		}
	}()

	if saved, _, raw := post(f.add.Path, f.add.Request(body)); !saved {
		return end(StatusMismatch, "add: "+trunc(raw))
	}
	ids, rows := fresh()
	if len(ids) != 1 {
		return end(StatusMismatch, fmt.Sprintf("add saved; the search shows %d new entries", len(ids)))
	}
	id := ids[0]
	r.HTTP, r.Steps, r.Sample = 200, []string{"add"}, map[string]any{}
	for _, k := range slices.Sorted(maps.Keys(body)) {
		if slices.Contains(set.Transformed, k) {
			if got := rows[id][k]; got != nil && wireString(got) == wireString(body[k]) {
				r.Findings = append(r.Findings, k+" reads back as sent; the data says it does not")
			}
			continue // long, and not what a read shows
		}
		r.Sample[k], r.Generated = body[k], append(r.Generated, k)
		if got := wireString(rows[id][k]); got != wireString(body[k]) {
			r.Findings = append(r.Findings, fmt.Sprintf("read-back after add: %s sent %q, read %q", k, body[k], got))
		}
	}
	for _, k := range set.Computed {
		if wireString(rows[id][k]) == "" {
			r.Findings = append(r.Findings, "the firewall gives "+k+" no value")
		}
	}
	if len(r.Findings) == 0 {
		r.Steps = append(r.Steps, "read-back")
	}

	// the same name again is the same entry
	again := maps.Clone(body)
	for _, k := range set.Transformed {
		delete(again, k) // empty leaves it as it is
	}
	stays := func(step string) {
		ids, now := fresh()
		if !slices.Equal(ids, []string{id}) {
			r.Findings = append(r.Findings, fmt.Sprintf("%s: the search shows %d new entries, not the one", step, len(ids)))
		}
		for _, k := range slices.Concat(set.Transformed, set.Computed) {
			if a, b := wireString(rows[id][k]), wireString(now[id][k]); a != b {
				r.Findings = append(r.Findings, step+" changed "+k)
			}
		}
	}
	if saved, _, raw := post(f.add.Path, f.add.Request(again)); !saved {
		r.Findings = append(r.Findings, "add of the same "+set.Replaces+": "+trunc(raw))
	}
	stays("an add of the same " + set.Replaces)

	// a value it cannot convert is refused, and so is an unknown id
	for _, k := range set.Transformed {
		bad := maps.Clone(again)
		bad[k] = strings.Repeat("QUJD", 10) // Base64, but no archive
		if _, refused, raw := post(set.For(id, bad)); !refused {
			r.Findings = append(r.Findings, "a "+k+" it cannot convert is not refused: "+trunc(raw))
		}
	}
	if _, refused, raw := post(set.For("00000000-0000-4000-8000-000000000000", again)); !refused {
		r.Findings = append(r.Findings, "an unknown id is not refused: "+trunc(raw))
	}
	// without what it needs nothing happens
	if saved, _, raw := post(set.For(id, map[string]any{})); saved {
		r.Findings = append(r.Findings, "an update without "+strings.Join(set.Needs, ", ")+" answers that it stored: "+trunc(raw))
	}
	stays("a refused update")

	// an update by id
	t := target{
		read: func() (map[string]any, error) {
			rows, err := searchRows(c, f.search)
			if err == nil && rows[id] == nil {
				err = fmt.Errorf("the search no longer shows the entry")
			}
			return rows[id], err
		},
		write: func(vals map[string]string) answer {
			b := map[string]any{}
			for _, k := range set.Needs {
				b[k] = again[k]
			}
			for k, v := range vals {
				b[k] = v
			}
			one := *set
			path, with := set.For(id, b)
			one.Wrapper, one.Outer = "", "" // with is the whole body already
			return postObject(c, path, &one, nil, with, vals)
		},
	}
	root := &model.Node{Kind: model.KindContainer, Gaps: f.entry.Gaps}
	for _, ch := range f.entry.Children {
		if !slices.Contains(set.Transformed, ch.Name) && !slices.Contains(set.Computed, ch.Name) {
			root.Children = append(root.Children, ch)
		}
	}
	for _, v := range otherValues(node(f.entry, set.Replaces), name) {
		a := t.write(map[string]string{set.Replaces: v})
		if !a.saved {
			continue
		}
		r.Steps = append(r.Steps, "set")
		if got, err := t.read(); err != nil || wireString(got[set.Replaces]) != v {
			r.Findings = append(r.Findings, fmt.Sprintf("read-back after set: %s sent %q, read %q (%v)", set.Replaces, v, got[set.Replaces], err))
		} else {
			r.Steps = append(r.Steps, "read-back-set")
		}
		stays("an update by id")
		break
	}
	if !slices.Contains(r.Steps, "set") {
		r.Findings = append(r.Findings, "no other value of "+set.Replaces+" accepted")
	}
	probe := probeResult(set, t, root, set.Gaps, w.modelGaps(set.Model))

	code, v, raw, err := c.do("POST", f.del.Path+"/"+id, map[string]any{})
	if ids, _ := fresh(); err != nil || code != 200 || !deleted(f.del, asMap(v)) || len(ids) != 0 {
		r.Findings = append(r.Findings, "del: "+trunc(raw))
	} else {
		r.Steps = append(r.Steps, "del")
	}
	if r.Status = status(r.Findings); r.Status == StatusOK && gap.Has(set.Gaps, gap.ResultNotReturned) {
		r.Status = StatusKnownGap
	}
	return []*Result{r, probe}
}

// issuedPath is the path of an add that takes the values of fields instead
// of a body (ir.Endpoint.Takes); ok is false when the body lacks one.
func issuedPath(add *ir.Endpoint, body map[string]any) (path string, ok bool) {
	path = add.Path
	for _, f := range add.Takes {
		v := wireString(body[f])
		if v == "" {
			return "", false
		}
		path += "/" + v
	}
	return path, true
}

// checkIssued compares what such an add answered with the new entry: its
// fields are the entry's, the values shown once are not in it. Then a value
// the set takes but does not pass on is sent: it must not change.
func checkIssued(c *Client, f *family, uuid string, ans map[string]any) []string {
	got, err := getEntry(c, f.get, uuid)
	if err != nil {
		return []string{err.Error()}
	}
	var out []string
	for _, k := range f.add.Returns {
		if wireString(ans[k]) != wireString(writeValue(got[k])) {
			out = append(out, "the answer's "+k+" is not the entry's")
		}
	}
	for _, k := range f.add.Once {
		v, shown := got[k]
		if wireString(ans[k]) == "" || shown && wireString(v) != "" {
			out = append(out, k+" is not shown in the answer alone")
		}
	}
	if f.set == nil {
		return out
	}
	for _, k := range f.set.Computed {
		was := wireString(writeValue(got[k]))
		_, _, _, _ = c.do("POST", f.set.Path+"/"+uuid, f.set.Request(map[string]any{k: "contract-test-other"}))
		if now, err := getEntry(c, f.get, uuid); err != nil || wireString(writeValue(now[k])) != was {
			out = append(out, "a set changes "+k+"; the data says it does not")
		}
	}
	return out
}
