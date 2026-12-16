// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Lists read or written as one object, the key of an entry -> the entry or
// the value of one field (ir.Endpoint.Map). Nothing adds or deletes an entry:
// one is changed, read back and restored at its key.

package verify

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// mappedObject reads the object of a Map search.
func mappedObject(c *Client, e *ir.Endpoint) (map[string]any, any, *Result) {
	r := &Result{Path: e.Path, Method: "GET", Check: CheckShape}
	code, v, raw, err := c.do("GET", e.Path, nil)
	if err != nil || code != 200 {
		return nil, nil, fail(r, code, raw, err)
	}
	r.HTTP = code
	in := v
	if e.Wrapper != "" {
		in = asMap(v)[e.Wrapper]
	}
	obj, ok := in.(map[string]any)
	if l, isList := in.([]any); isList && len(l) == 0 {
		obj, ok = map[string]any{}, true // PHP encodes an empty object as []
	}
	if !ok {
		r.Findings = []string{"the answer is no object of entries by their " + e.Key}
	}
	r.Status = status(r.Findings)
	return obj, v, r
}

// checkMapped: the shape of a Map search.
func checkMapped(c *Client, e *ir.Endpoint, entry *model.Node) *Result {
	obj, v, r := mappedObject(c, e)
	if r.Status != StatusOK {
		return r
	}
	c.schema(e, "GET", e.Path, v)
	for _, k := range slices.Sorted(maps.Keys(obj)) {
		if e.MapField != "" {
			if _, ok := obj[k].(string); !ok {
				r.Findings = append(r.Findings, fmt.Sprintf("%s: the value is no text", k))
			}
			continue
		}
		if entry == nil {
			continue
		}
		var diffs []shapeDiff
		compareNode(&model.Node{Kind: model.KindContainer, Children: entry.Children}, shownEntry(e, entry, obj[k]), "", false, &diffs)
		fs, _ := messages(withoutAdds(diffs, "", e.Adds))
		r.Findings = append(r.Findings, fs...)
	}
	r.Status = status(r.Findings)
	return r
}

// shownEntry: an entry as stored, as far as the answer tells. Where empty
// values are not shown (gap empty-not-shown), null is the empty value, and
// "0" for a yes/no field.
func shownEntry(e *ir.Endpoint, entry *model.Node, v any) any {
	obj, ok := v.(map[string]any)
	if !ok || !gap.Has(e.Gaps, gap.EmptyNotShown) {
		return v
	}
	out := maps.Clone(obj)
	for _, f := range entry.Children {
		if got, shown := out[f.Name]; shown && got == nil {
			out[f.Name] = ""
			if f.BaseType == "BooleanField" {
				out[f.Name] = "0"
			}
		}
	}
	return out
}

// mappedTarget is the entry with this key.
func mappedTarget(c *Client, search, set *ir.Endpoint, entry *model.Node, key string) target {
	t := target{hidesEmpty: gap.Has(search.Gaps, gap.EmptyNotShown)}
	t.read = func() (map[string]any, error) {
		obj, _, r := mappedObject(c, search)
		if r.Status != StatusOK {
			return nil, fmt.Errorf("%s", strings.Join(r.Findings, "; "))
		}
		v, ok := obj[key]
		if !ok {
			return nil, fmt.Errorf("no entry %q in the answer", key)
		}
		if search.MapField != "" {
			return map[string]any{search.MapField: v}, nil
		}
		return asMap(shownEntry(search, entry, v)), nil
	}
	if set.MapField == "" {
		t.write = func(vals map[string]string) answer {
			return postFields(c, set.Path+"/"+url.PathEscape(key), set, nil, vals)
		}
		return t
	}
	t.write = func(vals map[string]string) answer {
		v, ok := vals[set.MapField]
		if !ok {
			return answer{saved: true, code: 200} // nothing to write
		}
		// a message names the stored entry: fileTags.tag.<uuid>.value
		a := postObject(c, set.Path, set, nil, map[string]any{key: v}, vals)
		for _, o := range a.others {
			if strings.HasPrefix(o, set.ModelPath+".") && strings.HasSuffix(o, "."+set.MapField) {
				a.own[set.MapField] = true
			}
		}
		if a.own[set.MapField] {
			a.others = nil
		}
		return a
	}
	return t
}

func (w *writer) mappedCycles(rel *ir.Release, packages map[string]bool) []*Result {
	search, set := map[string]*ir.Endpoint{}, map[string]*ir.Endpoint{}
	for _, e := range rel.Endpoints {
		if e.Key == "" || !packages[e.Package] {
			continue
		}
		switch {
		case e.Kind == ir.KindItemSearch && e.Map:
			search[resourceID(e)] = e
		case e.Kind == ir.KindItemSet:
			set[resourceID(e)] = e
		}
	}
	var out []*Result
	for _, id := range slices.Sorted(maps.Keys(search)) {
		if set[id] == nil {
			continue
		}
		for _, r := range w.mappedCycle(search[id], set[id]) {
			out = append(out, w.c.noted(r))
		}
	}
	return out
}

func (w *writer) mappedCycle(search, set *ir.Endpoint) []*Result {
	r := &Result{Path: set.Path, Method: "POST", Check: CheckWriteCycle}
	end := func(s Status, why string) []*Result {
		r.Status, r.Findings = s, append(r.Findings, why)
		return []*Result{r}
	}
	var entry *model.Node
	if m := w.models[set.Model]; m != nil {
		entry = m.Find(set.ModelPath)
	}
	if entry == nil {
		return end(StatusSkipped, "model unknown")
	}
	// what the key names is made first, where the firewall has none
	given := &added{chosen: map[string]bool{}, injected: map[string]bool{}, tried: map[string]int{}}
	body := map[string]any{}
	w.applySample(&family{add: set, entry: entry}, nil, body, nil, 0, given)
	r.Notes = append(r.Notes, given.notes...)
	defer func() {
		for _, cl := range given.cleanups {
			r.Notes = append(r.Notes, cl()...)
		}
	}()
	obj, _, bad := mappedObject(w.c, search)
	if bad.Status != StatusOK {
		return end(StatusMismatch, "read: "+strings.Join(bad.Findings, "; "))
	}
	key := wireString(body[search.Key])
	if key == "" && len(obj) > 0 {
		key = slices.Sorted(maps.Keys(obj))[0]
	}
	if key == "" {
		return end(StatusSkipped, "the answer shows no entry")
	}
	t := mappedTarget(w.c, search, set, entry, key)
	root := &model.Node{Kind: model.KindContainer}
	first := map[string]string{}
	for _, f := range entry.Children {
		if f.Name == search.Key || set.MapField != "" && f.Name != set.MapField {
			continue // the key is the entry's name, not a value to write
		}
		root.Children = append(root.Children, f)
		if v := wireString(body[f.Name]); v != "" {
			first[f.Name] = v
		}
	}
	if len(first) > 0 {
		if a := t.write(first); !a.saved {
			return end(StatusSkipped, "sample not accepted: "+trunc(a.raw))
		}
	}
	shape := checkMapped(w.c, search, entry) // now there is an entry to look at
	r.Findings = append(r.Findings, shape.Findings...)
	cur, err := t.read()
	if err != nil {
		return end(StatusMismatch, err.Error())
	}
	for f, v := range first {
		if got := wireString(cur[f]); got != v {
			r.Findings = append(r.Findings, fmt.Sprintf("read-back after set: %s sent %q, read %q", f, v, got))
		}
	}
	r.HTTP = 200
	var refused []string
	for _, f := range plainFields(root, cur, "") {
		for _, val := range otherValues(f.node, f.value) {
			if a := t.write(map[string]string{f.path: val}); !a.saved {
				refused = append(refused, f.path+"="+val)
				continue
			}
			r.Steps, r.Sample = []string{"set", "read-back", "restore", "read-back-restore"}, map[string]any{f.path: val}
			for i, v := range []string{val, f.value} {
				if i == 1 {
					if a := t.write(map[string]string{f.path: v}); !a.saved {
						return end(StatusMismatch, "restore of "+f.path+" refused: "+trunc(a.raw))
					}
				}
				got, err := t.read()
				if err != nil {
					return end(StatusMismatch, err.Error())
				}
				if s := wireString(got[f.path]); s != v && !(t.hidesEmpty && v == "") {
					r.Findings = append(r.Findings, fmt.Sprintf("read-back after %s: %s sent %q, read %q", []string{"set", "restore"}[i], f.path, v, s))
				}
			}
			if set.MapField != "" {
				// the firewall gives the keys: another one is not stored
				mappedTarget(w.c, search, set, entry, noSuchKey).write(map[string]string{set.MapField: val})
				if obj, _, _ := mappedObject(w.c, search); obj[noSuchKey] != nil {
					r.Findings = append(r.Findings, "a key the firewall does not give is stored")
				}
			}
			r.Status = status(r.Findings)
			return []*Result{r, probeResult(set, t, root, set.Gaps, w.modelGaps(set.Model))}
		}
	}
	return end(StatusSkipped, "no other value accepted: "+strings.Join(refused, ", "))
}
