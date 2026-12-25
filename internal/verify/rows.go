// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Fields whose value is a list of objects (model.Rows). The write cycles
// and probes handle every value as text; such a list is its JSON, with the
// members in name order, and becomes a list again where a body is sent.

package verify

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// rowsText is the text form of a list of objects as read; ok is false for
// anything else: a select list, a member that is not a string.
func rowsText(v []any) (text string, ok bool) {
	rows := make([]map[string]string, len(v))
	for i, o := range v {
		m, isMap := o.(map[string]any)
		if !isMap || isOption(m) {
			return "", false
		}
		rows[i] = map[string]string{}
		for k, c := range m {
			s, isText := c.(string)
			if !isText {
				return "", false
			}
			rows[i][k] = s
		}
	}
	return encodeRows(rows), len(rows) > 0
}

func encodeRows(rows []map[string]string) string {
	if len(rows) == 0 {
		return ""
	}
	b, _ := json.Marshal(rows) // strings only: cannot fail; keys are sorted
	return string(b)
}

func decodeRows(text string) []map[string]string {
	var rows []map[string]string
	if json.Unmarshal([]byte(text), &rows) != nil {
		return nil
	}
	return rows
}

// wireBody is the body as it is sent: the rows fields of root (an entry, or
// nil) as lists.
func wireBody(root *model.Node, body map[string]any) map[string]any {
	if root == nil {
		return body
	}
	out := body
	for _, c := range root.Children {
		text, isText := body[c.Name].(string)
		if c.Rows == nil || !isText {
			continue
		}
		if rows := decodeRows(text); rows != nil || text == "" {
			out = maps.Clone(out)
			out[c.Name] = append([]map[string]string{}, rows...)
		}
	}
	return out
}

// rowValues gives every rows field of a new entry two objects, so that their
// order shows. A member that refers to another list gets an entry of it.
func (w *writer) rowValues(f *family, body map[string]any, depth int, res *added) {
	entry := f.entry
	if entry == nil {
		return
	}
	for _, c := range entry.Children {
		if c.Rows == nil || res.chosen[c.Name] {
			continue
		}
		rows := []map[string]string{{}, {}}
		for _, m := range c.Rows.Fields {
			vals := candidates(m, nil)
			if len(vals) == 0 && depth < maxDepth {
				if id, note, cleanup := w.prerequisiteValue(m, depth+1); id != "" {
					vals = []string{id}
					res.notes = append(res.notes, note)
					if f.set != nil && gap.Has(f.set.Gaps, gap.RowsLeft) {
						cleanup = res.heldByRows(cleanup, c.Rows.Items)
					}
					res.cleanups = append([]func() []string{cleanup}, res.cleanups...)
				}
			}
			if len(vals) == 0 {
				res.notes = append(res.notes, fmt.Sprintf("no value for %s of %s", m.Name, c.Name))
				rows = nil
				break
			}
			// the values in falling order: a firewall that sorts would show
			slices.Sort(vals[:min(2, len(vals))])
			rows[1][m.Name], rows[0][m.Name] = vals[0], vals[min(1, len(vals)-1)]
		}
		if rows != nil {
			body[c.Name] = encodeRows(rows)
			res.chosen[c.Name], res.tried[c.Name] = true, -1
		}
	}
}

// heldByRows is the cleanup of an entry the rows refer to: when the firewall
// refuses because rows replaced by a set still do (gap rows-left), that is
// a note. The first refusal tells; those after it (what the entry itself
// needs) follow from it.
func (res *added) heldByRows(cleanup func() []string, items string) func() []string {
	return func() []string {
		fs := cleanup()
		if len(fs) == 0 || !strings.Contains(fs[0], "."+items+".") {
			return fs
		}
		res.late = append(res.late, "left over, as "+string(gap.RowsLeft)+" says: "+fs[0])
		return nil
	}
}

// rowProbes derives the probes of a rows field: no rows, the rows as they
// are in another order, and every claim about a member, each in one object
// whose other members are those of the entry's first row. The second result
// as that of probes.
func rowProbes(path string, n *model.Node, stored string) ([]Probe, []string) {
	out := []Probe{{Field: path, Claim: ClaimOptional, Accept: true}}
	if n.Required {
		out[0].Claim, out[0].Accept = ClaimRequired, false
	}
	rows := decodeRows(stored)
	if len(rows) == 0 {
		return out, nil
	}
	if len(rows) > 1 {
		turned := slices.Clone(rows)
		slices.Reverse(turned)
		out = append(out, Probe{Field: path, Value: encodeRows(turned), Claim: ClaimOrder, Accept: true})
	}
	first := rows[0]
	var unprobed []string
	for _, m := range n.Rows.Fields {
		ps, up := probes(m.Name, m, nil)
		unprobed = append(unprobed, up...)
		for _, p := range ps {
			row := maps.Clone(first)
			row[m.Name] = p.Value
			p.Field, p.Member, p.Value = path, m.Name, encodeRows([]map[string]string{row})
			out = append(out, p)
		}
		row := maps.Clone(first)
		delete(row, m.Name)
		out = append(out, Probe{Field: path, Member: m.Name, Value: encodeRows([]map[string]string{row}), Claim: ClaimMember})
	}
	return out, unprobed
}

// Subject is the field a probe says something about and the value tried: of
// a rows field the member ("data[].network") and its value, unless the
// claim is about the list.
func (p Probe) Subject() (field, value string) {
	if rows := decodeRows(p.Value); p.Member != "" && p.Claim != ClaimMember && len(rows) == 1 {
		return p.Field + "[]." + p.Member, rows[0][p.Member]
	}
	return p.Field, p.Value
}

// rowRefused: an answer to rows with an invalid member. The controller
// stores the rows before the entry is validated, so the firewall answers
// with an error message instead of validations.
func rowRefused(code int, v any) bool {
	msg, _ := asMap(v)["errorMessage"].(string)
	return code == 500 && msg != ""
}

// hasRows: one of the written fields of root holds rows.
func hasRows(root *model.Node, vals map[string]string) (string, bool) {
	for f := range vals {
		if n := node(root, f); n != nil && n.Rows != nil && vals[f] != "" {
			return f, true
		}
	}
	return "", false
}

// rowsAsStored is the text an accepted value of a rows field reads back as:
// each member as its own class stores it.
func rowsAsStored(n *model.Node, text string) string {
	rows := decodeRows(text)
	for _, r := range rows {
		for _, m := range n.Rows.Fields {
			if v, ok := r[m.Name]; ok {
				r[m.Name] = m.Limits().Stored(v)
			}
		}
	}
	return encodeRows(rows)
}

// compareRows adds the differences between a rows field as read and the
// data.
func compareRows(n *model.Node, val any, p string, template bool, out *[]shapeDiff) {
	list, ok := val.([]any)
	if !ok {
		*out = append(*out, shapeDiff{kind: diffType, msg: fmt.Sprintf("%s: expected list of objects, got %T", p, val)})
		return
	}
	if template && len(list) > 0 {
		*out = append(*out, shapeDiff{kind: diffValue, msg: fmt.Sprintf("%s: a new entry has %d rows", p, len(list))})
	}
	for i, o := range list {
		obj, ok := o.(map[string]any)
		if !ok {
			*out = append(*out, shapeDiff{kind: diffType, msg: fmt.Sprintf("%s[%d]: expected object, got %T", p, i, o)})
			continue
		}
		known := map[string]bool{}
		for _, m := range n.Rows.Fields {
			known[m.Name] = true
			if v, has := obj[m.Name]; !has {
				*out = append(*out, shapeDiff{kind: diffMissing, msg: fmt.Sprintf("%s[%d].%s: missing in response", p, i, m.Name)})
			} else if _, text := v.(string); !text {
				*out = append(*out, shapeDiff{kind: diffType, msg: fmt.Sprintf("%s[%d].%s: expected string, got %T", p, i, m.Name, v)})
			}
		}
		for k := range obj {
			if !known[k] {
				*out = append(*out, shapeDiff{kind: diffExtra, msg: strings.TrimPrefix(fmt.Sprintf("%s[%d].%s", p, i, k), ".") + ": not in model"})
			}
		}
	}
}

// rowsLeftStep sends a set of every list of objects of the entry with the
// objects it holds, and counts the stored objects with the model's get
// before and after. A set that keeps the replaced ones stored shows as more
// (gap rows-left); the count is the evidence for and against the gap, also
// where no member refers to another list and nothing else would show it.
func (w *writer) rowsLeftStep(f *family, uuid string, r *Result) {
	if f.set == nil || f.entry == nil {
		return
	}
	c := w.c
	says := gap.Has(f.set.Gaps, gap.RowsLeft)
	for _, n := range f.entry.Children {
		if n.Rows == nil {
			continue
		}
		now, err := getEntry(c, f.get, uuid)
		list, _ := lookup(now, n.Name).([]any)
		text, ok := rowsText(list)
		if err != nil || !ok {
			r.Notes = append(r.Notes, fmt.Sprintf("objects left by a set not counted for %s: no objects stored", n.Name))
			continue
		}
		before, counted := w.storedObjects(f.add.Model, n.Rows.Items)
		if !counted {
			r.Notes = append(r.Notes, fmt.Sprintf("objects left by a set not counted for %s: the model's get does not show %s", n.Name, n.Rows.Items))
			continue
		}
		vals := withNeeds(f.set.Needs, func() (map[string]any, error) { return getEntry(c, f.get, uuid) }, map[string]string{n.Name: text})
		code, v, raw, err := c.do("POST", f.set.Path+"/"+uuid, f.set.Request(wireBody(f.entry, setBody(f.set, vals))))
		if err != nil || code != 200 || !stored(f.set, asMap(v)) {
			r.Findings = append(r.Findings, fmt.Sprintf("set of %s with the objects it holds: HTTP %d %s", n.Name, code, trunc(raw)))
			continue
		}
		after, _ := w.storedObjects(f.add.Model, n.Rows.Items)
		switch left := after - before; {
		case left > 0 && says:
			r.Notes = append(r.Notes, fmt.Sprintf("%s confirmed: a set of %s left %d replaced objects of %s stored", gap.RowsLeft, n.Name, left, n.Rows.Items))
		case left > 0:
			r.Findings = append(r.Findings, fmt.Sprintf("a set of %s leaves %d replaced objects of %s stored; the data does not say %s", n.Name, left, n.Rows.Items, gap.RowsLeft))
		case says && left == 0:
			r.Findings = append(r.Findings, fmt.Sprintf("the data says %s, but a set of %s left no object of %s stored", gap.RowsLeft, n.Name, n.Rows.Items))
		case left < 0:
			r.Findings = append(r.Findings, fmt.Sprintf("a set of %s with the objects it holds removed %d objects of %s", n.Name, -left, n.Rows.Items))
		default:
			r.Notes = append(r.Notes, fmt.Sprintf("a set of %s replaced its objects; none of %s left stored", n.Name, n.Rows.Items))
		}
	}
}

// storedObjects counts the entries of the list items (a path in the model
// class) as the model's get shows them; ok is false where no get of the
// whole model shows the list.
func (w *writer) storedObjects(class, items string) (n int, ok bool) {
	g := w.modelGets[class]
	if g == nil || g.Section != "" {
		return 0, false
	}
	code, v, _, err := w.c.do("GET", g.Path, nil)
	if err != nil || code != 200 {
		return 0, false
	}
	root := asMap(v)
	if g.Outer != "" {
		root = asMap(root[g.Outer])
	}
	switch l := lookup(root[g.Wrapper], items).(type) {
	case map[string]any:
		return len(l), true
	case []any: // OPNsense shows an empty list as []
		return len(l), true
	}
	return 0, false
}
