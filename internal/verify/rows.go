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
				if id, note, cleanup := w.prerequisite(m, depth+1); id != "" {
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
