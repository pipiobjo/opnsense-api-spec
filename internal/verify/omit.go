// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// A change sends the changed fields only; the others are expected to keep their
// values. Where a controller reads the request itself, a field that is missing
// can lose its value without a word: a WireGuard peer whose name is changed is
// taken out of its instance. After every accepted round of probes another field
// is written alone, and the values just stored have to be there still.

package verify

import (
	"fmt"
	"maps"
	"slices"

	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// What became of a field that a change did not send.
const (
	omittedKept = "kept"
	omittedLost = "lost"
)

// withNeeds adds the stored values of the fields every change must send.
func withNeeds(needs []string, read func() (map[string]any, error), vals map[string]string) map[string]string {
	if len(needs) == 0 {
		return vals
	}
	cur, err := read()
	if err != nil {
		return vals
	}
	out := maps.Clone(vals)
	for _, f := range needs {
		if _, sent := out[f]; !sent {
			out[f] = wireString(lookup(cur, f))
		}
	}
	return out
}

// omit writes one field with the value it has and compares the fields of the
// round, stored just before, with what is read then. got is the object as read
// after the round.
func (t target) omit(round []Probe, nodes map[string]*model.Node, got map[string]any) {
	if t.omitted == nil || t.bare == nil || t.opaqueRead || t.root == nil {
		return
	}
	carrier, value := t.carrier(round, got)
	if carrier == "" {
		return
	}
	var check []string
	for _, p := range round {
		n := nodes[p.Field]
		if p.Field == carrier || p.Outcome != OutcomeAgreed || p.Unread || p.Value == "" || n == nil || n.WriteOnly() || n.Rows != nil ||
			slices.Contains(t.always, p.Field) || t.omitted[p.Field] == omittedLost {
			continue
		}
		check = append(check, p.Field)
	}
	if len(check) == 0 || !t.bare(map[string]string{carrier: value}).saved {
		return
	}
	after, err := t.read()
	if err != nil {
		return
	}
	for _, f := range check {
		t.omitted[f] = omittedKept
		if fieldWire(nodes[f], lookup(after, f)) != fieldWire(nodes[f], lookup(got, f)) {
			t.omitted[f] = omittedLost
		}
	}
}

// carrier: a field that is no part of the round, else one of it, with the value
// the object has.
func (t target) carrier(round []Probe, got map[string]any) (string, string) {
	in := map[string]bool{}
	for _, p := range round {
		in[p.Field] = true
	}
	var spare string
	for _, f := range probeFields(t.root, "") {
		v := wireString(lookup(got, f.path))
		if v == "" || f.node.WriteOnly() || f.node.Rows != nil || slices.Contains(t.needs, f.path) || slices.Contains(t.always, f.path) {
			continue
		}
		if !in[f.path] {
			return f.path, v
		}
		if spare == "" {
			spare = f.path
		}
	}
	return spare, wireString(lookup(got, spare))
}

// omitFindings: fields that lose their value although the data does not say
// that every change must send them.
func (t target) omitFindings() []string {
	var out []string
	for _, f := range slices.Sorted(maps.Keys(t.omitted)) {
		if t.omitted[f] == omittedLost && !slices.Contains(t.needs, f) {
			out = append(out, fmt.Sprintf("%s loses its value when another field is changed without it", f))
		}
	}
	return out
}
