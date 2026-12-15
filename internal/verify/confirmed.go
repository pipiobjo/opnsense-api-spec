// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"maps"
	"slices"
)

// ConfirmedFields: the fields for which a probe's value, not the empty one,
// was accepted as predicted and read back. A field that only saw "" or
// refused values is not confirmed.
func ConfirmedFields(ps []Probe) []string {
	out := map[string]bool{}
	for _, p := range ps {
		if p.Accept && p.Value != "" && p.Outcome == OutcomeAgreed && !p.Unread {
			out[p.Field] = true
		}
	}
	return slices.Sorted(maps.Keys(out))
}

// WrittenFields: the fields a passed write cycle gave a value and read
// back: of an entry the generated ones, of settings the one changed.
func WrittenFields(r *Result) []string {
	if r.Status != StatusOK {
		return nil
	}
	if slices.Contains(r.Steps, "add") {
		out := slices.Clone(r.Generated)
		for _, k := range describing { // writer.add sets them too
			if s, _ := r.Sample[k].(string); s != "" && !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
		return out
	}
	return leafPaths(r.Sample, "")
}

func leafPaths(m map[string]any, prefix string) []string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if sub, ok := m[k].(map[string]any); ok {
			out = append(out, leafPaths(sub, prefix+k+".")...)
		} else {
			out = append(out, prefix+k)
		}
	}
	return out
}
