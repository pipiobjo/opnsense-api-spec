// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Statements that a value has no effect: fields the firewall sets itself,
// fields it does not store, fields an endpoint overwrites. The other probes
// leave such fields out, so a wrong one would never show (AutoNumberField,
// up to generator 0.33.0). Here each gets a value, and the whole object is
// compared before and after.

package verify

import (
	"maps"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// Inert is one value written to a field the data says takes none.
type Inert struct {
	Field string `json:"field"`
	// Says: server-set, volatile, forced, computed
	Says  string `json:"says"`
	Value string `json:"value"`
	// Effect: "none"; "kept": the field reads back as sent; "changes": other
	// fields changed (Changed); "refused": a message names the field;
	// "unknown": not told, Why says why
	Effect  string            `json:"effect"`
	Changed map[string]string `json:"changed,omitempty"`
	Why     string            `json:"why,omitempty"`
}

// inertFields: the fields of root the data says take no value, and which of
// its words says so.
func inertFields(set *ir.Endpoint, root *model.Node, prefix string) map[string]string {
	out := map[string]string{}
	for _, ch := range root.Children {
		p := ch.Name
		if prefix != "" {
			p = prefix + "." + ch.Name
		}
		if ch.Kind == model.KindContainer {
			maps.Copy(out, inertFields(set, ch, p))
			continue
		}
		if ch.Kind != model.KindField {
			continue
		}
		_, forced := set.Forced[p]
		switch {
		case forced:
			out[p] = "forced"
		case slices.Contains(set.Computed, p):
			out[p] = "computed"
		case ch.ServerSet():
			out[p] = "server-set"
		case ch.Volatile && !ch.Input:
			out[p] = "volatile"
		}
	}
	return out
}

// leaves flattens an object to its fields' wire values.
func leaves(root *model.Node, obj map[string]any, prefix string, out map[string]string) {
	for _, ch := range root.Children {
		p := ch.Name
		if prefix != "" {
			p = prefix + "." + ch.Name
		}
		switch ch.Kind {
		case model.KindContainer:
			leaves(ch, obj, p, out)
		case model.KindField:
			if v := lookup(obj, p); v != nil {
				out[p] = wireString(v)
			}
		}
	}
}

// inertValues: values other than the current one, the keys the firewall offers
// first.
func inertValues(t target, n *model.Node, f, cur string) []string {
	var out []string
	if obj, err := t.read(); err == nil {
		for _, k := range optionKeys(lookup(obj, f)) {
			if k != "" && k != cur && len(out) < 2 {
				out = append(out, k)
			}
		}
	}
	for _, v := range append(candidates(n, nil), "192.0.2.10", "192.0.2.10:51820", "ct1.example.com", "contracttest9") {
		if v != "" && v != cur && !slices.Contains(out, v) && len(out) < 12 {
			out = append(out, v)
		}
	}
	return out
}

func inertProbes(t target, set *ir.Endpoint, root *model.Node) []Inert {
	fields := inertFields(set, root, "")
	var out []Inert
	read := func() (map[string]string, error) {
		obj, err := t.read()
		if err != nil {
			return nil, err
		}
		m := map[string]string{}
		leaves(root, obj, "", m)
		return m, nil
	}
	if len(fields) == 0 {
		return nil
	}
	// what a write changes anyway (a time stamp, a counter): written twice
	// with nothing new
	moving := map[string]bool{}
	a, err := read()
	if err != nil {
		return nil
	}
	for range 2 {
		if t.write(map[string]string{}).err != "" {
			break
		}
		b, err := read()
		if err != nil {
			return nil
		}
		for k, v := range b {
			if a[k] != v {
				moving[k] = true
			}
		}
		a = b
	}
	for _, f := range slices.Sorted(maps.Keys(fields)) {
		n := node(root, f)
		before, err := read()
		if err != nil {
			return out
		}
		// a value the field's own checks take, where one is known: a refusal shows
		// that they run, not what would happen with a good value
		var p Inert
		var w answer
		for _, v := range inertValues(t, n, f, before[f]) {
			p = Inert{Field: f, Says: fields[f], Value: v, Effect: "none"}
			if w = t.write(map[string]string{f: v}); w.saved || !w.own[f] {
				break
			}
		}
		after, err := read()
		switch {
		case err != nil:
			p.Effect, p.Why = "unknown", err.Error()
		case w.code == 500:
			p.Effect, p.Why = "unknown", "HTTP 500 "+trunc(w.raw)
		case w.own[f]:
			p.Effect, p.Why = "refused", trunc(w.raw)
		case !w.saved:
			p.Effect, p.Why = "unknown", strings.TrimSpace(w.err+" "+trunc(w.raw))
		default:
			p.Changed = map[string]string{}
			for k, v := range after {
				if k != f && before[k] != v && !moving[k] {
					p.Changed[k] = v
				}
			}
			switch {
			case after[f] == p.Value && before[f] != p.Value:
				p.Effect = "kept"
			case len(p.Changed) > 0:
				p.Effect = "changes"
			}
		}
		out = append(out, p)
		if p.Effect == "kept" || p.Effect == "changes" {
			back := map[string]string{f: before[f]}
			for k := range p.Changed {
				if fields[k] == "" {
					back[k] = before[k]
				}
			}
			t.write(back)
		}
	}
	return out
}

// inertFindings: fields the data says take no value, which took one.
func inertFindings(ps []Inert) []string {
	var out []string
	for _, p := range ps {
		switch p.Effect {
		case "kept":
			out = append(out, p.Field+" ("+p.Says+") takes a value: it reads back as sent")
		case "changes":
			out = append(out, p.Field+" ("+p.Says+") has an effect: "+strings.Join(slices.Sorted(maps.Keys(p.Changed)), ", ")+" changed")
		case "refused":
			// what is checked is used: the test knows no value the check takes
			out = append(out, p.Field+" ("+p.Says+") is checked, so a value is not ignored: "+p.Why)
		}
	}
	return out
}

// neverTaken: settings whose accepted values never read back as sent. Own code
// fills them, so the data has to call them read only; a gap that explains a
// differing value does not explain that.
func neverTaken(ps []Probe, mayCompute []string) []string {
	taken, read := map[string]bool{}, map[string]string{}
	for _, p := range ps {
		if !p.Accept || p.Value == "" {
			continue
		}
		if p.Outcome == OutcomeNotReadBack && p.Read != nil {
			read[p.Field] = *p.Read
			continue
		}
		taken[p.Field] = true
	}
	var out []string
	for _, f := range slices.Sorted(maps.Keys(read)) {
		if !taken[f] && !slices.Contains(mayCompute, f) {
			out = append(out, f+" never takes a value: it reads "+trunc([]byte(read[f])))
		}
	}
	return out
}

// takesValue: one value of the field was accepted and read back as sent.
func takesValue(ps []Probe, field string) bool {
	return slices.ContainsFunc(ps, func(p Probe) bool {
		return p.Field == field && p.Accept && p.Value != "" && p.Outcome == OutcomeAgreed && !p.Unread
	})
}
