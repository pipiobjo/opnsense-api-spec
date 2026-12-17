// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// Samples are values for objects whose valid combination no rule of the
// data gives: a device name that must start with "vlan0", an address inside
// another entry's subnet. Values the data does give (options, formats,
// relations) are generated (values.go) and do not belong here.

//go:embed samples.json
var samplesJSON []byte

type sample struct {
	Resource string            `json:"resource"`
	Values   map[string]string `json:"values"`
	Omit     []string          `json:"omit"`
	Set      map[string]string `json:"set"` // sent with every change of an entry
	Needs    []need            `json:"needs"`
	Settings []struct {
		Resource string            `json:"resource"`
		Values   map[string]string `json:"values"`
	} `json:"settings"`
	// With: values of other fields under which a rule over several fields lets
	// a field's own values decide; tried in this order for each value refused
	With []with `json:"with"`
	// Lacks: what the test VM does not have and the firewall asks for. The test
	// still tries; the reason is reported only when nothing was accepted
	Lacks string `json:"lacks"`
	Why   string `json:"why"`
}

// with is one such set of values, for the named fields.
type with struct {
	Fields []string          `json:"fields"`
	Values map[string]string `json:"values"`
	// Value is tried instead of a plain text or number the test made up: the
	// data names no limit, so any value that is taken confirms the field
	Value string `json:"value"`
}

// need is an entry of another list created first.
type need struct {
	Field    string            `json:"field"`
	Resource string            `json:"resource"`
	Values   map[string]string `json:"values"` // on top of that list's own sample
	Needs    []need            `json:"needs"`  // likewise
	Use      string            `json:"use"`    // the field whose value Field gets; default: the uuid
}

// offeredValue stands for the first option the firewall offers.
const offeredValue = "@offered"

var samples = func() map[string]*sample {
	var f struct {
		Samples []*sample `json:"samples"`
	}
	if err := json.Unmarshal(samplesJSON, &f); err != nil {
		panic("samples.json: " + err.Error()) // embedded; TestSamples reads it
	}
	out := map[string]*sample{}
	for _, s := range f.Samples {
		out[s.Resource] = s
	}
	return out
}()

// resourceID of an endpoint, as in the capability data (without a family).
func resourceID(e *ir.Endpoint) string {
	id := e.Module + "/" + e.Controller
	if e.ModelPath != "" {
		id += "#" + e.ModelPath
	}
	return id
}

// settingsPair: the get and set of a settings resource.
type settingsPair struct{ get, set *ir.Endpoint }

func settingsPairs(rel *ir.Release) map[string]settingsPair {
	out := map[string]settingsPair{}
	for _, e := range rel.Endpoints {
		id := e.Module + "/" + e.Controller
		p := out[id]
		switch e.Kind {
		case ir.KindModelGet:
			p.get = e
		case ir.KindModelSet:
			p.set = e
		default:
			continue
		}
		out[id] = p
	}
	return out
}

// applySample puts the list's sample, and extra on top, into the body of a
// new entry: settings first, then the entries it needs, then the values. A
// part that fails is noted; the add then shows what the firewall misses.
func (w *writer) applySample(f *family, tmpl, body map[string]any, extra *need, depth int, res *added) {
	s := samples[resourceID(f.add)]
	if s == nil {
		s = &sample{}
	}
	if extra == nil {
		extra = &need{}
	}
	for _, st := range s.Settings {
		undo, err := w.setSettings(st.Resource, st.Values)
		if err != nil {
			res.notes = append(res.notes, "sample: "+err.Error())
			continue
		}
		res.notes = append(res.notes, fmt.Sprintf("settings %s written first: %s", st.Resource, strings.Join(slices.Sorted(maps.Keys(st.Values)), ", ")))
		res.cleanups = append([]func() []string{undo}, res.cleanups...)
	}
	for _, name := range s.Omit {
		delete(body, name)
	}
	put := func(name, v string) {
		assign(body, name, v)
		res.chosen[name] = true
		delete(res.injected, name)
		res.tried[name] = -1 // refused: the generated values from the first on
	}
	for _, n := range slices.Concat(s.Needs, extra.Needs) {
		if _, ok := extra.Values[n.Field]; ok || depth >= maxDepth {
			continue
		}
		g := w.byID[n.Resource]
		if g == nil {
			res.notes = append(res.notes, "sample: no list "+n.Resource)
			continue
		}
		id, note, cleanup := w.create(g, &n, depth+1)
		if id == "" {
			res.notes = append(res.notes, "sample: no entry of "+n.Resource+" created")
			continue
		}
		res.notes = append(res.notes, note)
		res.cleanups = append([]func() []string{cleanup}, res.cleanups...)
		if n.Use != "" {
			got, err := getEntry(w.c, g.get, id)
			if err != nil {
				res.notes = append(res.notes, "sample: "+err.Error())
				continue
			}
			id = wireString(lookup(got, n.Use))
		}
		if n.Field != "" { // else the entry only has to exist
			put(n.Field, id)
		}
	}
	vals := maps.Clone(s.Values)
	if vals == nil {
		vals = map[string]string{}
	}
	maps.Copy(vals, extra.Values)
	for _, name := range slices.Sorted(maps.Keys(vals)) {
		v := vals[name]
		if v == offeredValue {
			opts := optionKeys(lookup(tmpl, name))
			if len(opts) == 0 {
				res.notes = append(res.notes, "sample: nothing offered for "+name)
				continue
			}
			v = opts[0]
		}
		put(name, v)
	}
}

// setSettings writes settings and returns what restores them.
func (w *writer) setSettings(id string, vals map[string]string) (func() []string, error) {
	p := w.settings[id]
	if p.get == nil || p.set == nil {
		return nil, fmt.Errorf("no settings %s", id)
	}
	t := settingsTarget(w.c, p.get, p.set)
	before, err := t.read()
	if err != nil {
		return nil, fmt.Errorf("settings %s: %w", id, err)
	}
	back := map[string]string{}
	for k := range vals {
		back[k] = wireString(lookup(before, k))
	}
	if a := t.write(vals); !a.saved {
		return nil, fmt.Errorf("settings %s not saved: %s", id, trunc(a.raw))
	}
	return func() []string {
		if a := t.write(back); !a.saved {
			return []string{fmt.Sprintf("restoring settings %s: %s", id, trunc(a.raw))}
		}
		return nil
	}, nil
}

// withValues: the contexts the sample of the list or settings gives a field.
func withValues(set *ir.Endpoint) map[string][]with {
	s := samples[resourceID(set)]
	if s == nil {
		return nil
	}
	out := map[string][]with{}
	for _, w := range s.With {
		if w.Values == nil {
			w.Values = map[string]string{}
		}
		w.Values = maps.Clone(w.Values)
		for k, v := range w.Values {
			w.Values[k] = made(v)
		}
		w.Value = made(w.Value)
		for _, f := range w.Fields {
			out[f] = append(out[f], w)
		}
	}
	return out
}

// sampleFields: the fields of a resource's sample that its model lacks
// (root: the entry, or the whole model of settings).
func (s *sample) unknownFields(root *model.Node) []string {
	var out []string
	for _, k := range slices.Concat(slices.Sorted(maps.Keys(s.Values)), slices.Sorted(maps.Keys(s.Set)), s.Omit, withFields(s.With)) {
		if node(root, k) == nil {
			out = append(out, k)
		}
	}
	return out
}

func withFields(ws []with) []string {
	var out []string
	for _, w := range ws {
		out = append(append(out, w.Fields...), slices.Sorted(maps.Keys(w.Values))...)
	}
	return out
}
