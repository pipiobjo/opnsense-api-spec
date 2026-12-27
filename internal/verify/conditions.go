// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// What an operation needs first is what the data says (ir.Condition), nothing
// else: a preparation that only the test knows would let it pass with data no
// consumer can work with (ADR 0033).

package verify

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
)

// wanted is the value a condition is about; "": about a value the entry does not
// have, so it asks for nothing.
func wanted(c ir.Condition, body map[string]any) string {
	if c.Holds != "" {
		return wireString(lookup(body, c.Holds))
	}
	return c.Value
}

// current reads what a condition is about: before is its value now, true whether
// the condition holds, t where the settings are written (nil: the entry itself).
func (w *writer) current(c ir.Condition, body map[string]any) (t *target, before string, holds bool, err error) {
	want := wanted(c, body)
	if c.Resource == "" {
		before = wireString(lookup(body, c.Field))
		return nil, before, before == want, nil
	}
	if strings.Contains(c.Resource, "#") {
		return nil, "", want == "" || w.listed(c, body, want), nil
	}
	p := w.settings[c.Resource]
	if p.get == nil || p.set == nil {
		return nil, "", false, fmt.Errorf("no settings %s", c.Resource)
	}
	s := settingsTarget(w.c, p.get, p.set)
	now, err := s.read()
	if err != nil {
		return nil, "", false, fmt.Errorf("settings %s: %w", c.Resource, err)
	}
	before = wireString(lookup(now, c.Field))
	return &s, before, want == "" || before == want || c.Holds != "" && slices.Contains(strings.Split(before, ","), want), nil
}

// meet makes a condition true, where it is not, and returns what restores the
// settings. body is the entry it is about, own writes one of its fields.
func (w *writer) meet(c ir.Condition, body map[string]any, own func(field, value string) error) (undo func() []string, err error) {
	t, before, holds, err := w.current(c, body)
	if err != nil || holds {
		return nil, err
	}
	want := wanted(c, body)
	if strings.Contains(c.Resource, "#") {
		g := w.byID[c.Resource]
		if g == nil {
			return nil, fmt.Errorf("no list %s", c.Resource)
		}
		vals := map[string]string{c.Field: want}
		if c.Match != "" {
			vals[c.Match] = wireString(lookup(body, c.Match))
		}
		id, why, drop := w.create(g, &need{Values: vals}, 1)
		if id == "" {
			return nil, fmt.Errorf("no entry of %s was created: %s", c.Resource, why)
		}
		return drop, nil
	}
	if t == nil {
		return nil, own(c.Field, want)
	}
	if c.Holds != "" && before != "" {
		want = before + "," + want
	}
	if a := t.write(map[string]string{c.Field: want}); !a.saved {
		return nil, fmt.Errorf("settings %s not saved: %s", c.Resource, trunc(a.raw))
	}
	return func() []string {
		if a := t.write(map[string]string{c.Field: before}); !a.saved {
			return []string{fmt.Sprintf("restoring settings %s: %s", c.Resource, trunc(a.raw))}
		}
		return nil
	}, nil
}

// listed: an entry of the list has the value, and the same in Match.
func (w *writer) listed(c ir.Condition, body map[string]any, want string) bool {
	g := w.byID[c.Resource]
	if g == nil || g.search == nil {
		return false
	}
	_, v, _, err := searchAll(w.c, g.search)
	rows, _ := asMap(v)["rows"].([]any)
	return err == nil && slices.ContainsFunc(rows, func(x any) bool {
		row := asMap(x)
		return wireString(row[c.Field]) == want && (c.Match == "" || wireString(row[c.Match]) == wireString(lookup(body, c.Match)))
	})
}

// unmeet makes a condition about a list of settings untrue, so that it can be
// tried without: an earlier test can have left it true. It returns what it changed
// back, nil where there is nothing to change.
func (w *writer) unmeet(c ir.Condition, body map[string]any) func() []string {
	t, before, holds, err := w.current(c, body)
	if err != nil || !holds || t == nil || c.Holds == "" {
		return nil
	}
	rest := slices.DeleteFunc(strings.Split(before, ","), func(s string) bool { return s == wanted(c, body) })
	if a := t.write(map[string]string{c.Field: strings.Join(rest, ",")}); !a.saved {
		return nil
	}
	return func() []string { t.write(map[string]string{c.Field: before}); return nil }
}

// meetForSet tries the conditions of a set about a value the entry does not have
// yet: the value is refused, then the condition is made true and stays so for the
// probes of the field.
func (w *writer) meetForSet(f *family, uuid string, t target) (cleanups []func() []string, findings, notes []string) {
	for _, c := range f.set.Requires {
		if c.Holds == "" {
			continue
		}
		vals := map[string]string{}
		for _, x := range withValues(f.set)[c.Holds] {
			maps.Copy(vals, x.Values)
			vals[c.Holds] = x.Value
			break
		}
		now, err := t.read()
		if err != nil {
			continue
		}
		if vals[c.Holds] == "" {
			if vals[c.Holds] = wireString(lookup(now, c.Holds)); vals[c.Holds] == "" {
				// the value the probes of the field take first (withoutConnection)
				if keys := withoutConnection(node(f.entry, c.Holds), optionKeys(lookup(now, c.Holds))); len(keys) > 0 {
					vals[c.Holds] = keys[0]
				}
			}
		}
		if vals[c.Holds] == "" {
			notes = append(notes, "not tried: "+condition(c)+" (no value for "+c.Holds+")")
			continue
		}
		for k, v := range vals {
			assign(now, k, v)
		}
		if back := w.unmeet(c, now); back != nil {
			cleanups = append([]func() []string{back}, cleanups...)
		}
		switch _, _, holds, err := w.current(c, now); {
		case err != nil || holds:
			notes = append(notes, "not tried without: "+condition(c)+" is true already")
		case t.write(vals).saved:
			findings = append(findings, c.Holds+"="+vals[c.Holds]+" is taken although the data says that "+condition(c)+" is needed first")
		default:
			notes = append(notes, c.Holds+"="+vals[c.Holds]+" refused until "+condition(c)+", as the data says")
		}
		undo, err := w.meet(c, now, nil)
		if err != nil {
			findings = append(findings, condition(c)+": "+err.Error())
		}
		if undo != nil {
			cleanups = append([]func() []string{undo}, cleanups...)
		}
	}
	return cleanups, findings, notes
}

// remove deletes an entry. With try it is first asked without the conditions of
// the data, which the firewall has to refuse. body is the entry as it is now.
func (w *writer) remove(f *family, id string, body map[string]any, try bool) (d deletion) {
	del := func() {
		d.code, d.v, d.raw, d.err = w.c.do("POST", f.del.Path+"/"+id, map[string]any{})
		d.gone = d.err == nil && d.code == 200 && deleted(f.del, asMap(d.v))
	}
	var undo []func() []string
	own := func(field, value string) error {
		if f.set == nil {
			return fmt.Errorf("no set to write %s with", field)
		}
		if a := entryTarget(w.c, f.get, f.set, id, f.entry).write(map[string]string{field: value}); !a.saved {
			return fmt.Errorf("%s=%s not saved: %s", field, value, trunc(a.raw))
		}
		return nil
	}
	for _, c := range f.del.Requires {
		_, _, holds, err := w.current(c, body)
		if try && err == nil && !holds {
			if del(); d.gone {
				d.findings = append(d.findings, "deleted although the data says that "+condition(c)+" is needed first")
				return d
			}
			d.notes = append(d.notes, "refused until "+condition(c)+", as the data says: "+trunc(d.raw))
		}
		u, err := w.meet(c, body, own)
		if err != nil {
			d.findings = append(d.findings, condition(c)+": "+err.Error())
		}
		if u != nil {
			undo = append(undo, u)
		}
	}
	del()
	if d.gone && w.staged(f) && f.del.Apply != "" {
		// kept elsewhere until applied: a deleted interface assignment stays
		// in the configuration, offered by other fields (a bridge's members)
		// and holding its device, until its reconfigure. That applies every
		// pending change and reloads the filter, which is safe because nothing
		// the test writes names the interface it reaches the firewall through
		// (withoutConnection)
		if ac, _, araw, err := w.c.do("POST", f.del.Apply, map[string]any{}); err != nil || ac != 200 {
			d.findings = append(d.findings, fmt.Sprintf("applying the deletion (%s): HTTP %d %s", f.del.Apply, ac, trunc(araw)))
		}
	}
	if d.gone {
		w.forget(f, id, body)
	}
	for _, u := range slices.Backward(undo) {
		d.findings = append(d.findings, u()...)
	}
	return d
}

// deletion is what became of it: the last answer, and what the conditions showed.
type deletion struct {
	code            int
	v               any
	raw             []byte
	err             error
	gone            bool
	findings, notes []string
}

// condition in words.
func condition(c ir.Condition) string {
	of := c.Field
	if c.Resource != "" {
		of = c.Resource + " " + c.Field
	}
	if c.Holds != "" {
		if c.Match != "" {
			return "an entry of " + c.Resource + " with the same " + c.Match + " has the value of " + c.Holds + " in " + c.Field
		}
		return of + " holds the value of " + c.Holds
	}
	return of + " = " + c.Value
}

// because: what meeting a delete's conditions found, for a finding about
// the delete ("" when nothing).
func because(fs []string) string {
	if len(fs) == 0 {
		return ""
	}
	return " (" + strings.Join(fs, "; ") + ")"
}

// staged: writes to the entries of f wait for the apply endpoint
// (model.Staged: interface assignments).
func (w *writer) staged(f *family) bool {
	m := w.models[f.add.Model]
	return m != nil && m.Staged != nil
}
