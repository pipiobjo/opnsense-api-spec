// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Lists whose writes OPNsense holds back until the apply endpoint runs.
// Most models are stored as they are written; the services read them on
// apply, but other models see a saved entry at once. A model without a
// place in the configuration (":memory:") whose own code keeps its entries
// can queue them instead: the interface assignments store only a few
// fields of a write and queue the rest for reconfigure. Until then a field
// of another model that offers assignments filtered on a queued element
// (monit's interface, filtered on enable) does not offer a new one. Which
// fields are stored at once is read from the code of serializeToConfig;
// its forms are reviewed like the checks (validation.go).

package model

import (
	"fmt"
	"slices"
	"strings"
)

// Staged: list Items of the model keeps writes apart until its apply
// endpoint runs, except the fields AddStores (an add) and SetStores (a
// set), which are stored at once. Other models see an entry before the
// apply with only those fields; a field a new entry does not have is
// missing. Config: where the entries are kept in the configuration.
// Unreviewed: the code form when nobody reviewed it; the fields stored at
// once are then unknown and both lists empty.
type Staged struct {
	Items      string   `json:"items"`
	Config     string   `json:"config"`
	AddStores  []string `json:"add_stores,omitempty"`
	SetStores  []string `json:"set_stores,omitempty"`
	Unreviewed string   `json:"unreviewed,omitempty"`
}

// stagedReview: a model class whose save queues writes: its list, where
// the entries are kept, and per reviewed form (hash) what it stores at once.
type stagedReview struct {
	items, config string
	forms         map[string]stagedForm
}

type stagedForm struct {
	releases   string
	adds, sets []string
}

var stagedCode = &checker{methods: []string{"serializetoconfig"}}

// staged by model class.
var stagedModels = map[string]stagedReview{
	// NetworkInterface::serializeToConfig: a new assignment gets an anchor
	// in interfaces.<name> with if and descr (and lock before 26.7.6); a
	// changed one keeps descr and lock ("proactively save the fields that
	// have no direct influence on operation"); everything else, a changed
	// device included, goes to /var/lib/php/tmp/interfaces.todo until
	// interfaces/assignment/reconfigure. Before 26.7.6 the model has no
	// other fields. Measured on 26.7.11p3 (2026-12-26): a new assignment
	// with enable 1 is offered by Kea's and the firewall's interface fields
	// at once, by monit's, the gateways' and the shaper's (filtered on
	// enable) only after reconfigure.
	`opnsense\interfaces\networkinterface`: {items: "interface", config: "interfaces", forms: map[string]stagedForm{
		"94fb8b0b8aea6193": {releases: "26.7-26.7.1", adds: []string{"descr", "if", "lock"}, sets: []string{"descr", "lock"}},
		"08b48e8cef46e876": {releases: "26.7.2-26.7.5 (new uuid is the name)", adds: []string{"descr", "if", "lock"}, sets: []string{"descr", "lock"}},
		"c0ce93ba47a7545f": {releases: "26.7.6-26.7.8 (all fields, queued)", adds: []string{"descr", "if"}, sets: []string{"descr", "lock"}},
		"3f6529d4bb8b0773": {releases: "26.7.9-26.7 (legacy keys omitted as 0)", adds: []string{"descr", "if"}, sets: []string{"descr", "lock"}},
	}},
}

// stagedFor: how model m holds back writes, nil when it stores them as
// they are written.
func (t *TypeIndex) stagedFor(m *Model) *Staged {
	c := strings.ToLower(m.Class)
	r, ok := stagedModels[c]
	if !ok || t.code[c] == "" {
		return nil
	}
	s := &Staged{Items: r.items, Config: r.config}
	f := t.form(c, stagedCode)
	if sf, ok := r.forms[f]; ok {
		s.AddStores, s.SetStores = slices.Clone(sf.adds), slices.Clone(sf.sets)
	} else {
		s.Unreviewed = m.Class + "::serializeToConfig " + f
	}
	return s
}

// stagedForms: the forms of the classes in stagedModels, for Forms.
func (t *TypeIndex) stagedForms() []string {
	var out []string
	for c, r := range stagedModels {
		if t.code[c] == "" {
			continue
		}
		f := t.form(c, stagedCode)
		out = append(out, fmt.Sprintf("%s(staged) %s %s", t.baseName(c), f, orNotReviewed(r.forms[f].releases)))
	}
	return out
}
