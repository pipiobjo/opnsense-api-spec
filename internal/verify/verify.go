// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Package verify runs contract tests of the IR against a running OPNsense
// instance. It must only ever be pointed at a throwaway test instance: the
// write cycle adds and deletes entries.
package verify

import (
	"fmt"
	"sort"
	"time"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// Result of one check against one endpoint.
type Result struct {
	Path     string   `json:"path"`
	Method   string   `json:"method"`
	Check    Check    `json:"check"`
	Status   Status   `json:"status"`
	HTTP     int      `json:"http,omitempty"`
	Findings []string `json:"findings,omitempty"` // what is wrong; decides the status
	Notes    []string `json:"notes,omitempty"`    // remarks that do not fail the check
	// RuntimeRequired: fields the instance rejected as missing when adding
	// an entry with server defaults (write-cycle only), without wrapper
	RuntimeRequired []string `json:"runtime_required,omitempty"`
	// Sample (write-cycle only): the entry the instance accepted, in write
	// form without wrapper; for settings the one field that was changed and
	// restored, with the value it was changed to. Values of option fields
	// come from this instance's options (interfaces, relations) and may
	// not exist elsewhere. Empty, not nil: accepted without any value.
	Sample map[string]any `json:"sample,omitzero"`
	// ReturnedBySearch (write-cycle only): write-only fields whose stored
	// value the search answer contained
	ReturnedBySearch []string `json:"returned_by_search,omitempty"`
	// Generated (write-cycle only): fields that needed a generated value
	// because the server default was rejected.
	Generated []string `json:"generated,omitempty"`
	// InUse (write-cycle only): the checks of what a delete does with an
	// entry naming the deleted one, counted by how they compared with the
	// data (InUseConfirmed ...)
	InUse map[string]int `json:"in_use,omitempty"`
	// diffs (shape checks only): the structured differences behind
	// Findings, so knownGap decides by kind, never by message text
	diffs []shapeDiff
	// rootMissing (read checks only): the answer lacks the root key the
	// data names, or is not JSON; never explained by a gap when the data
	// names a key (knownGap)
	rootMissing bool
	// Lacks (write-cycle only, skipped): what the test VM does not have, so no
	// value could be accepted
	Lacks string `json:"lacks,omitempty"`
	// Steps (write-cycle and staged): the steps that completed: add, read-back,
	// set, read-back-set, del. A missing "set" means the update was not
	// tested (no set endpoint, or the changed value was rejected).
	Steps []string `json:"steps,omitempty"`
	// Probes (field-probe only): every value written and the firewall's
	// verdict on it.
	Probes []Probe `json:"probes,omitempty"`
	// Inert (field-probe only): what a value did that the data says has no effect.
	Inert []Inert `json:"inert,omitempty"`
	// Unprobed (field-probe only): constraints of the probed fields that
	// no probe tries, by name, with the number of fields.
	Unprobed map[string]int `json:"unprobed,omitempty"`
}

// Report is the outcome of a run.
type Report struct {
	Release string `json:"release"`
	// Composition is the id of the catalog state the IR was built from
	// (set by the caller), so a later catalog change is visible as
	// "not verified".
	Composition string `json:"composition,omitempty"`
	Instance    string `json:"instance_version"`
	Generator   string `json:"generator"`
	Date        string `json:"date"`
	// Packages is the package selection the run tested (core "opnsense"
	// and the plugins that were installed). Endpoints of other packages
	// were not tested; the index reports them as untested.
	Packages []string `json:"packages"`
	// NotInstallable: plugins the run tried to install on the test VM and
	// could not (set by the caller). Their endpoints are untested; this is
	// a fault of the test environment or the package, not an upstream API
	// fault, and keeps the release unverified (ADR 0008).
	NotInstallable []string  `json:"not_installable,omitempty"`
	Results        []*Result `json:"results"`
	// UnusedAccepted: entries of verify/accepted.json that apply to this
	// release but covered no failed check in this run (see ApplyAccepted).
	UnusedAccepted []string `json:"unused_accepted,omitempty"`
	// UsedAccepted: entries that covered at least one failed check.
	UsedAccepted []string `json:"used_accepted,omitempty"`
	// Claims: the field probes counted (Summarize), set when the report
	// is written.
	Claims *ClaimSummary `json:"claims,omitempty"`
}

// Run executes all checks for endpoints of the given packages (installed
// on the instance). write enables the add/get/del cycle.
func Run(c *Client, rel *ir.Release, packages map[string]bool, write bool) *Report {
	rep := &Report{Release: rel.Version, Generator: rel.Generator.Version, Date: time.Now().UTC().Format(time.RFC3339)}
	rep.Instance, _ = c.InstanceVersion()
	c.retried = nil // before the first check; the version is not a check
	for p, ok := range packages {
		if ok {
			rep.Packages = append(rep.Packages, p)
		}
	}
	sort.Strings(rep.Packages)
	models := map[string]*model.Model{}
	for _, m := range rel.Models {
		models[m.Class] = m
	}
	for _, e := range rel.Endpoints {
		if !packages[e.Package] {
			continue
		}
		switch {
		case e.Kind == ir.KindModelGet:
			rep.Results = append(rep.Results, c.noted(knownGap(checkModelGet(c, e, models[e.Model]), e)))
		case e.Kind == ir.KindItemSearch && e.Map:
			var entry *model.Node
			if m := models[e.Model]; m != nil {
				entry = m.Find(e.ModelPath)
			}
			rep.Results = append(rep.Results, c.noted(checkMapped(c, e, entry)))
		case e.Kind == ir.KindItemSearch:
			rep.Results = append(rep.Results, c.noted(checkSearch(c, e)))
		case e.Kind == ir.KindItemGet && (len(e.Params) == 0 || e.Params[0].Optional):
			rep.Results = append(rep.Results, c.noted(knownGap(checkItemGet(c, e, models[e.Model]), e)))
		case e.Kind == ir.KindServiceStatus:
			rep.Results = append(rep.Results, c.noted(checkReachable(c, e, "GET")))
		case e.Kind == ir.KindCustom && len(e.Params) == 0 && len(e.Methods) == 1 && e.Methods[0] == "GET":
			rep.Results = append(rep.Results, c.noted(checkReachable(c, e, "GET")))
		}
	}
	if write {
		// settings first: an entry cycle saves its model, which can make a
		// model writable that a fresh firewall refuses (os-tor's invalid
		// defaults); the verdict must be the one a fresh firewall gives
		rep.Results = append(rep.Results, settingsWriteBacks(c, rel, models, packages)...)
		rep.Results = append(rep.Results, keyedCycles(c, rel, models, packages)...)
		// before the entry cycles: what their many writes leave behind (rows-left)
		// keeps nginx from starting
		rep.Results = append(rep.Results, activations(c, rel, models, packages)...)
		rep.Results = append(rep.Results, writeCycles(c, rel, models, packages)...)
		w := newWriter(c, rel, models, packages)
		rep.Results = append(rep.Results, toggles(w, rel, packages)...)
		rep.Results = append(rep.Results, issuing(w, packages)...)
		rep.Results = append(rep.Results, scrambled(w, packages)...)
		rep.Results = append(rep.Results, notStored(c, rel, models, packages)...)
	}
	rep.Results = append(rep.Results, c.schemaResults...)
	SortResults(rep.Results)
	return rep
}

func fail(r *Result, code int, raw []byte, err error) *Result {
	r.HTTP = code
	if err != nil {
		r.Status, r.Findings = StatusError, []string{err.Error()}
		return r
	}
	r.Status, r.Findings = StatusError, []string{fmt.Sprintf("HTTP %d: %s", code, trunc(raw))}
	return r
}

// SortResults: the order of a report's results (path, then check).
func SortResults(rs []*Result) {
	sort.SliceStable(rs, func(i, j int) bool {
		if rs[i].Path != rs[j].Path {
			return rs[i].Path < rs[j].Path
		}
		return rs[i].Check < rs[j].Check
	})
}
