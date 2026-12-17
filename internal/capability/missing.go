// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	"maps"
	"slices"

	"github.com/pipiobjo/opnsense-api-spec/internal/fragment"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
)

// noteMissing keeps what the fragment has and no resource describes: entry lists
// no operation writes and no endpoint names, models with settings that have no
// set, and calls of the web pages that no activation covers. Nothing else would
// mention them (ADR 0032). Each has a reason, from unconfirmed.json, or "not
// known", which "unconfirmed" reports.
func (d *Doc) noteMissing(hash string, f *fragment.Fragment) {
	named := map[string]bool{}
	what := map[string]bool{}
	for _, e := range f.Endpoints {
		named[e.Model+" "+e.ModelPath] = true
		for _, c := range e.PageCalls {
			what["call "+c] = true
		}
	}
	for _, l := range ir.Unwritten(f.Models, f.Endpoints) {
		if !named[l] {
			what["list "+l] = true
		}
	}
	for _, c := range ir.UnwrittenSettings(f.Models, f.Endpoints) {
		what["settings "+c] = true
	}
	if len(what) == 0 {
		return
	}
	if d.Missing == nil {
		d.Missing = map[string]map[string]string{}
	}
	d.Missing[hash] = map[string]string{}
	for _, w := range slices.Sorted(maps.Keys(what)) {
		d.Missing[hash][w] = reasonFor(w, "*", &Field{}, nil, "")
	}
}

func writeMissing(p func(string, ...any), missing map[string]string) {
	if len(missing) == 0 {
		return
	}
	p("### Not described")
	p("")
	p("Parts of this release no resource covers, and calls OPNsense's web pages make")
	p("when they save or apply that are no activation here:")
	p("")
	for _, w := range slices.Sorted(maps.Keys(missing)) {
		p("- %s: %s", code(w), missing[w])
	}
	p("")
}
