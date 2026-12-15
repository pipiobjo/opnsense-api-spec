// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/verify"
)

// The overview is the part of a release's notes that says which resources
// the release has and how far the contract test got with each (ADR 0027).
// It is written from the same data consumers read.

// OverviewBegin and OverviewEnd enclose the overview in the release notes;
// tools/ci/publish.sh replaces what is between them.
const (
	OverviewBegin = "<!-- test-overview -->"
	OverviewEnd   = "<!-- /test-overview -->"
)

// maxOverview: GitHub refuses release notes above 125000 characters; the
// rest of the notes needs about 2000.
const maxOverview = 120000

// Level is how far the contract test got with a resource.
type Level string

const (
	LevelWritten    Level = "written"     // written and read back
	LevelContainer  Level = "container"   // no fields of its own, nothing to write
	LevelNotWritten Level = "not-written" // a write was tried, the test found no accepted object
	LevelNoWrite    Level = "no-write"    // no write was tried
	LevelDiffers    Level = "differs"     // the firewall answered otherwise than described
	LevelUntested   Level = "untested"    // no result for this release
)

var levels = []struct {
	level       Level
	short, long string
}{
	{LevelWritten, "**written**", "entries: added, read back, changed, read back and deleted again; settings: one field changed, read back and restored"},
	{LevelContainer, "nothing to write", "no fields of its own: its lists are resources of their own and have their own row"},
	{LevelNotWritten, "**write not confirmed**", "read only: a write was tried, but the test could not build an object the firewall accepts or stores"},
	{LevelNoWrite, "**write not tested**", "read only: an operation the test needs to write and clean up is missing or not described"},
	{LevelDiffers, "**differs**", "written or read, but the firewall answered otherwise than described; see the note"},
	{LevelUntested, "**not tested**", "no test result applies to this release"},
}

// row is one resource in the overview.
type row struct {
	id, kind      string
	level         Level
	read          verify.Status
	tried, fields int // fields set to single values, of all fields
	from          string
	note          string
}

// Overview renders the overview of one release (its current composition).
func Overview(cat *Catalog, docs map[string]*Doc, release string) (string, error) {
	var rel *Release
	for _, r := range cat.Releases {
		if r.Release == release {
			rel = r
		}
	}
	if rel == nil {
		return "", fmt.Errorf("release %s is not in the catalog", release)
	}
	var comp *Composition
	for _, c := range rel.Compositions {
		if c.ID == rel.Current {
			comp = c
		}
	}
	if comp == nil {
		return "", fmt.Errorf("release %s: composition %s is missing", release, rel.Current)
	}

	rows := map[string][]row{}
	count := map[Level]int{}
	total, tried, fields, others := 0, 0, 0, 0
	var none []string
	for _, pkg := range slices.Sorted(maps.Keys(comp.Fragments)) {
		d, hash := docs[pkg], comp.Fragments[pkg]
		if d == nil {
			return "", fmt.Errorf("release %s: no document for %s", release, pkg)
		}
		for _, vs := range d.Actions {
			for _, a := range vs {
				if contains(a.In, hash) {
					others++
				}
			}
		}
		for _, id := range slices.Sorted(maps.Keys(d.Resources)) {
			if res := d.Resources[id]; contains(res.In, hash) {
				r := newRow(id, res, hash, rel)
				rows[pkg] = append(rows[pkg], r)
				count[r.level]++
				total++
				tried += r.tried
				fields += r.fields
			}
		}
		if len(rows[pkg]) == 0 {
			none = append(none, pkg)
		}
	}

	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	p("%s", OverviewBegin)
	p("## Resources and how they are tested")
	p("")
	p("This release has **%d resources** in %d packages. A resource is a settings page", total, len(rows))
	p("or a list of entries that can be read through the API, and mostly written. The")
	p("results come from a throwaway OPNsense VM. Where a resource was tested on")
	p("another release that defines it identically, the note names that release.")
	p("")
	p("| Result | Resources | Meaning |")
	p("|---|---:|---|")
	for _, l := range levels {
		if count[l.level] > 0 {
			p("| %s | %d | %s |", l.short, count[l.level], l.long)
		}
	}
	p("")
	p("\"Written\" does not mean that every field was tested. The column \"Fields tried\"")
	p("counts the fields the test also set one by one, to values OPNsense should")
	p("accept and to values it should refuse: %d of %d in this release. Not in the", tried, fields)
	p("tables: %d further endpoints that are not resources, such as service restarts,", others)
	p("status and diagnostics.")
	p("")
	for _, pkg := range slices.Sorted(maps.Keys(rows)) {
		rs := rows[pkg]
		written, writable := 0, 0
		for _, r := range rs {
			if r.level == LevelWritten {
				written++
			}
			if r.level != LevelContainer {
				writable++
			}
		}
		name := pkg
		if pkg == "opnsense" {
			name = "OPNsense core"
		}
		sum := fmt.Sprintf("%d of %d written", written, writable)
		if writable == 0 {
			sum = "nothing to write"
		}
		p("<details><summary><b>%s</b>: %s</summary>", name, sum)
		p("")
		p("| Resource | Kind | Read | Result | Fields tried | Note |")
		p("|---|---|---|---|---:|---|")
		for _, r := range rs {
			p("| %s | %s | %s | %s | %s | %s |", code(r.id), r.kind, readText(r.read), shortOf(r.level), fieldText(r), r.note)
		}
		p("")
		p("</details>")
	}
	if len(none) > 0 {
		p("")
		p("Packages with an API but without resources: %s.", strings.Join(none, ", "))
	}
	p("%s", OverviewEnd)
	if b.Len() > maxOverview {
		return "", fmt.Errorf("release %s: the overview has %d bytes, more than fit into release notes (%d)", release, b.Len(), maxOverview)
	}
	return b.String(), nil
}

func newRow(id string, res *Resource, hash string, rel *Release) row {
	r := row{id: id, kind: res.Kind}
	for _, vs := range res.Fields {
		for _, f := range vs {
			if applies(f.In, hash) {
				r.fields++
			}
		}
	}
	// the result of the release's own series, where there is one: the
	// published one is the worst of all series (foldVerification)
	v := res.bySeries[hash][rel.Series]
	if v == nil {
		v = res.Verify[hash]
	}
	r.level = levelOf(res, v, r.fields)
	if v == nil {
		return r
	}
	r.read, r.tried = v.Read, len(v.Probes)
	var notes []string
	switch r.level {
	case LevelWritten:
		if res.Kind == "entries" && !slices.Contains(v.Steps, "set") {
			notes = append(notes, "changing an entry not tested")
		}
	case LevelNoWrite:
		notes = append(notes, missingOps(res, hash))
	case LevelNotWritten, LevelDiffers:
		if len(v.Findings) > 0 {
			notes = append(notes, code(v.Findings[0]))
		}
	}
	if v.Release != rel.Release {
		notes = append(notes, "tested on "+v.Release)
	}
	r.note = strings.Join(slices.DeleteFunc(notes, func(s string) bool { return s == "" }), "; ")
	return r
}

func levelOf(res *Resource, v *ResVerify, fields int) Level {
	switch {
	case v == nil:
		return LevelUntested
	case v.Read.Failed() || v.Write.Failed() || v.Probe.Failed():
		return LevelDiffers
	case v.Write == verify.StatusOK:
		return LevelWritten
	case res.Kind == "settings" && fields == 0:
		return LevelContainer
	case v.Write == "":
		return LevelNoWrite
	case v.Write == verify.StatusSkipped:
		return LevelNotWritten
	}
	return LevelDiffers // known-gap, accepted
}

// missingOps names the operations a write test needs and the data lacks.
func missingOps(res *Resource, hash string) string {
	need := []string{"add", "get", "del"}
	if res.Kind == "settings" {
		need = []string{"get", "set"}
	}
	var missing []string
	for _, a := range res.API {
		if !applies(a.In, hash) {
			continue
		}
		for _, op := range need {
			if a.Operations[op] == nil {
				missing = append(missing, code(op))
			}
		}
	}
	if len(missing) == 0 {
		return ""
	}
	return "no described " + strings.Join(missing, ", ")
}

func shortOf(l Level) string {
	for _, x := range levels {
		if x.level == l {
			return x.short
		}
	}
	return string(l)
}

func readText(s verify.Status) string {
	switch s {
	case verify.StatusOK:
		return "yes"
	case "", verify.StatusSkipped:
		return "not tested"
	}
	return "differs"
}

func fieldText(r row) string {
	if r.fields == 0 {
		return ""
	}
	return fmt.Sprintf("%d of %d", r.tried, r.fields)
}

// code renders text from the firewall or the sources as a code span that
// cannot leave its table cell: no Markdown, HTML, links or @mentions.
func code(s string) string {
	s = strings.Join(strings.Fields(strings.ReplaceAll(s, "`", "'")), " ")
	if r := []rune(s); len(r) > 160 {
		s = string(r[:159]) + "…"
	}
	return "`" + strings.ReplaceAll(s, "|", `\|`) + "`"
}
