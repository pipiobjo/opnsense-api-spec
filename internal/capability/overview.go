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
	LevelNoConfig   Level = "no-config"   // no configuration a user manages
	LevelContainer  Level = "container"   // no fields of its own, nothing to write
	LevelNotWritten Level = "not-written" // a write was tried, the test found no accepted object
	LevelLacks      Level = "lacks"       // the test VM lacks what a write needs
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
	{LevelNoConfig, "nothing to manage", "no stored configuration: a form OPNsense keeps in memory only (diagnostics, the setup assistant), or entries OPNsense creates itself"},
	{LevelNotWritten, "**write not confirmed**", "read only: a write was tried, but the test could not build an object the firewall accepts or stores"},
	{LevelLacks, "**not testable**", "read only: a write needs a device the test VM does not have; see the note"},
	{LevelNoWrite, "**write not tested**", "read only: an operation the test needs to write and clean up is missing or not described"},
	{LevelDiffers, "**differs**", "written or read, but the firewall answered otherwise than described; see the note"},
	{LevelUntested, "**not tested**", "no test result applies to this release"},
}

// row is one resource in the overview.
type row struct {
	id, kind  string
	level     Level
	read      verify.Status
	confirmed int // writable fields that held a value and read it back
	writable  int // fields that are settings
	readOnly  int // fields that only show what the firewall determines
	// unconfirmed: the settings without a confirmation, and why
	unconfirmed map[string]string
	fields      int
	note        string
	activation  activation
}

// activation is what the contract test saw of a resource's activation.
type activation int

const (
	activationNone activation = iota // has none
	activationOpen
	activationAnswered
	activationShown
)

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
	total, confirmed, fields, outputs, others := 0, 0, 0, 0, 0
	shown, answered, untried := 0, 0, 0 // resources by what their activation showed
	var none, undescribed []string
	for _, pkg := range slices.Sorted(maps.Keys(comp.Fragments)) {
		d, hash := docs[pkg], comp.Fragments[pkg]
		if d == nil {
			return "", fmt.Errorf("release %s: no document for %s", release, pkg)
		}
		for _, l := range d.undescribed[hash] {
			undescribed = append(undescribed, code(l))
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
				r := newRow(id, res, hash, rel, notStored(res, hash) || filledBySystem(d, id, res, hash))
				rows[pkg] = append(rows[pkg], r)
				count[r.level]++
				total++
				switch r.activation {
				case activationShown:
					shown++
				case activationAnswered:
					answered++
				case activationOpen:
					untried++
				}
				if r.level != LevelNoConfig {
					confirmed += r.confirmed
					fields += r.writable
					outputs += r.readOnly
				}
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
	p("\"Written\" means stored in the configuration and read back. It does not mean")
	p("that every field was tested. The column \"Settings confirmed\" counts the fields that")
	p("can be changed and held a value that was read back: %d of %d in this release. A", confirmed, fields)
	p("field for which only the empty value or refused values were tried does not count.")
	p("%d more fields are read only and not counted: they show what the firewall", outputs)
	p("determines, such as counters, ids and expiry dates. Not in the")
	p("tables: %d further endpoints that are not resources, such as service restarts,", others)
	p("status and diagnostics.")
	p("")
	p("Stored changes take effect when an activation endpoint is called. The test calls")
	p("it and, where a service is behind it, switches the service on and off: it has to")
	p("run and to stop. That was shown for the activation of %d resources. For %d it is", shown, answered)
	p("only known that the endpoint reports success, for %d the test VM could not tell.", untried)
	p("Whether a service takes over each single field is not tested.")
	p("")
	if len(undescribed) > 0 {
		p("Not in the tables either, because no operation on them is described yet: the")
		p("lists %s (model and path).", strings.Join(undescribed, ", "))
		p("")
	}
	writeUnconfirmed(p, rows)
	for _, pkg := range slices.Sorted(maps.Keys(rows)) {
		rs := rows[pkg]
		written, writable := 0, 0
		for _, r := range rs {
			if r.level == LevelWritten {
				written++
			}
			if r.level != LevelContainer && r.level != LevelNoConfig {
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
		p("| Resource | Kind | Read | Result | Settings confirmed | Note |")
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

// notStored: the resource is the form of a tool or an assistant.
func notStored(res *Resource, hash string) bool {
	return slices.ContainsFunc(res.API, func(a *API) bool { return a.NotStored && applies(a.In, hash) })
}

// filledBySystem: entries no operation adds or changes, and whose controller
// has no other action that could (os-nginx's bans).
func filledBySystem(d *Doc, id string, res *Resource, hash string) bool {
	if res.Kind != "entries" {
		return false
	}
	for _, a := range res.API {
		if applies(a.In, hash) && (a.Operations["add"] != nil || a.Operations["set"] != nil) {
			return false
		}
	}
	ctl, _, _ := strings.Cut(id, "#")
	for path, vs := range d.Actions {
		name, ok := strings.CutPrefix(path, "/api/"+ctl+"/")
		if !ok || !slices.ContainsFunc([]string{"add", "set", "save", "upload", "import"}, func(p string) bool { return strings.HasPrefix(name, p) }) {
			continue
		}
		// the generic set of the whole model is no way to add an entry
		if name != "set" && slices.ContainsFunc(vs, func(a *Action) bool { return contains(a.In, hash) }) {
			return false
		}
	}
	return true
}

// newRow: noConfig says that the resource holds no configuration a user
// manages.
// activationOf: what is known about how changes of res take effect.
func activationOf(res *Resource, v *ResVerify, hash string) activation {
	has := slices.ContainsFunc(res.API, func(a *API) bool { return applies(a.In, hash) && a.Apply != "" })
	switch {
	case !has:
		return activationNone
	case v.Activation != verify.StatusOK:
		return activationOpen
	case verify.ShowsEffect(v.ActivationSteps):
		return activationShown
	}
	return activationAnswered
}

// writeUnconfirmed lists every setting that was tested and not confirmed, by
// reason.
func writeUnconfirmed(p func(string, ...any), rows map[string][]row) {
	by := map[string][]string{}
	n := 0
	for _, pkg := range slices.Sorted(maps.Keys(rows)) {
		for _, r := range rows[pkg] {
			fields := map[string][]string{}
			for f, why := range r.unconfirmed {
				fields[why] = append(fields[why], f)
				n++
			}
			for why, fs := range fields {
				slices.Sort(fs)
				by[why] = append(by[why], code(r.id)+": "+strings.Join(fs, ", "))
			}
		}
	}
	if n == 0 {
		return
	}
	p("### Settings that are not confirmed, and why")
	p("")
	p("In resources that were tested, %d settings:", n)
	p("")
	whys := slices.Sorted(maps.Keys(by))
	for _, why := range whys {
		p("- **%s**", why)
		for _, l := range by[why] {
			p("  - %s", l)
		}
	}
	p("")
}

// readOnly: the field shows what the firewall determines and is no setting: it
// works the value out or gives it itself, or the write endpoint always fills it.
func readOnly(res *Resource, name string, f *Field, hash string) bool {
	if f.ServerSet || f.Volatile && !f.Input {
		return true
	}
	for _, a := range res.API {
		set := a.Operations["set"]
		if !applies(a.In, hash) || set == nil {
			continue
		}
		_, forced := set.Forced[name]
		return forced || set.Key == name || slices.Contains(set.Computed, name)
	}
	return false
}

func newRow(id string, res *Resource, hash string, rel *Release, noConfig bool) row {
	r := row{id: id, kind: res.Kind}
	settings := map[string]bool{}
	for name, vs := range res.Fields {
		for _, f := range vs {
			if applies(f.In, hash) {
				r.fields++
				if settings[name] = !readOnly(res, name, f, hash); settings[name] {
					r.writable++
				} else {
					r.readOnly++
				}
			}
		}
	}
	// the result of the release's own series, where there is one: the
	// published one is the worst of all series (foldVerification)
	v := res.bySeries[hash][rel.Series]
	if v == nil {
		v = res.Verify[hash]
	}
	r.level = levelOf(res, v, r.fields, noConfig)
	if v == nil {
		return r
	}
	r.read = v.Read
	for f := range v.confirmed {
		if settings[f] {
			r.confirmed++
		}
	}
	r.activation = activationOf(res, v, hash)
	r.unconfirmed = v.Unconfirmed
	var notes []string
	switch r.level {
	case LevelWritten:
		if res.Kind == "entries" && !slices.Contains(v.Steps, "set") {
			notes = append(notes, "changing an entry not tested")
		}
		if v.Probe == verify.StatusKnownGap && len(v.Findings) > 0 {
			notes = append(notes, "some values judged otherwise than described: "+code(v.Findings[0]))
		}
	case LevelNoWrite:
		notes = append(notes, missingOps(res, hash))
	case LevelLacks:
		notes = append(notes, "needs "+code(v.Lacks))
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

func levelOf(res *Resource, v *ResVerify, fields int, noConfig bool) Level {
	switch {
	case v == nil:
		return LevelUntested
	case v.Read.Failed() || v.Write.Failed() || v.Probe.Failed():
		return LevelDiffers
	case noConfig:
		return LevelNoConfig
	case v.Write == verify.StatusOK:
		return LevelWritten
	case res.Kind == "settings" && fields == 0:
		return LevelContainer
	case v.Write == "":
		return LevelNoWrite
	case v.Write == verify.StatusSkipped && v.Lacks != "":
		return LevelLacks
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
	if r.writable == 0 {
		return ""
	}
	return fmt.Sprintf("%d of %d", r.confirmed, r.writable)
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
