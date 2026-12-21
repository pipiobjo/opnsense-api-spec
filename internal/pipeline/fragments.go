// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package pipeline

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pipiobjo/opnsense-api-spec/internal/fragment"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/jsonfile"
	"github.com/pipiobjo/opnsense-api-spec/internal/openapi"
	"github.com/pipiobjo/opnsense-api-spec/internal/pkgrepo"
	"github.com/pipiobjo/opnsense-api-spec/internal/schemacheck"
	"github.com/pipiobjo/opnsense-api-spec/internal/verify"
)

// Layout below the dist root (see docs/concepts.md, section 5.3):
//
//	fragments/common/<hash>.openapi.json        shared schemas
//	fragments/<package>/<hash>.{ir,openapi}.json one fragment, written once
//	<release>/compositions/<id>.json            every catalog state seen
//	<release>/composition.json                  the current one
//	<release>/opnsense-<release>.*              release view (current state)
//	index.json                                  compositions and fragment availability

func writeIfAbsent(path string, v any) error {
	if _, err := os.Stat(path); err == nil {
		return nil // content-addressed: same name, same content
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return jsonfile.Write(path, v)
}

func shortHash(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum)[:16], nil
}

// statusOf derives provisional/final from the releases on the mirror.
func statusOf(all []pkgrepo.Release, r pkgrepo.Release) fragment.Status {
	var same []string
	for _, x := range all {
		if x.Series == r.Series {
			same = append(same, x.Version)
		}
	}
	return fragment.StatusFor(r.Version, same, pkgrepo.CompareVersions)
}

// writeFragments stores the fragments of rel and the common document, and
// writes the composition into the release directory.
func writeFragments(rel *ir.Release, dist, releaseDir string, status fragment.Status) (*fragment.Composition, error) {
	common := openapi.RenderCommon(ir.GeneratorVersion)
	commonHash, err := shortHash(common)
	if err != nil {
		return nil, err
	}
	if err := writeIfAbsent(filepath.Join(dist, "fragments", "common", commonHash+".openapi.json"), common); err != nil {
		return nil, err
	}
	commonURL := "file:///fragments/common/" + commonHash + ".openapi.json"
	frags := fragment.Split(rel)
	for _, f := range frags {
		h := f.Hash()
		dir := filepath.Join(dist, "fragments", f.Package)
		sub := *rel
		sub.Models, sub.Endpoints = f.Models, f.Endpoints
		// the IR fragment is content-addressed and never changes ...
		if err := writeIfAbsent(filepath.Join(dir, h+".ir.json"), f); err != nil {
			return nil, err
		}
		// ... its OpenAPI rendering follows the current generator
		// (x-generator), so it is written on every build
		doc, _ := openapi.RenderFragment(&sub, f.Package, h, "../common/"+commonHash+".openapi.json")
		url := "file:///fragments/" + f.Package + "/" + h + ".openapi.json"
		if v := schemacheck.ValidateDocumentAt(doc, url, map[string]any{commonURL: common}); len(v) > 0 {
			return nil, fmt.Errorf("fragment %s %s is not a valid OpenAPI 3.1 document:\n  %s", f.Package, h, strings.Join(v, "\n  "))
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
		if err := jsonfile.Write(filepath.Join(dir, h+".openapi.json"), doc); err != nil {
			return nil, err
		}
	}
	comp := fragment.Compose(rel, frags, status)
	if err := os.MkdirAll(filepath.Join(releaseDir, "compositions"), 0o755); err != nil {
		return nil, err
	}
	compPath := filepath.Join(releaseDir, "compositions", comp.ID()+".json")
	comp.FirstSeen = firstSeen(compPath, time.Now().UTC().Format(time.DateOnly))
	if err := jsonfile.Write(compPath, comp); err != nil {
		return nil, err
	}
	return comp, jsonfile.Write(filepath.Join(releaseDir, "composition.json"), comp)
}

// ReadComposition loads a composition file.
func ReadComposition(path string) (*fragment.Composition, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c fragment.Composition
	return &c, json.Unmarshal(raw, &c)
}

// currentCatalog returns the SHA-256 of the signed packagesite.yaml as it is
// on the mirror now (always downloaded, unless offline).
func (p *Pipeline) currentCatalog(r pkgrepo.Release) (string, string, error) {
	cat, err := p.Client.FetchCatalog(r)
	if err != nil {
		return "", "", err
	}
	if _, err := pkgrepo.VerifyCatalog(cat, p.Keys); err != nil {
		return "", "", err
	}
	core, _ := cat.Lookup("opnsense")
	sum := sha256.Sum256(cat.YAML)
	return fmt.Sprintf("%x", sum), core.Version, nil
}

// Index describes everything in dist/.
type Index struct {
	Generator string                                  `json:"generator"`
	Releases  []IndexRelease                          `json:"releases"`
	Fragments map[string]map[string]*IndexFragmentUse `json:"fragments"` // package -> hash -> use
	// Unavailable: releases on the mirror that were never built because
	// their packages are not available (catalog listed, files refused).
	Unavailable []UnavailableRelease `json:"unavailable,omitempty"`
	// UnusedAccepted: entries of verify/accepted.json that the newest
	// contract test of every series lists as unused and none as used (set
	// by SetUnusedAccepted; the watchdog reports them, tools/ci/alerts.sh).
	UnusedAccepted []string `json:"unused_accepted,omitempty"`
	// RefutedForms: unreviewed code forms of field classes that the newest
	// contract test of a series refuted (ADR 0018), "<form> (<release>):
	// <probe>"; the watchdog reports them, and they are gone once the form
	// is reviewed and the release tested again with that generator.
	RefutedForms []string `json:"refuted_forms,omitempty"`
}

// UnavailableRelease is a release that could not be built.
type UnavailableRelease struct {
	Release string `json:"release"`
	Unavailable
}

// IndexRelease is one release with all catalog states seen.
type IndexRelease struct {
	Release string `json:"release"`
	Series  string `json:"series"`
	Current string `json:"current"` // composition id
	// FirstSeen of the current composition (see fragment.Composition)
	FirstSeen    string            `json:"first_seen,omitempty"`
	Status       fragment.Status   `json:"status"`
	Compositions []string          `json:"compositions"`
	Files        map[string]string `json:"files"` // release view file -> sha256
	// Verified is the last contract test run; NeedsVerification is true
	// when the current composition has not been contract-tested successfully
	// (new release, hotfix, plugin update, new generator or failed run).
	Verified          *IndexVerification `json:"verified,omitempty"`
	NeedsVerification bool               `json:"needs_verification"`
	// SourceUnavailable: a rebuild was due but the mirror refused the
	// packages; the files are from the previous build.
	SourceUnavailable *Unavailable `json:"source_unavailable,omitempty"`
	// Frozen: the release belongs to a series older than the newest
	// pkgrepo.TestedSeries (ADR 0026). It is neither rebuilt nor tested
	// again; its files and its last contract test stay as they are.
	Frozen bool `json:"frozen,omitempty"`
	// Generator that built the current composition: the index's generator,
	// except for a frozen release or one whose packages were no longer
	// available for a rebuild.
	Generator string `json:"generator,omitempty"`
}

// IndexVerification summarizes a contract test run.
type IndexVerification struct {
	Composition string         `json:"composition"`
	Instance    string         `json:"instance"`
	Date        string         `json:"date"`
	Generator   string         `json:"generator"`
	Results     map[string]int `json:"results"` // check/status -> count
	// Failed counts mismatches and errors outside known gaps.
	Failed int `json:"failed"`
	// Untested lists packages with endpoints in the release that the run
	// did not test (plugin not installed, core-only run). A release with
	// untested packages is not verified.
	Untested []string `json:"untested_packages,omitempty"`
	// NotInstallable: the part of Untested the run could not install on
	// the test VM (verify.Report.NotInstallable).
	NotInstallable []string `json:"not_installable,omitempty"`
	// UnusedAccepted and UsedAccepted: the accepted entries of the run
	// (verify.Report).
	UnusedAccepted []string `json:"unused_accepted,omitempty"`
	UsedAccepted   []string `json:"used_accepted,omitempty"`
	// UnreviewedForms: per unreviewed code form the run's probes met,
	// "confirmed", "not confirmed" (a claim never judged on the firewall)
	// or "refuted: <first refuting probe>" (ADR 0018)
	UnreviewedForms map[string]string `json:"unreviewed_forms,omitempty"`
}

// IndexFragmentUse tells where a fragment occurs.
type IndexFragmentUse struct {
	Versions     []string `json:"versions"`
	Compositions []string `json:"compositions"`
}

func addUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// BuildIndex scans dist/<release>/compositions and writes dist/index.json.
func BuildIndex(dist string) error {
	idx := Index{Generator: ir.GeneratorVersion, Fragments: map[string]map[string]*IndexFragmentUse{}}
	dirs, err := os.ReadDir(dist)
	if err != nil {
		return err
	}
	for _, d := range dirs {
		cur, err := ReadComposition(filepath.Join(dist, d.Name(), "composition.json"))
		if err != nil {
			if u := ReadUnavailable(filepath.Join(dist, d.Name())); u != nil {
				idx.Unavailable = append(idx.Unavailable, UnavailableRelease{Release: d.Name(), Unavailable: *u})
			}
			continue // not a release directory
		}
		ent := IndexRelease{Release: cur.Release, Series: cur.Series, Current: cur.ID(), FirstSeen: cur.FirstSeen, Status: cur.Status, Generator: cur.Generator, Files: map[string]string{},
			SourceUnavailable: ReadUnavailable(filepath.Join(dist, d.Name()))}
		comps, _ := filepath.Glob(filepath.Join(dist, d.Name(), "compositions", "*.json"))
		sort.Strings(comps)
		for _, p := range comps {
			c, err := ReadComposition(p)
			if err != nil {
				return err
			}
			ent.Compositions = append(ent.Compositions, c.ID())
			for _, f := range c.Fragments {
				if idx.Fragments[f.Package] == nil {
					idx.Fragments[f.Package] = map[string]*IndexFragmentUse{}
				}
				u := idx.Fragments[f.Package][f.Hash]
				if u == nil {
					u = &IndexFragmentUse{}
					idx.Fragments[f.Package][f.Hash] = u
				}
				u.Versions = addUnique(u.Versions, f.Version)
				u.Compositions = addUnique(u.Compositions, c.ID())
			}
		}
		files, _ := os.ReadDir(filepath.Join(dist, d.Name()))
		for _, f := range files {
			if f.IsDir() || !strings.HasPrefix(f.Name(), "opnsense-") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dist, d.Name(), f.Name()))
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			ent.Files[f.Name()] = fmt.Sprintf("%x", sum)
		}
		if raw, err := os.ReadFile(filepath.Join(dist, d.Name(), "opnsense-"+cur.Release+".verified.json")); err == nil {
			var rep verify.Report
			if err := json.Unmarshal(raw, &rep); err == nil {
				v := &IndexVerification{Composition: rep.Composition, Instance: rep.Instance, Date: rep.Date,
					Generator: rep.Generator, Results: map[string]int{},
					UnusedAccepted: rep.UnusedAccepted, UsedAccepted: rep.UsedAccepted, NotInstallable: rep.NotInstallable,
					UnreviewedForms: formStates(verify.Forms(nil, rep.Results))}
				for _, r := range rep.Results {
					v.Results[r.Key()]++
					if r.Status.Failed() {
						v.Failed++
					}
				}
				if rel, err := ReadIR(filepath.Join(dist, d.Name(), "opnsense-"+cur.Release+".ir.json")); err == nil {
					v.Untested = untested(rel, rep.Packages)
				} else {
					v.Untested = []string{"(IR missing: " + err.Error() + ")"}
				}
				ent.Verified = v
			}
		}
		ent.NeedsVerification = needsVerification(ent.Verified, ent.Current, ent.Generator)
		idx.Releases = append(idx.Releases, ent)
	}
	sort.Slice(idx.Releases, func(i, j int) bool {
		return pkgrepo.CompareVersions(idx.Releases[i].Release, idx.Releases[j].Release) < 0
	})
	var series []string
	for _, r := range idx.Releases {
		series = append(series, r.Series)
	}
	frozen := pkgrepo.FrozenSeries(series)
	for i := range idx.Releases {
		idx.Releases[i].Frozen = slices.Contains(frozen, idx.Releases[i].Series)
	}
	sort.Slice(idx.Unavailable, func(i, j int) bool {
		return pkgrepo.CompareVersions(idx.Unavailable[i].Release, idx.Unavailable[j].Release) < 0
	})
	for _, byHash := range idx.Fragments {
		for _, u := range byHash {
			sort.Strings(u.Versions)
			sort.Strings(u.Compositions)
		}
	}
	idx.setRefutedForms()
	if err := pruneFragments(dist, idx.Fragments); err != nil {
		return err
	}
	return jsonfile.Write(filepath.Join(dist, "index.json"), idx)
}

const refutedPrefix = "refuted: "

// setRefutedForms sets idx.RefutedForms from the newest contract test of
// every series.
func (idx *Index) setRefutedForms() {
	idx.RefutedForms = nil
	for _, r := range idx.newestVerified() {
		if r.Frozen {
			continue // never tested again: a refuted form there could not go away
		}
		for _, f := range slices.Sorted(maps.Keys(r.Verified.UnreviewedForms)) {
			if st := r.Verified.UnreviewedForms[f]; strings.HasPrefix(st, refutedPrefix) {
				idx.RefutedForms = append(idx.RefutedForms, fmt.Sprintf("%s (%s): %s", f, r.Release, strings.TrimPrefix(st, refutedPrefix)))
			}
		}
	}
	sort.Strings(idx.RefutedForms)
}

// formStates: IndexVerification.UnreviewedForms of a run's evidence.
func formStates(ev map[string]*verify.FormEvidence) map[string]string {
	if len(ev) == 0 {
		return nil
	}
	out := map[string]string{}
	for f, e := range ev {
		switch {
		case len(e.Refuted) > 0:
			out[f] = refutedPrefix + e.Refuted[0]
		case e.Confirmed():
			out[f] = "confirmed"
		default:
			out[f] = "not confirmed"
		}
	}
	return out
}

// newestVerified: the newest contract-tested release of every series. Only
// the newest release of a series is tested again, so older results say
// nothing about the current state.
func (idx *Index) newestVerified() []IndexRelease {
	newest := map[string]IndexRelease{}
	for _, r := range idx.Releases {
		if r.Verified == nil {
			continue
		}
		if cur, ok := newest[r.Series]; !ok || pkgrepo.CompareVersions(r.Release, cur.Release) > 0 {
			newest[r.Series] = r
		}
	}
	var out []IndexRelease
	for _, k := range slices.Sorted(maps.Keys(newest)) {
		out = append(out, newest[k])
	}
	return out
}

// pruneFragments deletes fragment files no composition refers to (left
// over from older generator versions). Common documents are kept.
func pruneFragments(dist string, used map[string]map[string]*IndexFragmentUse) error {
	files, _ := filepath.Glob(filepath.Join(dist, "fragments", "*", "*.json"))
	for _, f := range files {
		pkg := filepath.Base(filepath.Dir(f))
		if pkg == "common" {
			continue
		}
		hash := strings.SplitN(filepath.Base(f), ".", 2)[0]
		if used[pkg][hash] == nil {
			if err := os.Remove(f); err != nil {
				return err
			}
		}
	}
	dirs, _ := filepath.Glob(filepath.Join(dist, "fragments", "*"))
	for _, d := range dirs {
		if rest, _ := os.ReadDir(d); len(rest) == 0 {
			_ = os.Remove(d)
		}
	}
	return nil
}

// needsVerification: a release counts as verified only when the last run
// tested the current composition with the generator that built it
// (builtWith), covered every package with endpoints, and nothing failed. A
// failed or partial run is not a verification. Releases that are rebuilt
// are built by this generator; a frozen one (ADR 0026) keeps the
// generator of its last build and stays verified by its last test.
func needsVerification(v *IndexVerification, current, builtWith string) bool {
	return v == nil || v.Composition != current || v.Generator != builtWith || v.Failed > 0 ||
		len(v.Untested) > 0
}

// untested returns the packages with endpoints in rel that are not in
// tested, sorted.
func untested(rel *ir.Release, tested []string) []string {
	have := map[string]bool{}
	for _, p := range tested {
		have[p] = true
	}
	miss := map[string]bool{}
	for _, e := range rel.Endpoints {
		if !have[e.Package] {
			miss[e.Package] = true
		}
	}
	return SortedKeys(miss)
}

// ReadIndex reads dist/index.json.
func ReadIndex(path string) (*Index, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var idx Index
	if err := json.Unmarshal(raw, &idx); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &idx, nil
}

// SetUnusedAccepted sets idx.UnusedAccepted: the entries of list (the
// current verify/accepted.json) that the newest contract-tested release of
// every series lists as unused and none of them as used. Only the newest
// release of a series is re-tested, so older results do not count; an
// entry removed from the list is gone with the next index.
func (idx *Index) SetUnusedAccepted(list []verify.Accepted) {
	unused, used := map[string]bool{}, map[string]bool{}
	for _, r := range idx.newestVerified() {
		for _, id := range r.Verified.UnusedAccepted {
			unused[id] = true
		}
		for _, id := range r.Verified.UsedAccepted {
			used[id] = true
		}
	}
	idx.UnusedAccepted = nil
	for _, a := range list {
		if id := a.ID(); unused[id] && !used[id] {
			idx.UnusedAccepted = append(idx.UnusedAccepted, id)
		}
	}
}

// PlanLeg is one contract test of the workflow matrix.
type PlanLeg struct {
	Release string `json:"release"`
	Series  string `json:"series"`
}

// Plan returns the contract tests of a run in version order: VerifyPlan
// (none with onlyRequested) plus the requested releases. A requested
// release must be built (in the index) and every name must be a release
// name of its series (pkgrepo.ValidRelease), so nothing else reaches the
// workflow matrix; blank entries are ignored.
func (idx *Index) Plan(requested []string, onlyRequested bool) ([]PlanLeg, error) {
	series := map[string]string{}
	for _, r := range idx.Releases {
		series[r.Release] = r.Series
	}
	plan := idx.VerifyPlan()
	if onlyRequested {
		plan = []string{}
	}
	for _, r := range requested {
		if r = strings.TrimSpace(r); r == "" {
			continue
		}
		if _, ok := series[r]; !ok {
			return nil, fmt.Errorf("requested release %q is not built", r)
		}
		if !slices.Contains(plan, r) {
			plan = append(plan, r)
		}
	}
	slices.SortFunc(plan, pkgrepo.CompareVersions)
	legs := []PlanLeg{}
	for _, r := range plan {
		if !pkgrepo.ValidRelease(series[r], r) {
			return nil, fmt.Errorf("index lists %q, not a release name of series %q", r, series[r])
		}
		legs = append(legs, PlanLeg{r, series[r]})
	}
	return legs, nil
}

// VerifyPlan returns the releases a scheduled run contract-tests, in
// version order: the newest release of each series whose current
// composition has not been verified with this generator. Older releases
// keep needs_verification visible in the index and the spec; a full re-run
// after a generator change is a manual dispatch, not a daily cost.
func (idx *Index) VerifyPlan() []string {
	out := []string{}
	for _, r := range idx.newest() {
		if r.NeedsVerification {
			out = append(out, r.Release)
		}
	}
	return out
}

// NewestOf returns the newest release of one series, frozen or not; empty
// when the index has none.
func (idx *Index) NewestOf(series string) string {
	out := ""
	for _, r := range idx.Releases {
		if r.Series == series && (out == "" || pkgrepo.CompareVersions(r.Release, out) > 0) {
			out = r.Release
		}
	}
	return out
}

// Newest returns the newest release of each series, in version order: the
// releases a full local test run covers (tools/parallel.sh), whatever
// their verification state.
func (idx *Index) Newest() []string {
	out := []string{}
	for _, r := range idx.newest() {
		out = append(out, r.Release)
	}
	return out
}

func (idx *Index) newest() []IndexRelease {
	newest := map[string]IndexRelease{}
	for _, r := range idx.Releases {
		if r.Frozen {
			continue // not tested again (ADR 0026)
		}
		if cur, ok := newest[r.Series]; !ok || pkgrepo.CompareVersions(r.Release, cur.Release) > 0 {
			newest[r.Series] = r
		}
	}
	out := slices.Collect(maps.Values(newest))
	sort.Slice(out, func(i, j int) bool { return pkgrepo.CompareVersions(out[i].Release, out[j].Release) < 0 })
	return out
}

// firstSeen: the date a composition was first built. A rebuild keeps the
// recorded date; a composition file without one (built before the field
// existed) stays without, so it never counts as new.
func firstSeen(path, today string) string {
	var old struct {
		FirstSeen *string `json:"first_seen"`
	}
	if err := jsonfile.Read(path, &old); err != nil {
		return today // not built before
	}
	if old.FirstSeen == nil {
		return ""
	}
	return *old.FirstSeen
}
