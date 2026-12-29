// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Package capability builds the capability data: one language-neutral
// document per package that describes every resource (settings and entry
// lists), its fields and actions over all known versions, with
// availability by fragment and the verification results. Clients and
// providers read this instead of the per-release OpenAPI documents.
// The format is described in docs/capabilities.md and
// internal/capability/capability.schema.json (published in the archive as
// capability.schema.json).
package capability

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/fragment"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/jsonfile"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
	"github.com/pipiobjo/opnsense-api-spec/internal/pkgrepo"
	"github.com/pipiobjo/opnsense-api-spec/internal/verify"
)

// Format is the major version of the document format. Additions (new
// keys) do not change it; consumers ignore keys they do not know.
const Format = 1

// All is the shorthand for "in every fragment of the enclosing resource".
const All = "*"

// Catalog is catalog.json: which core versions exist and which framework
// each one has. Together with Doc.Select it maps what a firewall reports
// (core version, installed package versions) to fragments.
type Catalog struct {
	Format    int    `json:"format"`
	Generator string `json:"generator"`
	// DataID identifies this data state: the first 16 hex digits of the
	// SHA-256 over every file Write produces, with catalog.json encoded
	// with an empty DataID (DataIDOf). Same data, same ID; any change in
	// any document gives a new one. Releases are tagged catalog-v<format>-<id>.
	DataID   string               `json:"data_id,omitempty"`
	Cores    map[string]*Core     `json:"cores"`    // core version (26.7.9_1) -> framework
	Releases []*Release           `json:"releases"` // in version order
	Packages map[string]*PkgEntry `json:"packages"` // package -> document file
	// FrozenSeries: series that are neither rebuilt nor tested again (ADR
	// 0026 of opnsense-api-spec): their data and results are those of their
	// last build and test. OPNsense no longer supports them.
	FrozenSeries []string `json:"frozen_series,omitempty"`
}

// Core is one core package version.
type Core struct {
	Release   string `json:"release"`
	Series    string `json:"series"`
	Framework string `json:"framework"`
}

// Release is one OPNsense release with its catalog states.
type Release struct {
	Release      string         `json:"release"`
	Series       string         `json:"series"`
	Status       string         `json:"status"` // provisional, final
	Current      string         `json:"current"`
	Compositions []*Composition `json:"compositions"`
}

// Composition is one catalog state: package -> fragment.
type Composition struct {
	ID        string            `json:"id"`
	Core      string            `json:"core"`
	Framework string            `json:"framework"`
	Generator string            `json:"generator"` // generator the fragments were built with
	Fragments map[string]string `json:"fragments"`
	Verified  *Verification     `json:"verified,omitempty"`
}

// Verification summarises a contract test run of a composition.
type Verification struct {
	Date      string         `json:"date"`
	Generator string         `json:"generator"`
	Instance  string         `json:"instance"`
	Packages  []string       `json:"packages"` // installed during the run
	Results   map[string]int `json:"results"`  // check/status -> count
}

// PkgEntry points to a package document.
type PkgEntry struct {
	File      string   `json:"file"`
	Fragments []string `json:"fragments"`
}

// Doc is the capability document of one package.
type Doc struct {
	Format    int                  `json:"format"`
	Package   string               `json:"package"`
	Generator string               `json:"generator"`
	Fragments map[string]*Fragment `json:"fragments"`
	// Select maps framework -> package version -> fragment.
	Select    map[string]map[string]string `json:"select"`
	Resources map[string]*Resource         `json:"resources"`
	Actions   map[string][]*Action         `json:"actions,omitempty"`

	// Missing: fragment -> what it has and no resource describes, with the reason
	// (missing.go)
	Missing map[string]map[string]string `json:"missing,omitempty"`

	rawRes map[string]*rawResource
	rawAct map[string]*rawAction
	// forms: the contract tests' evidence about unreviewed code forms
	forms map[string]*verify.FormEvidence
}

// Fragment is one API state of the package.
type Fragment struct {
	Versions []string `json:"versions"`
	Cores    []string `json:"cores"`    // core versions it was seen with
	Releases []string `json:"releases"` // OPNsense releases it was seen in
	Order    int      `json:"order"`    // 0 = oldest first appearance
}

// Resource is a settings model or an entry list.
type Resource struct {
	Kind string `json:"kind"` // settings, entries
	// Family: one of several resources on the same model path, told apart
	// by their own add and search endpoints (bind: primary, secondary,
	// forward domains); the identifier ends in "@<family>".
	Family string                `json:"family,omitempty"`
	In     []string              `json:"in"`
	API    []*API                `json:"api"`
	Fields map[string][]*Field   `json:"fields"`
	Verify map[string]*ResVerify `json:"verified,omitempty"` // fragment -> result
	// SharedWith lists other resources of this package that address the
	// same model data (same model class and model path in some fragment).
	SharedWith []string `json:"shared_with,omitempty"`
	// bySeries collects the results while Build reads the reports
	// (fragment -> series -> result); foldVerification turns it into Verify,
	// and the overview shows a release its own series' result.
	bySeries map[string]map[string]*ResVerify
}

// API is how the resource is addressed in some fragments.
type API struct {
	In        any    `json:"in"`
	Model     string `json:"model"`
	ModelPath string `json:"model_path,omitempty"`
	Wrapper   string `json:"wrapper,omitempty"`
	Apply     string `json:"apply,omitempty"`
	// ApplyMore: further service actions that activate changes, called
	// after Apply in this order (ir.Endpoint.ApplyMore)
	ApplyMore  []string              `json:"apply_more,omitempty"`
	Operations map[string]*Operation `json:"operations"`
	// NotStored: OPNsense keeps the model in memory only (model.FormOnly): a
	// set changes no configuration, whatever it answers; some start a run or
	// create a job with the values (diagnostics, os-iperf)
	NotStored bool `json:"not_stored,omitempty"`
	// Staged: writes to the entries wait for the apply endpoint before
	// OPNsense uses them (model.Staged)
	Staged *Staged `json:"staged,omitempty"`
	// ApplyOthers: activations of other services that collect this
	// resource's data through a plugin hook (model.FollowUp), called after
	// Apply and ApplyMore when their conditions hold
	ApplyOthers []*ApplyOther `json:"apply_others,omitempty"`
	// Gaps of the stored data as a whole: custom-save when the model saves
	// through its own code, or the entries are converted on the way
	Gaps []string `json:"gaps,omitempty"`
}

// ApplyOther: after a write to the resource, Path activates it in another
// service (Unbound registers the names of Kea's reservations), when every
// condition holds: Field of the settings resource Resource has the value
// Equals (Unbound runs and registers static mappings); none: always.
// Because names the plugin hook that ties them.
type ApplyOther struct {
	Path    string  `json:"path"`
	When    []*When `json:"when,omitempty"`
	Because string  `json:"because"`
}

// When: a condition of an ApplyOther.
type When struct {
	Resource string `json:"resource"`
	Field    string `json:"field"`
	Equals   string `json:"equals"`
	class    string // the model class of the settings, until Build resolves Resource
}

// Staged: writes to the entries of a resource wait for its apply endpoint
// before OPNsense uses them, except the fields AddStores (stored by an add)
// and SetStores (by a set). Until the apply, other resources see a new
// entry with only the fields AddStores: a field whose options are filtered
// on another field of it (Relation.Filters) does not offer it yet; a
// changed entry keeps its stored values but for SetStores. Unknown: which
// fields are stored at once is not reviewed for these releases; both
// lists are empty.
type Staged struct {
	AddStores []string `json:"add_stores"`
	SetStores []string `json:"set_stores"`
	Unknown   bool     `json:"unknown,omitempty"`
}

// Operation is one endpoint of a resource.
type Operation struct {
	Path    string   `json:"path"`
	Methods []string `json:"methods"`
	Params  []string `json:"params,omitempty"`
	// Wrapper is the key around the object in request and response bodies;
	// Outer an additional key around the wrapper in the response (rare).
	Wrapper string `json:"wrapper,omitempty"`
	Outer   string `json:"outer,omitempty"`
	// Key: the path takes the value of this field, not a uuid. Without
	// a wrapper the object is the whole body
	Key string `json:"key,omitempty"`
	// Map: the answer or body is an object, key of an entry -> the entry, or
	// -> the value of the field MapField (ir.Endpoint.Map)
	Map      bool   `json:"map,omitempty"`
	MapField string `json:"map_field,omitempty"`
	// Section: a settings get or set that shows or takes this section only
	Section string `json:"section,omitempty"`
	// IDField, Needs: the id of an update is a key of the body, which must have
	// these keys; Replaces: an add with an existing value of this field updates
	// that entry. Takes: the parameters of an add without a body are the values
	// of these fields; Returns, Once: fields, and values shown nowhere else, in
	// its answer (ir.Endpoint)
	IDField string   `json:"id_field,omitempty"`
	Needs   []string `json:"needs,omitempty"`
	// Requires: what must be true before the operation (ir.Condition)
	Requires []ir.Condition `json:"requires,omitempty"`
	// Joins: fields that go and come as one value (ir.Join)
	Joins    []ir.Join `json:"joins,omitempty"`
	Replaces string    `json:"replaces,omitempty"`
	Takes    []string  `json:"takes,omitempty"`
	Returns  []string  `json:"returns,omitempty"`
	Once     []string  `json:"once,omitempty"`
	// Forced: fields this endpoint sets to a fixed value; Computed: fields
	// it fills itself. A value sent for them is overwritten.
	Forced   map[string]string `json:"forced,omitempty"`
	Computed []string          `json:"computed,omitempty"`
	// MayCompute: fields it fills under a condition only; Sends: values every
	// change must send unless the caller has others
	MayCompute  []string          `json:"may_compute,omitempty"`
	Sends       map[string]string `json:"sends,omitempty"`
	Transformed []string          `json:"transformed,omitempty"` // writable, stored in another form
	Adds        []string          `json:"adds,omitempty"`        // an item get answers with these keys too, not stored
	// Answer: how the endpoint says that it stored the values, when it is
	// not {"result": "saved"}
	// InUse: for a delete, what becomes of the entries that refer to the
	// deleted one (ir.InUse)
	InUse  *ir.InUse          `json:"in_use,omitempty"`
	Answer *controller.Answer `json:"answer,omitempty"`
	Source string             `json:"source"`
	Gaps   []string           `json:"gaps,omitempty"`
}

// Field is one variant of a field.
type Field struct {
	In        any    `json:"in,omitempty"`
	Type      string `json:"type"`
	Base      string `json:"base,omitempty"`
	ReadShape string `json:"read_shape,omitempty"`
	Multiple  bool   `json:"multiple,omitempty"`
	Required  bool   `json:"required,omitempty"`
	Volatile  bool   `json:"volatile,omitempty"`
	// StoredIn: the value is kept elsewhere, where another object can have it
	// too. Input: volatile, and used while the entry is stored.
	StoredIn string `json:"stored_in,omitempty"`
	Input    bool   `json:"input,omitempty"`
	// List: the value is a list of elements (multiple, AsList, a type
	// that splits its value on read); nil for single values.
	List *model.List `json:"list,omitempty"`
	// Rows: the value is a list of objects (read_shape "rows")
	Rows *Rows `json:"rows,omitempty"`
	// ServerSet: the firewall fills the field itself or discards a value
	// sent; WriteOnly: get returns it empty (search may not); EmptyIgnored:
	// writing "" does not clear it; EmptyFilled: for "" the firewall
	// stores a value of its own. Consumers use these flags instead of a list
	// of field types.
	ServerSet    bool              `json:"server_set,omitempty"`
	WriteOnly    bool              `json:"write_only,omitempty"`
	EmptyIgnored bool              `json:"empty_ignored,omitempty"`
	EmptyFilled  bool              `json:"empty_filled,omitempty"`
	Numbered     bool              `json:"numbered,omitempty"`
	Default      *string           `json:"default,omitempty"`
	Options      []model.Option    `json:"options,omitempty"`
	Relations    []model.Relation  `json:"relations,omitempty"`
	Props        map[string]string `json:"constraints,omitempty"`
	// Limits: the derived limits of a non-empty value (model.Limits)
	Limits *model.Limits `json:"limits,omitempty"`
	Gaps   []string      `json:"gaps,omitempty"`
}

// Rows is a list of objects as the value of a field: every object has
// every member of Fields, as a plain string (model.Rows). The variants of a
// member are those of the field, so a member has no "in" of its own.
type Rows struct {
	Items  string            `json:"items"`
	Fields map[string]*Field `json:"fields"`
}

// Action is an endpoint that is not a resource operation (service
// actions, custom actions), in some fragments.
type Action struct {
	In      []string `json:"in"`
	Kind    string   `json:"kind"`
	Methods []string `json:"methods"`
	Params  []string `json:"params,omitempty"`
	Model   string   `json:"model,omitempty"`
	Source  string   `json:"source"`
	// Done: how an activation answers success, where that is not "ok"
	Done *ir.ApplyAnswer `json:"done,omitempty"`
	// Service: the switch and the status of what it starts and stops
	Service *ir.Service `json:"service,omitempty"`
	Gaps    []string    `json:"gaps,omitempty"`
}

// ResVerify is the contract test result of a resource in one fragment.
type ResVerify struct {
	Release     string `json:"release"`
	Composition string `json:"composition"`
	Generator   string `json:"generator"`
	Date        string `json:"date"`
	// Read: worst status of the read checks (shape, schema) of the get and
	// search operations; absent when none ran.
	Read verify.Status `json:"read,omitempty"`
	// Write: status of the write cycle (entries only); absent when none ran.
	Write           verify.Status  `json:"write,omitempty"`
	Steps           []string       `json:"steps,omitempty"`
	Sample          map[string]any `json:"sample,omitzero"`
	Generated       []string       `json:"generated,omitempty"`
	RuntimeRequired []string       `json:"runtime_required,omitempty"`
	Findings        []string       `json:"findings,omitempty"`
	// Lacks: what the test VM does not have, which is why the write was skipped
	Lacks string `json:"lacks,omitempty"`
	// ReturnedBySearch: write-only fields whose stored value the search
	// answer contained.
	ReturnedBySearch []string `json:"returned_by_search,omitempty"`
	// SameDefinitionAs: this fragment was not tested; the result is the
	// one of the named fragment, where the resource is defined identically.
	SameDefinitionAs string `json:"same_definition_as,omitempty"`
	// Activation: the worst status of the resource's activations (API.Apply,
	// ApplyMore) when the test called them; ActivationSteps what they showed:
	// "answered" (it says so), "on" and "off" (the service followed its switch)
	// or "effect". With several, those of the weakest.
	Activation      verify.Status `json:"activation,omitempty"`
	ActivationSteps []string      `json:"activation_steps,omitempty"`
	// Unconfirmed: the settings of the resource for which no value was written
	// and read back, with the reason (verify/unconfirmed.json).
	Unconfirmed map[string]string `json:"unconfirmed,omitempty"`
	// Probe: status of the field probes (ADR 0017); absent when none ran.
	Probe verify.Status `json:"probe,omitempty"`
	// Probes: per field, the values the firewall accepted and rejected,
	// each written alone to an otherwise valid object. Rejections that
	// named only other fields are left out: they say nothing about the
	// value.
	Probes map[string]*Verdicts `json:"probes,omitempty"`

	// confirmed: the fields that held a value, not the empty one, and read
	// it back (Overview; confirmedFields)
	confirmed map[string]bool
}

// Verdicts are the firewall's verdicts on values of one field.
type Verdicts struct {
	Accepted []string `json:"accepted,omitempty"`
	Rejected []string `json:"rejected,omitempty"`
	// Offered: for a field whose values the firewall offers
	// (limits.offered), the keys it offered when the probes ran; the
	// verdicts hold against those
	Offered []string `json:"offered,omitempty"`
}

// Build reads dist/ (compositions, fragments, verification reports) and
// returns the catalog and one document per package.
func Build(dist string) (*Catalog, map[string]*Doc, error) {
	comps, reports, err := readCompositions(dist)
	if err != nil {
		return nil, nil, err
	}
	comps = dropStale(comps)
	// a form is one code, wherever it occurs: the evidence of every
	// contract test counts for every release
	var forms map[string]*verify.FormEvidence
	for _, id := range slices.Sorted(maps.Keys(reports)) {
		forms = verify.Forms(forms, reports[id].Results)
	}
	seriesOf := map[string]string{} // release -> series
	cat := &Catalog{Format: Format, Generator: ir.GeneratorVersion, Cores: map[string]*Core{}, Packages: map[string]*PkgEntry{}}
	docs := map[string]*Doc{}
	byRelease := map[string]*Release{}
	firstSeen := map[string]map[string]int{} // package -> hash -> index of first composition
	selGen := map[string]string{}            // select key -> generator of the chosen fragment
	for i, c := range comps {
		cat.Cores[c.CoreVersion] = &Core{Release: c.Release, Series: c.Series, Framework: c.FrameworkHash}
		seriesOf[c.Release] = c.Series
		r := byRelease[c.Release]
		if r == nil {
			r = &Release{Release: c.Release, Series: c.Series}
			byRelease[c.Release] = r
			cat.Releases = append(cat.Releases, r)
		}
		r.Status, r.Current = string(c.Status), c.ID() // comps are in order: last wins
		cc := &Composition{ID: c.ID(), Core: c.CoreVersion, Framework: c.FrameworkHash, Generator: c.Generator, Fragments: map[string]string{}}
		if rep := reports[c.ID()]; rep != nil {
			v := &Verification{Date: rep.Date, Generator: rep.Generator, Instance: rep.Instance, Packages: rep.Packages, Results: map[string]int{}}
			for _, res := range rep.Results {
				v.Results[res.Key()]++
			}
			cc.Verified = v
		}
		r.Compositions = append(r.Compositions, cc)
		for _, f := range c.Fragments {
			cc.Fragments[f.Package] = f.Hash
			d := docs[f.Package]
			if d == nil {
				d = &Doc{Format: Format, Package: f.Package, Generator: ir.GeneratorVersion,
					Fragments: map[string]*Fragment{}, Select: map[string]map[string]string{}, Resources: map[string]*Resource{}, forms: forms}
				docs[f.Package] = d
				firstSeen[f.Package] = map[string]int{}
			}
			fr := d.Fragments[f.Hash]
			if fr == nil {
				fr = &Fragment{}
				d.Fragments[f.Hash] = fr
				firstSeen[f.Package][f.Hash] = i
			}
			fr.Versions = addUnique(fr.Versions, f.Version)
			fr.Cores = addUnique(fr.Cores, c.CoreVersion)
			fr.Releases = addUnique(fr.Releases, c.Release)
			sel := d.Select[c.FrameworkHash]
			if sel == nil {
				sel = map[string]string{}
				d.Select[c.FrameworkHash] = sel
			}
			// the same package version on the same framework has the same
			// sources; two fragments can only come from two generator
			// versions (older catalog states are not rebuilt). The newer
			// generator wins; anything else means the key is not unique.
			key := f.Package + " " + c.FrameworkHash + " " + f.Version
			if prev, ok := sel[f.Version]; ok && prev != f.Hash {
				switch cmp := pkgrepo.CompareVersions(c.Generator, selGen[key]); {
				case cmp == 0:
					return nil, nil, fmt.Errorf("%s %s with framework %s maps to two fragments (%s, %s); the selection key is not unique",
						f.Package, f.Version, c.FrameworkHash, prev, f.Hash)
				case cmp < 0:
					continue
				}
			}
			sel[f.Version] = f.Hash
			selGen[key] = c.Generator
		}
	}
	var allSeries []string
	for _, s := range seriesOf {
		allSeries = append(allSeries, s)
	}
	cat.FrozenSeries = pkgrepo.FrozenSeries(allSeries)
	for pkg, d := range docs {
		order := sortedByFirstSeen(firstSeen[pkg])
		for i, h := range order {
			d.Fragments[h].Order = i
		}
		for _, h := range order {
			frag, err := readFragment(dist, pkg, h)
			if err != nil {
				return nil, nil, err
			}
			d.add(h, frag)
		}
		d.finish(order)
		for _, c := range comps {
			if rep := reports[c.ID()]; rep != nil {
				for _, f := range c.Fragments {
					if f.Package == pkg && contains(rep.Packages, pkg) {
						d.addVerification(f.Hash, c, rep)
					}
				}
			}
		}
		d.foldVerification(cat.FrozenSeries)
		d.carryVerification(seriesOf)
		cat.Packages[pkg] = &PkgEntry{File: "capabilities/" + pkg + ".json", Fragments: order}
	}
	resolveConditions(docs)
	return cat, docs, nil
}

// dropStale leaves out the compositions of a release that were built by an
// older generator when the release has one built by this generator. The
// pipeline rebuilds only a release's current catalog state, so older
// hotfix revisions keep fragments of older derivations; a client would
// otherwise pick them for those revisions. Without them it falls back to
// the same release's current state (capabilities.md, selection rule 1).
func dropStale(comps []*fragment.Composition) []*fragment.Composition {
	current := map[string]bool{}
	for _, c := range comps {
		if c.Generator == ir.GeneratorVersion {
			current[c.Release] = true
		}
	}
	var out []*fragment.Composition
	for _, c := range comps {
		if !current[c.Release] || c.Generator == ir.GeneratorVersion {
			out = append(out, c)
		}
	}
	return out
}

// readCompositions returns all compositions in version order (by core
// version, then catalog id) and the verification reports by composition.
func readCompositions(dist string) ([]*fragment.Composition, map[string]*verify.Report, error) {
	files, err := filepath.Glob(filepath.Join(dist, "*", "compositions", "*.json"))
	if err != nil {
		return nil, nil, err
	}
	var comps []*fragment.Composition
	for _, p := range files {
		var c fragment.Composition
		if err := jsonfile.Read(p, &c); err != nil {
			return nil, nil, err
		}
		comps = append(comps, &c)
	}
	if len(comps) == 0 {
		return nil, nil, fmt.Errorf("%s: no compositions found", dist)
	}
	sort.SliceStable(comps, func(i, j int) bool {
		if c := pkgrepo.CompareVersions(comps[i].CoreVersion, comps[j].CoreVersion); c != 0 {
			return c < 0
		}
		return comps[i].ID() < comps[j].ID()
	})
	reports := map[string]*verify.Report{}
	vfiles, _ := filepath.Glob(filepath.Join(dist, "*", "opnsense-*.verified.json"))
	for _, p := range vfiles {
		var rep verify.Report
		if err := jsonfile.Read(p, &rep); err != nil {
			return nil, nil, err
		}
		// a report without composition or package list (older generators)
		// cannot say what it tested; it does not count
		if rep.Composition != "" && len(rep.Packages) > 0 {
			reports[rep.Composition] = &rep
		}
	}
	return comps, reports, nil
}

func readFragment(dist, pkg, hash string) (*fragment.Fragment, error) {
	var f fragment.Fragment
	return &f, jsonfile.Read(filepath.Join(dist, "fragments", pkg, hash+".ir.json"), &f)
}

// per-fragment raw values, merged into variants by finish
type rawResource struct {
	kind   string
	family string
	api    map[string]*API
	fields map[string]map[string]*Field // field -> hash -> descriptor
}

type rawAction struct {
	byHash map[string]*Action
}

func (d *Doc) raw() (map[string]*rawResource, map[string]*rawAction) {
	if d.rawRes == nil {
		d.rawRes, d.rawAct = map[string]*rawResource{}, map[string]*rawAction{}
	}
	return d.rawRes, d.rawAct
}

// ResourceID returns the stable identifier of the resource an endpoint
// belongs to: "<module>/<controller>" for settings,
// "<module>/<controller>#<model path>" for entry lists; "" for actions.
func ResourceID(e *ir.Endpoint) (id, kind, op string) {
	k := string(e.Kind)
	switch {
	case e.Kind == ir.KindModelGet || e.Kind == ir.KindModelSet:
		if e.Model == "" {
			return "", "", ""
		}
		return e.Module + "/" + e.Controller, "settings", strings.TrimPrefix(k, "model.")
	case strings.HasPrefix(k, "item.") && e.ModelPath != "" && e.Model != "":
		return e.Module + "/" + e.Controller + "#" + e.ModelPath, "entries", strings.TrimPrefix(k, "item.")
	}
	return "", "", ""
}

func (d *Doc) add(hash string, f *fragment.Fragment) {
	res, acts := d.raw()
	models := map[string]*model.Model{}
	for _, m := range f.Models {
		models[m.Class] = m
	}
	d.noteMissing(hash, f)
	// group endpoints per resource; prefer one endpoint per operation
	groups := map[string][]cand{}
	kinds := map[string]string{}
	var loose []*ir.Endpoint
	for _, e := range ir.WithAdds(f.Endpoints) {
		id, kind, op := ResourceID(e)
		if id == "" || kind == "settings" && e.Wrapper == "" {
			// a settings operation whose root key is not derived is an
			// action: a client cannot address it
			loose = append(loose, e)
			continue
		}
		groups[id] = append(groups[id], cand{e, op})
		kinds[id] = kind
	}
	// settings are read before they are written (read-back, partial
	// updates): without a get they are no resource; the set endpoint alone
	// (os-acme-client's accounts/set, the generic set inherited next to an
	// own entry get) is an action
	for id, cs := range groups {
		if kinds[id] != "settings" || slices.ContainsFunc(cs, func(c cand) bool { return c.op == "get" }) {
			continue
		}
		for _, c := range cs {
			loose = append(loose, c.e)
		}
		delete(groups, id)
	}
	for gid, all := range groups {
		for _, fam := range families(all) {
			id, cs, chosen := gid, all, fam.Chosen
			if fam.Name != "" {
				id = gid + "@" + fam.Name
			}
			kinds[id] = kinds[gid]
			var first *ir.Endpoint
			ops := map[string]*Operation{}
			for _, c := range cs {
				if chosen[c.op] != c.e {
					if !fam.Member[c.e] {
						loose = append(loose, c.e) // second endpoint of the same kind: an action
					}
					continue
				}
				ops[c.op] = operation(c.e)
				if first == nil || c.e.Path < first.Path {
					first = c.e
				}
			}
			r := res[id]
			if r == nil {
				r = &rawResource{kind: kinds[id], family: fam.Name, api: map[string]*API{}, fields: map[string]map[string]*Field{}}
				res[id] = r
			}
			a := &API{Model: first.Model, ModelPath: first.ModelPath, Operations: ops}
			for _, c := range cs {
				if chosen[c.op] == c.e {
					if a.Wrapper == "" {
						a.Wrapper = c.e.Wrapper
					}
					if a.Apply == "" {
						a.Apply, a.ApplyMore = c.e.Apply, c.e.ApplyMore
					}
				}
			}
			r.api[hash] = a
			m := models[first.Model]
			if m == nil {
				continue
			}
			var root *model.Node
			if r.kind == "settings" {
				root = m.Root
			} else {
				root = m.Find(first.ModelPath)
			}
			a.NotStored = m.FormOnly()
			if s := m.Staged; s != nil && r.kind == "entries" && s.Items == first.ModelPath {
				a.Staged = &Staged{AddStores: nonNilStrings(s.AddStores), SetStores: nonNilStrings(s.SetStores), Unknown: s.Unreviewed != ""}
			}
			a.ApplyOthers = applyOthers(m, r.kind, first.ModelPath)
			a.Gaps = gapCodes(m.Gaps)
			for _, op := range ops {
				// a controller whose save() runs own code stores through it
				// for every write of the resource
				if contains(op.Gaps, string(gap.CustomSave)) {
					a.Gaps = addUnique(a.Gaps, string(gap.CustomSave))
				}
			}
			if root != nil && r.kind == "entries" {
				for _, g := range gapCodes(root.Gaps) {
					a.Gaps = addUnique(a.Gaps, g)
				}
			}
			if root == nil {
				continue
			}
			walk(root, "", func(path string, n *model.Node) {
				if r.fields[path] == nil {
					r.fields[path] = map[string]*Field{}
				}
				r.fields[path][hash] = d.field(n)
			})
		}
	}
	for _, e := range loose {
		a := acts[e.Path]
		if a == nil {
			a = &rawAction{byHash: map[string]*Action{}}
			acts[e.Path] = a
		}
		a.byHash[hash] = &Action{Kind: string(e.Kind), Methods: e.Methods, Params: params(e), Model: e.Model,
			Source: string(e.Source), Gaps: gapCodes(e.Gaps), Done: e.Done, Service: e.Service}
	}
}

// cand is an endpoint and the operation it serves in its resource.
type cand struct {
	e  *ir.Endpoint
	op string
}

// families splits one endpoint group into resources (ir.Families), with
// better() as the tie-break where neither a shared name nor families
// decide.
func families(cs []cand) []ir.Family {
	eps := make([]*ir.Endpoint, len(cs))
	ops := map[*ir.Endpoint]string{}
	for i, c := range cs {
		eps[i], ops[c.e] = c.e, c.op
	}
	return ir.Families(eps, func(e *ir.Endpoint) string { return ops[e] }, better)
}

// better: base-call endpoints over others, endpoints taking a uuid over
// those that do not (get), then the shorter path, then lexical order.
func better(a, b *ir.Endpoint) bool {
	if (a.Source == ir.SourceBaseCall) != (b.Source == ir.SourceBaseCall) {
		return a.Source == ir.SourceBaseCall
	}
	if (len(a.Params) > 0) != (len(b.Params) > 0) {
		return len(a.Params) > 0
	}
	if len(a.Path) != len(b.Path) {
		return len(a.Path) < len(b.Path)
	}
	return a.Path < b.Path
}

func operation(e *ir.Endpoint) *Operation {
	o := &Operation{Path: e.Path, Methods: e.Methods, Params: params(e), Wrapper: e.Wrapper, Outer: e.Outer, Key: e.Key, Map: e.Map, MapField: e.MapField,
		Forced: e.Forced, Computed: e.Computed, MayCompute: e.MayCompute, Sends: e.Sends, Transformed: e.Transformed, Adds: e.Adds, Answer: e.Answer, InUse: e.InUse,
		Source: string(e.Source), Gaps: gapCodes(e.Gaps),
		Section: e.Section,
		IDField: e.IDField, Requires: e.Requires, Joins: e.Joins, Needs: e.Needs, Takes: e.Takes, Returns: e.Returns, Once: e.Once}
	if e.Kind == ir.KindItemAdd {
		o.Replaces = e.Replaces
	}
	return o
}

func params(e *ir.Endpoint) []string {
	var out []string
	for _, p := range e.Params {
		n := p.Name
		if p.Optional {
			n += "?"
		}
		out = append(out, n)
	}
	return out
}

func gapCodes(gs []gap.Gap) []string {
	var out []string
	for _, g := range gs {
		if c := string(g.Code); !contains(out, c) {
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

// walk visits the leaf fields below n with dotted paths; nested entry
// lists (array nodes) are separate resources and are not descended into.
func walk(n *model.Node, prefix string, visit func(string, *model.Node)) {
	for _, c := range n.Children {
		p := c.Name
		if prefix != "" {
			p = prefix + "." + c.Name
		}
		switch c.Kind {
		case model.KindField:
			visit(p, c)
		case model.KindContainer:
			walk(c, p, visit)
		}
	}
}

// confirmed: every form the probes confirmed (ADR 0018).
func (d *Doc) confirmed(forms []string) bool {
	for _, f := range forms {
		if !d.forms[f].Confirmed() {
			return false
		}
	}
	return true
}

func (d *Doc) field(n *model.Node) *Field {
	f := &Field{Type: strings.TrimPrefix(n.Type, ".\\"), Base: n.BaseType, ReadShape: string(n.Shape),
		Multiple: n.Multiple, Required: n.Required, Volatile: n.Volatile, StoredIn: n.StoredIn, Input: n.Input, Default: n.Default,
		List: n.List, ServerSet: n.ServerSet(), WriteOnly: n.WriteOnly(), EmptyIgnored: n.EmptyIgnored, EmptyFilled: n.EmptyFilled, Numbered: n.Numbered(),
		Options: n.Options, Relations: n.Relations, Limits: n.Limits(), Gaps: gapCodes(n.Gaps)}
	// limits that assume what an unreviewed code form checks are a claim
	// only once probes confirmed it; else the field's checks are unknown
	if f.Limits != nil && !d.confirmed(f.Limits.Unreviewed) {
		f.Limits = nil
		f.Gaps = addUnique(f.Gaps, string(gap.ValidationUnknown))
	}
	// so are relations described from such a form: until then which
	// entries the field names is unknown
	if i := slices.IndexFunc(f.Relations, func(r model.Relation) bool {
		return r.Unreviewed != "" && !d.confirmed([]string{r.Unreviewed})
	}); i >= 0 {
		f.Relations = nil
		f.Gaps = addUnique(f.Gaps, string(gap.ReferencesUnknown))
	}
	// an empty default and no default both leave the field empty
	if f.Default != nil && *f.Default == "" {
		f.Default = nil
	}
	if n.Rows != nil {
		f.Rows = &Rows{Items: n.Rows.Items, Fields: map[string]*Field{}}
		for _, c := range n.Rows.Members() {
			f.Rows.Fields[c.Name] = d.field(c)
		}
	}
	for k, v := range n.Props {
		if model.IsUIText(k) {
			continue
		}
		if f.Props == nil {
			f.Props = map[string]string{}
		}
		f.Props[k] = v
	}
	return f
}

// finish merges the per-fragment values into variants.
func (d *Doc) finish(order []string) {
	res, acts := d.raw()
	for id, r := range res {
		out := &Resource{Kind: r.kind, Family: r.family, Fields: map[string][]*Field{}}
		for _, h := range order {
			if r.api[h] != nil {
				out.In = append(out.In, h)
			}
		}
		for _, g := range group(out.In, func(h string) any { return r.api[h] }) {
			a := *r.api[g.hashes[0]]
			a.In = inValue(g.hashes, out.In)
			out.API = append(out.API, &a)
		}
		for name, byHash := range r.fields {
			var present []string
			for _, h := range out.In {
				if byHash[h] != nil {
					present = append(present, h)
				}
			}
			for _, g := range group(present, func(h string) any { return byHash[h] }) {
				f := *byHash[g.hashes[0]]
				f.In = inValue(g.hashes, out.In)
				out.Fields[name] = append(out.Fields[name], &f)
			}
		}
		d.Resources[id] = out
	}
	d.markShared()
	if len(acts) > 0 {
		d.Actions = map[string][]*Action{}
	}
	for path, a := range acts {
		var present []string
		for _, h := range order {
			if a.byHash[h] != nil {
				present = append(present, h)
			}
		}
		for _, g := range group(present, func(h string) any { return a.byHash[h] }) {
			x := *a.byHash[g.hashes[0]]
			x.In = g.hashes
			d.Actions[path] = append(d.Actions[path], &x)
		}
	}
	d.rawRes, d.rawAct = nil, nil
}

// markShared sets SharedWith: resources whose API variants name the same
// model class (case-insensitive, as PHP) and model path. Several
// controllers can expose one model; writing through two of them means two
// owners of the same data.
func (d *Doc) markShared() {
	byData := map[string][]string{}
	for id, r := range d.Resources {
		seen := map[string]bool{}
		for _, a := range r.API {
			k := strings.ToLower(a.Model) + "#" + a.ModelPath
			if !seen[k] {
				seen[k] = true
				byData[k] = append(byData[k], id)
			}
		}
	}
	for _, ids := range byData {
		for _, id := range ids {
			for _, other := range ids {
				if other != id {
					d.Resources[id].SharedWith = addUnique(d.Resources[id].SharedWith, other)
				}
			}
		}
	}
	for _, r := range d.Resources {
		sort.Strings(r.SharedWith)
	}
}

type variant struct{ hashes []string }

// group partitions hashes (in order) by equal JSON value, keeping the
// order of first appearance.
func group(hashes []string, val func(string) any) []*variant {
	var out []*variant
	idx := map[string]*variant{}
	for _, h := range hashes {
		b, _ := json.Marshal(val(h))
		k := string(b)
		v := idx[k]
		if v == nil {
			v = &variant{}
			idx[k] = v
			out = append(out, v)
		}
		v.hashes = append(v.hashes, h)
	}
	return out
}

func inValue(hashes, all []string) any {
	if len(hashes) == len(all) {
		return All
	}
	return hashes
}

// addVerification attaches the results of rep (run on composition c) to
// the resources of fragment hash.
func (d *Doc) addVerification(hash string, c *fragment.Composition, rep *verify.Report) {
	byPath := map[string][]*verify.Result{}
	for _, r := range rep.Results {
		byPath[r.Path] = append(byPath[r.Path], r)
	}
	for id, res := range d.Resources {
		if !contains(res.In, hash) {
			continue
		}
		var api *API
		for _, a := range res.API {
			if a.In == All || contains(a.In.([]string), hash) {
				api = a
			}
		}
		if api == nil {
			continue
		}
		v := &ResVerify{Release: c.Release, Composition: c.ID(), Generator: rep.Generator, Date: rep.Date}
		// in name order: map order would make the findings order, and so
		// the output and its data_id, differ between runs
		for _, op := range slices.Sorted(maps.Keys(api.Operations)) {
			o := api.Operations[op]
			for _, r := range byPath[o.Path] {
				switch {
				case r.Check == verify.CheckWriteCycle:
					v.Write, v.Steps, v.Sample, v.Generated, v.RuntimeRequired = r.Status, r.Steps, r.Sample, r.Generated, r.RuntimeRequired
					v.ReturnedBySearch = r.ReturnedBySearch
					v.Lacks = r.Lacks
					v.confirm(verify.WrittenFields(r))
					if r.Status != verify.StatusOK {
						v.Findings = append(v.Findings, r.Findings...)
					}
				case op == "add" && r.Check == verify.CheckInput && r.Status == verify.StatusOK:
					v.confirm(slices.Collect(maps.Keys(r.Sample)))
				case op == "set" && r.Check == verify.CheckFieldProbe:
					v.Probe = r.Status
					if r.Status != verify.StatusOK && r.Status != verify.StatusSkipped {
						v.Findings = append(v.Findings, r.Findings...)
					}
					v.Probes = d.verdicts(r.Probes)
					v.confirm(verify.ConfirmedFields(r.Probes))
				case (op == "get" || op == "search") && (r.Check == verify.CheckShape || r.Check == verify.CheckSchema):
					v.Read = verify.Worse(v.Read, r.Status)
					if r.Status != verify.StatusOK && r.Status != verify.StatusAccepted {
						v.Findings = append(v.Findings, r.Findings...)
					}
				}
			}
		}
		v.activation(api, byPath)
		if v.Read == "" && v.Write == "" && v.Probe == "" {
			continue
		}
		v.unconfirmed(id, res, api, hash)
		if res.bySeries == nil {
			res.bySeries = map[string]map[string]*ResVerify{}
		}
		if res.bySeries[hash] == nil {
			res.bySeries[hash] = map[string]*ResVerify{}
		}
		// a fragment can be tested in several compositions of a series: the
		// newest generator counts, then the newest run
		if old := res.bySeries[hash][c.Series]; old != nil {
			if c := pkgrepo.CompareVersions(old.Generator, v.Generator); c > 0 || (c == 0 && old.Date >= v.Date) {
				continue
			}
		}
		res.bySeries[hash][c.Series] = v
	}
}

func (v *ResVerify) confirm(fields []string) {
	for _, f := range fields {
		if v.confirmed == nil {
			v.confirmed = map[string]bool{}
		}
		v.confirmed[f] = true
	}
}

// verdicts groups probes by field: what the firewall accepted, what it
// rejected (in probe order, each value once).
func (d *Doc) verdicts(ps []verify.Probe) map[string]*Verdicts {
	out := map[string]*Verdicts{}
	for _, p := range ps {
		if p.Outcome == verify.OutcomeOtherFields || p.Outcome == verify.OutcomeExplained {
			continue // no verdict about the field's own values
		}
		if !d.confirmed(p.Forms) {
			continue // the field's limits are not published: nothing to check them against
		}
		field, value := p.Subject()
		v := out[field]
		if v == nil {
			v = &Verdicts{}
			out[field] = v
		}
		for _, k := range p.Offered {
			if !slices.Contains(v.Offered, k) {
				v.Offered = append(v.Offered, k)
			}
		}
		if p.Accepted() {
			if !slices.Contains(v.Accepted, value) {
				v.Accepted = append(v.Accepted, value)
			}
		} else if !slices.Contains(v.Rejected, value) {
			v.Rejected = append(v.Rejected, value)
		}
	}
	if len(out) == 0 {
		return nil
	}
	for _, v := range out {
		slices.Sort(v.Offered)
	}
	return out
}

// foldVerification gives each tested fragment one result: of each series
// the newest (addVerification), of these the worst, so that a write that
// fails on one series is not hidden by a pass on another (a plugin
// fragment is the same on every series that ships its version, but the
// core under it is not; review board RB-38). Equal ones: the newest.
// Release names the series the result came from. carryVerification and
// Overview still need the results per series.
//
// Of the tested series only results of the newest generator that tested
// the fragment count: an older generator's verifier judged the fragment by
// rules since replaced, and an older release of a tested series is not
// tested again (only the newest release is), so its old result would
// otherwise outvote a current one for good. A frozen series (ADR 0026)
// counts whatever generator tested it: the one result applies to every
// series, and leaving out a frozen series' failure would show its users
// another series' pass; no newer generator ever tests it.
func (d *Doc) foldVerification(frozen []string) {
	for _, res := range d.Resources {
		for hash, bySeries := range res.bySeries {
			newest, seen := "", false
			for s, v := range bySeries {
				if !slices.Contains(frozen, s) && (!seen || pkgrepo.CompareVersions(v.Generator, newest) > 0) {
					seen = true
					newest = v.Generator
				}
			}
			var pick *ResVerify
			for _, s := range slices.Sorted(maps.Keys(bySeries)) {
				v := bySeries[s]
				if !slices.Contains(frozen, s) && pkgrepo.CompareVersions(v.Generator, newest) < 0 {
					continue
				}
				if pickResult(v, pick) {
					pick = v
				}
			}
			if res.Verify == nil {
				res.Verify = map[string]*ResVerify{}
			}
			res.Verify[hash] = pick
		}
	}
}

// worseResult compares two results by their write status, then read, activation,
// probes: 1 when a is worse, -1 when b is, 0 when they are equal.
func worseResult(a, b *ResVerify) int {
	for _, p := range [][2]verify.Status{{a.Write, b.Write}, {a.Read, b.Read}, {a.Activation, b.Activation}, {a.Probe, b.Probe}} {
		if p[0] == p[1] {
			continue
		}
		if verify.Worse(p[0], p[1]) == p[0] {
			return 1
		}
		return -1
	}
	return 0
}

// carryVerification gives a fragment without its own test result the
// result of a tested fragment of the same series in which the resource is
// defined identically (every API and field variant that applies), marked
// with SameDefinitionAs. A resource that is the same in 26.7.8 and the
// tested 26.7.9 is then not reported as untested on 26.7.8, while one that
// differs still is. Only own results are carried, never carried ones, and
// only the result of a series the fragment is part of (the tested
// fragment's result in that series, not its result over all series); of
// several, the one pickResult chooses.
func (d *Doc) carryVerification(seriesOf map[string]string) {
	for _, id := range slices.Sorted(maps.Keys(d.Resources)) {
		res := d.Resources[id]
		if len(res.bySeries) == 0 {
			continue
		}
		tested := slices.Sorted(maps.Keys(res.bySeries))
		keys := map[string]string{}
		for _, h := range res.In {
			keys[h] = res.definition(h)
		}
		for _, h := range res.In {
			if res.Verify[h] != nil {
				continue
			}
			series := map[string]bool{}
			for _, r := range d.Fragments[h].Releases {
				series[seriesOf[r]] = true
			}
			var best *ResVerify
			var from string
			for _, g := range tested {
				if keys[g] != keys[h] {
					continue
				}
				for _, s := range slices.Sorted(maps.Keys(res.bySeries[g])) {
					if v := res.bySeries[g][s]; series[s] && pickResult(v, best) {
						best, from = v, g
					}
				}
			}
			if best != nil {
				v := *best
				v.SameDefinitionAs = from
				res.Verify[h] = &v
			}
		}
	}
}

// pickResult: whether a replaces b as a fragment's one result: b is
// none, a is worse (worseResult), or as good and newer (newerResult).
func pickResult(a, b *ResVerify) bool {
	if b == nil {
		return true
	}
	w := worseResult(a, b)
	return w > 0 || (w == 0 && newerResult(a, b))
}

// newerResult: the newer generator, then the newer run, then the newer
// release.
func newerResult(a, b *ResVerify) bool {
	if c := pkgrepo.CompareVersions(a.Generator, b.Generator); c != 0 {
		return c > 0
	}
	if a.Date != b.Date {
		return a.Date > b.Date
	}
	return pkgrepo.CompareVersions(a.Release, b.Release) > 0
}

// applies: whether a variant with this "in" value is the one of fragment h.
func applies(in any, h string) bool {
	l, ok := in.([]string)
	return in == All || ok && contains(l, h)
}

// definition is the content hash of what the resource is in fragment h:
// its kind, family, the API variant and every field variant that applies
// there (without "in").
func (r *Resource) definition(h string) string {
	def := struct {
		Kind, Family string
		API          *API
		Fields       map[string]*Field
	}{Kind: r.Kind, Family: r.Family, Fields: map[string]*Field{}}
	for _, a := range r.API {
		if applies(a.In, h) {
			c := *a
			c.In = nil
			def.API = &c
		}
	}
	for name, vs := range r.Fields {
		for _, f := range vs {
			if applies(f.In, h) {
				c := *f
				c.In = nil
				def.Fields[name] = &c
			}
		}
	}
	b, _ := json.Marshal(def)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sortedByFirstSeen(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for h := range m {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		if m[out[i]] != m[out[j]] {
			return m[out[i]] < m[out[j]]
		}
		return out[i] < out[j]
	})
	return out
}

func addUnique(list []string, v string) []string {
	if contains(list, v) {
		return list
	}
	return append(list, v)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// VersionOrderFile is the published test table of the version order.
const VersionOrderFile = "version-order.json"

// StatementsFile is the published list of what the data states.
const StatementsFile = "statements.json"

// Write stores catalog.json and capabilities/<package>.json below dir,
// after validating every document against the JSON Schema.
func Write(dir string, cat *Catalog, docs map[string]*Doc) error {
	if err := os.MkdirAll(filepath.Join(dir, "capabilities"), 0o755); err != nil {
		return err
	}
	if err := Validate(cat, docs); err != nil {
		return err
	}
	files, err := encodeAll(cat, docs)
	if err != nil {
		return err
	}
	id := dataID(files)
	c := *cat
	c.DataID = id
	if files["catalog.json"], err = jsonfile.Encode(&c); err != nil {
		return err
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), b, 0o644); err != nil {
			return err
		}
	}
	cat.DataID = id
	return nil
}

// encodeAll returns the bytes of every file Write produces, with
// catalog.json encoded without DataID.
func encodeAll(cat *Catalog, docs map[string]*Doc) (map[string][]byte, error) {
	files := map[string][]byte{"capability.schema.json": schemaJSON, VersionOrderFile: versionOrderJSON, StatementsFile: statementsJSON}
	c := *cat
	c.DataID = ""
	var err error
	if files["catalog.json"], err = jsonfile.Encode(&c); err != nil {
		return nil, err
	}
	for pkg, d := range docs {
		if files["capabilities/"+pkg+".json"], err = jsonfile.Encode(d); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// dataID hashes the files in name order, each as name, NUL, length, NUL,
// content, so no two different file sets give the same input.
func dataID(files map[string][]byte) string {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%s\x00%d\x00", n, len(files[n]))
		h.Write(files[n])
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// DataIDOf recomputes the DataID of a directory written by Write, so a
// consumer (or a test) can check that catalog.json names its own data.
func DataIDOf(dir string) (string, error) {
	files := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		files[filepath.ToSlash(rel)] = b
		return err
	})
	if err != nil {
		return "", err
	}
	var c Catalog
	if err := json.Unmarshal(files["catalog.json"], &c); err != nil {
		return "", fmt.Errorf("catalog.json: %w", err)
	}
	c.DataID = ""
	if files["catalog.json"], err = jsonfile.Encode(&c); err != nil {
		return "", err
	}
	return dataID(files), nil
}

// nonNilStrings: s, or an empty list where JSON must show one.
func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
