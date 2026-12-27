// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Write cycles of entry lists: add with generated values and
// prerequisite entries, read back, update, delete.

package verify

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// writeValue turns a read value into its write form: strings stay, select
// maps become comma-separated selected keys, containers recurse.
func writeValue(v any) any {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		if text, ok := rowsText(t); ok {
			return text
		}
		var keys []string
		for i, o := range t {
			if sel, _ := o.(map[string]any)["selected"].(float64); sel == 1 {
				keys = append(keys, fmt.Sprint(i))
			}
		}
		return strings.Join(keys, ",")
	case map[string]any:
		if isSelect(t) {
			var keys []string
			for k, o := range t {
				if sel, _ := o.(map[string]any)["selected"].(float64); sel == 1 {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			return strings.Join(keys, ",")
		}
		out := map[string]any{}
		for k, c := range t {
			if !strings.HasPrefix(k, "%") {
				out[k] = writeValue(c)
			}
		}
		return out
	}
	return ""
}

// writeCycles: for every entry list with get/add/del, add an entry, read
// it back, change one field, read it back again and delete it.
//
// The entry starts from the server defaults (the empty-entry template),
// with a description where the model has one. When the instance rejects
// fields, each rejected field gets a generated value (values.go) and the
// add is retried. A rejected relation without anything to point at gets a
// prerequisite entry in the target list (created the same way, deleted
// afterwards). A field whose candidates are exhausted makes the cycle
// "skipped" with the reason. Nothing is applied (no reconfigure), so the
// running test instance is not changed beyond its stored configuration.
func writeCycles(c *Client, rel *ir.Release, models map[string]*model.Model, packages map[string]bool) []*Result {
	w := newWriter(c, rel, models, packages)
	fams, keys := cycleFamilies(rel, models, packages)
	var out []*Result
	for _, k := range keys {
		f := fams[k]
		n := len(w.probes)
		r := c.noted(w.cycle(f))
		out = append(out, r)
		if len(w.probes) == n && f.set != nil {
			// no entry to probe: the claims stay unconfirmed, and say why
			out = append(out, &Result{Path: f.set.Path, Method: "POST", Check: CheckFieldProbe, Status: StatusSkipped,
				Findings: []string{"not probed: no entry was created (write cycle " + string(r.Status) + ")"}})
		}
	}
	out = append(out, w.mappedCycles(rel, packages)...)
	out = append(out, w.bodyIDCycles(rel, packages)...)
	out = append(out, w.stagedChecks(fams, keys)...)
	return append(out, w.probes...)
}

// cycleFamilies returns the entry lists to write-test, keyed
// "<module>/<controller> <model path>[@<family>]", and the keys in order.
func cycleFamilies(rel *ir.Release, models map[string]*model.Model, packages map[string]bool) (map[string]*family, []string) {
	// endpoints per entry list; several families of endpoints on one list
	// (bind primary/secondary/forward domains) get one cycle each, split by
	// the same rule as the capability data (ir.Families)
	groups := map[string][]*ir.Endpoint{}
	gets := map[string][]*ir.Endpoint{}
	searches := map[string][]*ir.Endpoint{}
	for _, e := range ir.WithAdds(rel.Endpoints) {
		if e.ModelPath == "" || e.Source != ir.SourceBaseCall || !packages[e.Package] {
			continue
		}
		k := e.Module + "/" + e.Controller + " " + e.ModelPath
		switch e.Kind {
		case ir.KindItemSearch:
			searches[k] = append(searches[k], e)
		case ir.KindItemGet:
			gets[k] = append(gets[k], e)
			groups[k] = append(groups[k], e)
		case ir.KindItemAdd, ir.KindItemDel, ir.KindItemSet:
			groups[k] = append(groups[k], e)
		}
	}
	fams := map[string]*family{}
	opOf := func(e *ir.Endpoint) string { return strings.TrimPrefix(string(e.Kind), "item.") }
	byPath := func(a, b *ir.Endpoint) bool { return a.Path < b.Path }
	for k, eps := range groups {
		for _, fm := range ir.Families(eps, opOf, byPath) {
			f := &family{gets: gets[k], add: fm.Chosen["add"], del: fm.Chosen["del"], set: fm.Chosen["set"]}
			f.search = entrySearch(searches[k], f.add)
			key := k
			if fm.Name != "" {
				key += "@" + fm.Name
			}
			fams[key] = f
		}
	}
	var keys []string
	for k, f := range fams {
		if f.add == nil || f.del == nil {
			continue
		}
		if f.get = entryGet(f.gets, f.add); f.get == nil {
			continue
		}
		if m := models[f.add.Model]; m != nil {
			f.entry = m.Find(f.add.ModelPath)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return fams, keys
}

// describing: fields every added entry gets a value for, where it has them.
// A certificate authority without a common name matches foreign certificates
// by its country alone: OPNsense then links the web GUI's to it and refuses
// to delete it ("CA in use", 26.7.11).
var describing = []string{"description", "descr", "commonname"}

type family struct {
	gets                       []*ir.Endpoint
	get, add, del, set, search *ir.Endpoint
	entry                      *model.Node
}

type writer struct {
	otherwise map[string]family // lists whose entries no ordinary add makes (relations.go)
	c         *Client
	byList    map[string]*family // model class + "#" + entry list path
	byID      map[string]*family // resource id -> list
	settings  map[string]settingsPair
	probes    []*Result // field-probe results of the cycles
	models    map[string]*model.Model
	modelGets map[string]*ir.Endpoint // model class -> the get of the whole model
	// gone: prerequisites a check deleted already (inuse.go); their cleanup
	// does not delete them again
	gone map[string]bool
	// made: per list (listKey), the entries create made that are not deleted
	// yet, oldest first; the in-use check names one of them before it makes
	// another (a list whose values must be unique has few left)
	made map[string][]string
	// busy: per list, the entries a cycle works on; what its later steps
	// make for it never names them (an interface assignment made for a
	// bridge's members does not take that bridge as its device)
	busy map[string][]string // by listKey
}

// modelGaps: the gaps of the model class (nil if unknown).
func (w *writer) modelGaps(class string) []gap.Gap {
	if m := w.models[class]; m != nil {
		return m.Gaps
	}
	return nil
}

// maxRounds bounds the add retries of one entry list; maxDepth bounds
// prerequisite chains (a record needs a zone, a zone needs nothing).
const (
	maxRounds = 8
	maxDepth  = 2
)

// added is the outcome of adding one entry.
type added struct {
	uuid     string
	body     map[string]any
	chosen   map[string]bool // fields set on purpose (compared on read-back)
	injected map[string]bool // write-only fields given a value only to check them
	tried    map[string]int  // generated fields -> candidate index
	runtime  []string        // fields rejected with server defaults
	notes    []string
	wrong    []string          // statements of the data the add refuted
	late     []string          // notes of the cleanups
	cleanups []func() []string // delete prerequisites, newest first
	answer   map[string]any    // of the add that made the entry
	err      *Result           // set when the add failed or was skipped
}

// add creates one entry; extra: values a dependent entry wants it to have.
func (w *writer) add(f *family, extra *need, depth int) *added {
	c := w.c
	res := &added{chosen: map[string]bool{}, tried: map[string]int{}, injected: map[string]bool{}}
	r := &Result{Path: f.add.Path, Method: "POST", Check: CheckWriteCycle}
	code, v, raw, err := c.do("GET", f.get.Path, nil)
	if err != nil || code != 200 {
		res.err = fail(r, code, raw, err)
		return res
	}
	root, _ := v.(map[string]any)
	if f.get.Outer != "" {
		root, _ = root[f.get.Outer].(map[string]any)
	}
	tmpl, _ := root[f.get.Wrapper].(map[string]any)
	tmpl = f.get.Split(tmpl)
	// Only what the data gives goes into the body, not what the template shows: a
	// consumer has no reason to send that. A required field the firewall fills
	// itself has to be there (empty_filled).
	body := map[string]any{}
	if f.entry != nil {
		for _, ch := range f.entry.Children {
			if ch.Kind == model.KindField && ch.Default != nil && slices.Contains(f.add.Needs, ch.Name) {
				body[ch.Name] = *ch.Default
			}
			if ch.Kind == model.KindField && ch.Required && ch.EmptyFilled && !slices.Contains(f.add.Computed, ch.Name) {
				body[ch.Name] = ""
			}
		}
	}
	if f.entry != nil {
		for _, ch := range f.entry.Children {
			if ch.Kind == model.KindField && (ch.Type == "DescriptionField" || slices.Contains(describing, ch.Name)) {
				if cands := candidates(ch, nil); len(cands) > 0 {
					body[ch.Name] = cands[0]
					res.chosen[ch.Name] = true
				}
			}
		}
	}
	if depth == 0 {
		writeOnlyValues(f.entry, body, res)
	}
	w.applySample(f, tmpl, body, extra, depth, res)
	w.rowValues(f, body, depth, res)
	prefix := f.add.Root() + "."
	related := map[string]bool{}
	// fresh: until when a field naming an entry just made may be refused as
	// not offered (model.Relation.Cache)
	fresh := map[string]time.Time{}
	// an add that answers without the new uuid (gap id-not-returned, the
	// hand-written adds of older controllers): the new entry is the one
	// the search lists after the add and did not before
	var before map[string]bool
	if gap.Has(f.add.Gaps, gap.IDNotReturned) {
		if before = searchIDs(c, f); before == nil {
			r.Status, r.Findings = StatusSkipped, []string{"the add returns no uuid and the list has no search to find it"}
			res.err = r
			return res
		}
	}
	if len(body) == 0 && f.entry != nil {
		// a request without any field is refused as such (WireGuard): the first
		// field the data calls required goes with it
		if name, v := firstRequired(f.entry, f.add, tmpl); name != "" {
			body[name], res.tried[name], res.chosen[name] = v, 0, true
			res.runtime = append(res.runtime, name)
		}
	}
	if why := w.keepConnection(f, tmpl, body, depth, res, fresh); why != "" {
		r.Status, r.Findings = StatusSkipped, []string{why}
		res.err = r
		return res
	}
	path := f.add.Path
	if len(f.add.Takes) > 0 {
		// the firewall makes the entry; only the path says for whom
		for _, k := range f.add.Computed {
			delete(body, k)
			delete(res.chosen, k)
			delete(res.injected, k)
		}
		var ok bool
		if path, ok = issuedPath(f.add, body); !ok {
			r.Status, r.Findings = StatusSkipped, []string{"no value for " + strings.Join(f.add.Takes, ", ")}
			res.err = r
			return res
		}
	}
	open := slices.Clone(f.add.Requires)
	for round := 0; ; round++ {
		request := map[string]any{}
		if len(f.add.Takes) == 0 {
			request = f.add.Request(wireBody(f.entry, body))
		}
		code, v, raw, err = c.do("POST", path, request)
		if err != nil || code != 200 {
			res.err = fail(r, code, raw, err)
			return res
		}
		if round == 0 && depth == 0 {
			template := f.add.Path
			for _, p := range f.add.Params {
				template += "/{" + p.Name + "}"
			}
			c.schema(f.add, "POST", template, v)
		}
		out, _ := v.(map[string]any)
		saved, _ := f.add.Answer.Judge(out)
		res.answer = out
		if saved {
			for _, c := range open {
				if _, _, holds, err := w.current(c, body); c.Holds != "" && err == nil && !holds {
					res.wrong = append(res.wrong, "added although the data says that "+condition(c)+" is needed first")
				}
			}
		}
		if id, _ := out["uuid"].(string); saved && id != "" {
			res.uuid, res.body = id, body
			// OPNsense gives a new entry a key a deleted one had (an interface
			// assignment opt1 again): it is not the one deleted
			delete(w.gone, id)
			return res
		}
		if saved && before != nil {
			var fresh []string
			for id := range searchIDs(c, f) {
				if !before[id] {
					fresh = append(fresh, id)
				}
			}
			if len(fresh) != 1 {
				r.Status, r.Findings = StatusError, []string{fmt.Sprintf("add saved without a uuid; the search shows %d new entries", len(fresh))}
				res.err = r
				return res
			}
			res.uuid, res.body = fresh[0], body
			delete(w.gone, fresh[0]) // a new entry under a key used before
			return res
		}
		vals, _ := out["validations"].(map[string]any)
		if len(vals) == 0 {
			r.Status, r.Findings = StatusError, []string{"add failed without validation messages: " + trunc(raw)}
			res.err = r
			return res
		}
		var fields []string
		for k := range vals {
			fields = append(fields, f.add.Named(strings.TrimPrefix(k, prefix)))
		}
		sort.Strings(fields)
		if round == 0 {
			for _, fld := range fields {
				if !res.injected[fld] && !slices.Contains(res.runtime, fld) {
					res.runtime = append(res.runtime, fld)
				}
			}
		}
		if waitFresh(fields, fresh) {
			// the entry made for it is not offered yet: the same request
			// again, the round not counted
			round--
			continue
		}
		var stuck []string
		for _, fld := range fields {
			if i := slices.IndexFunc(open, func(c ir.Condition) bool { return c.Holds == fld && wireString(lookup(body, fld)) != "" }); i >= 0 {
				// refused for what the data says has to be true first
				c := open[i]
				open = slices.Delete(open, i, i+1)
				undo, err := w.meet(c, body, nil)
				if err != nil {
					res.notes = append(res.notes, condition(c)+": "+err.Error())
				}
				if undo != nil {
					res.cleanups = append([]func() []string{undo}, res.cleanups...)
					res.notes = append(res.notes, "refused until "+condition(c)+", as the data says")
					continue
				}
			}
			n := node(f.entry, fld)
			cands := w.usable(f, n, candidates(n, lookup(tmpl, fld)))
			i, seen := res.tried[fld]
			if seen {
				i++
			}
			if i < len(cands) {
				res.tried[fld] = i
				res.chosen[fld] = true
				assign(body, fld, cands[i])
				continue
			}
			if res.injected[fld] {
				// no generated value fits: leave the write-only field out
				// rather than lose the cycle
				delete(body, fld)
				delete(res.chosen, fld)
				delete(res.injected, fld)
				delete(res.tried, fld)
				res.notes = append(res.notes, "write-only field "+fld+" not checked (no value accepted)")
				continue
			}
			if !related[fld] && depth < maxDepth {
				if id, note, cleanup := w.prerequisiteValue(n, depth+1); id != "" {
					related[fld] = true
					if c := relationCache(n); c > 0 {
						fresh[fld] = time.Now().Add(c)
					}
					res.tried[fld] = len(cands)
					res.chosen[fld] = true
					res.notes = append(res.notes, note)
					res.cleanups = append([]func() []string{cleanup}, res.cleanups...)
					assign(body, fld, id)
					continue
				}
			}
			stuck = append(stuck, fmt.Sprintf("%s (%v)", fld, vals[prefix+fld]))
		}
		if len(stuck) > 0 || round+1 >= maxRounds {
			r.Status = StatusSkipped
			reason := "no accepted value for: " + strings.Join(stuck, "; ")
			if len(stuck) == 0 {
				reason = fmt.Sprintf("not accepted after %d rounds: %s", maxRounds, strings.Join(fields, ", "))
			}
			r.Findings = append(r.Findings, "add rejected; runtime-required: "+strings.Join(res.runtime, ", "), reason)
			r.RuntimeRequired = res.runtime
			res.err = r
			return res
		}
	}
}

// firstRequired: the first required field of an entry that takes a value, and one.
func firstRequired(entry *model.Node, add *ir.Endpoint, tmpl map[string]any) (name, value string) {
	for _, ch := range entry.Children {
		if ch.Kind != model.KindField || !ch.Required || ch.Default != nil || ch.ServerSet() || ch.Volatile || ch.WriteOnly() ||
			slices.Contains(add.Computed, ch.Name) {
			continue
		}
		if _, forced := add.Forced[ch.Name]; forced {
			continue
		}
		if cands := withoutConnection(ch, candidates(ch, tmpl[ch.Name])); len(cands) > 0 {
			return ch.Name, cands[0]
		}
	}
	return "", ""
}

// prerequisite creates an entry in the list a relation field points to and
// returns its uuid, a note and the function that deletes it again.
// listKey identifies an entry list by model class (model.ClassKey) and
// item path.
func listKey(class, items string) string {
	return model.ClassKey(class) + "#" + items
}

func (w *writer) prerequisite(n *model.Node, depth int) (string, string, func() []string) {
	id, _, _, note, cleanup := w.prereq(n, depth)
	return id, note, cleanup
}

// prerequisiteValue is prerequisite, with the value field n names the
// entry by: its uuid, or its key with prefix and suffix (a gateway's
// name, a loopback's lo<deviceId>). An entry whose key cannot be read is
// deleted again.
func (w *writer) prerequisiteValue(n *model.Node, depth int) (string, string, func() []string) {
	id, rel, f, note, cleanup := w.prereq(n, depth)
	if id == "" || rel.Key == "" && rel.Prefix == "" && rel.Suffix == "" {
		return id, note, cleanup
	}
	var row map[string]any
	why := ""
	if rel.Key != "" {
		var err error
		switch {
		case f.get == nil:
			why = "no read of the entry for its " + rel.Key
		default:
			if row, err = getEntry(w.c, f.get, id); err != nil {
				why = "its " + rel.Key + " not read: " + err.Error()
			}
		}
	}
	if why == "" {
		if key, ok := keyIn(rel, id, row); ok {
			return key, note, cleanup
		}
		why = "it has no " + rel.Key
	}
	cleanup()
	return "", note + "; " + why, nil
}

// prereq: prerequisite, with the relation and list the entry is of.
func (w *writer) prereq(n *model.Node, depth int) (string, model.Relation, *family, string, func() []string) {
	if n == nil {
		return "", model.Relation{}, nil, "", nil
	}
	var why []string // without an entry: what each list answered
	for _, rel := range w.simplestFirst(n.Relations) {
		f := w.byList[listKey(rel.Source, rel.Items)]
		if rel.Config != "" {
			why = append(why, rel.Config+": a list of the configuration no model serves")
			continue
		}
		if f == nil {
			why = append(why, rel.Items+": no list the contract test can add to")
			continue
		}
		var own map[string]string
		if s := samples[resourceID(f.add)]; s != nil {
			own = s.Values
		}
		with := filterNeed(rel.Filters, f.entry, own)
		if vals := sourceValues[model.ClassKey(rel.Source)]; vals != nil {
			if with == nil {
				with = &need{Values: map[string]string{}}
			}
			maps.Copy(with.Values, vals(with.Values))
		}
		id, note, cleanup := w.create(f, with, depth)
		if id != "" {
			return id, rel, f, note, cleanup
		}
		why = append(why, note)
	}
	return "", model.Relation{}, nil, strings.Join(why, "; "), nil
}

// notCreated: why add made no entry, for the note of whoever needed it.
func notCreated(f *family, a *added) string {
	why := "no answer"
	if a.err != nil && len(a.err.Findings) > 0 {
		why = strings.Join(a.err.Findings, "; ")
	}
	if s := f.add.Path + ": " + why; len(s) > 400 {
		return s[:400] + "..."
	}
	return f.add.Path + ": " + why
}

// create adds an entry another one needs; results as prerequisite.
func (w *writer) create(f *family, extra *need, depth int) (string, string, func() []string) {
	a := w.add(f, extra, depth)
	if a.uuid == "" {
		for _, cl := range a.cleanups {
			cl()
		}
		return "", notCreated(f, a), nil
	}
	lk := listKey(f.add.Model, f.add.ModelPath)
	if w.made == nil {
		w.made = map[string][]string{}
	}
	w.made[lk] = append(w.made[lk], a.uuid)
	cleanup := func() []string {
		w.made[lk] = slices.DeleteFunc(w.made[lk], func(id string) bool { return id == a.uuid })
		var fs []string
		// gone already (deleted by a check, or its key given to a new entry
		// and that one deleted): nothing left to clean up
		if !w.gone[a.uuid] && w.exists(f, a.uuid) {
			now, _ := getEntry(w.c, f.get, a.uuid)
			if d := w.remove(f, a.uuid, now, false); d.err != nil || d.code != 200 || !d.gone {
				fs = append(fs, fmt.Sprintf("deleting prerequisite %s/%s: HTTP %d %s%s", f.del.Path, a.uuid, d.code, trunc(d.raw), because(d.findings)))
			}
		}
		for _, cl := range a.cleanups {
			fs = append(fs, cl()...)
		}
		return fs
	}
	return a.uuid, "prerequisite entry created via " + f.add.Path, cleanup
}

func (w *writer) cycle(f *family) *Result {
	c := w.c
	a := w.add(f, nil, 0)
	if a.uuid != "" {
		if w.busy == nil {
			w.busy = map[string][]string{}
		}
		lk := listKey(f.add.Model, f.add.ModelPath)
		w.busy[lk] = append(w.busy[lk], a.uuid)
		defer func() { w.busy[lk] = slices.DeleteFunc(w.busy[lk], func(id string) bool { return id == a.uuid }) }()
	}
	defer func() {
		for _, cl := range a.cleanups {
			cl()
		}
	}()
	if a.err != nil {
		if a.err.Status == StatusSkipped {
			if s := samples[resourceID(f.add)]; s != nil {
				a.err.Lacks = s.Lacks
			}
			if nm := notRequiredInModel(f.entry, a.runtime); len(nm) > 0 {
				a.err.Notes = append(a.err.Notes, "required at runtime but not marked Required in the model: "+strings.Join(nm, ", "))
			}
		}
		return a.err
	}
	r := &Result{Path: f.add.Path, Method: "POST", Check: CheckWriteCycle, HTTP: 200, RuntimeRequired: a.runtime}
	if nm := notRequiredInModel(f.entry, a.runtime); len(nm) > 0 {
		r.Notes = append(r.Notes, "required at runtime but not marked Required in the model: "+strings.Join(nm, ", "))
	}
	r.Notes = append(r.Notes, a.notes...)
	r.Findings = append(r.Findings, a.wrong...)
	for fld := range a.tried {
		if !a.injected[fld] {
			r.Generated = append(r.Generated, fld)
		}
	}
	sort.Strings(r.Generated)
	r.Sample = wireBody(f.entry, a.body)
	r.Steps = append(r.Steps, "add")
	uuid, body := a.uuid, a.body

	// read back what we chose (values the server changes itself, such as
	// ids, audit fields or serials, are not writes of ours)
	sent := map[string]any{}
	for fld := range a.chosen {
		if !node(f.entry, fld).WriteOnly() {
			assign(sent, fld, lookup(body, fld))
		}
	}
	if fs := readBack(c, f.get, uuid, sent, "add"); len(fs) > 0 {
		r.Findings = append(r.Findings, fs...)
	} else {
		r.Steps = append(r.Steps, "read-back")
	}

	if len(f.add.Takes) > 0 {
		if fs := checkIssued(c, f, uuid, a.answer); len(fs) > 0 {
			r.Findings = append(r.Findings, fs...)
		}
	}

	// write-only fields come back empty from get; search may show them
	fs, shown := checkWriteOnly(c, f, uuid, a)
	r.Findings = append(r.Findings, fs...)
	r.ReturnedBySearch = shown

	// change one field and read it back
	changedField, setRefused := updateStep(c, f, uuid, a, r)

	// a set of a list of objects: are the replaced ones left stored?
	w.rowsLeftStep(f, uuid, r)

	// the entries its relation fields can name
	var t target
	if f.set != nil {
		t = entryTarget(c, f.get, f.set, uuid, f.entry)
		cleanups, notes := w.relate(&t, f.entry)
		a.cleanups = append(cleanups, a.cleanups...)
		r.Notes = append(r.Notes, notes...)
	}

	// a list field written out of sorted order reads back in that order
	if f.set != nil {
		step, fs, notes := listOrder(c, f, uuid)
		r.Findings, r.Notes = append(r.Findings, fs...), append(r.Notes, notes...)
		if step {
			r.Steps = append(r.Steps, "list-order")
		}
	}

	// every field set to the values the data predicts (ADR 0017)
	if f.set != nil {
		cleanups, findings, notes := w.meetForSet(f, uuid, t)
		a.cleanups = append(cleanups, a.cleanups...)
		r.Findings, r.Notes = append(r.Findings, findings...), append(r.Notes, notes...)
		var listGaps []gap.Gap // custom-save of entries stored through toLegacy
		if f.entry != nil {
			listGaps = f.entry.Gaps
		}
		w.probes = append(w.probes, c.noted(probeResult(f.set, t, f.entry, f.set.Gaps, w.modelGaps(f.add.Model), listGaps)))
	}

	now, _ := getEntry(c, f.get, uuid)
	d := w.remove(f, uuid, now, true)
	code, v, raw, err := d.code, d.v, d.raw, d.err
	r.Findings, r.Notes = append(r.Findings, d.findings...), append(r.Notes, d.notes...)
	if (err != nil || code != 200 || !deleted(f.del, asMap(v))) && changedField != "" && !gap.Has(f.del.Gaps, gap.ResultNotReturned) {
		// e.g. cron: a job whose origin is no longer "cron" counts as
		// registered by another service and cannot be deleted. Writing the
		// entry back as added shows whether the changes (the update step,
		// the field probes) caused it; a client must know that, but the
		// endpoints work.
		back := map[string]string{}
		for k, x := range body {
			if s, ok := x.(string); ok {
				back[k] = s
			}
		}
		if left := restore(entryTarget(c, f.get, f.set, uuid, f.entry), back); len(left) == 0 {
			if c3, v3, raw3, err3 := c.do("POST", f.del.Path+"/"+uuid, map[string]any{}); err3 == nil && c3 == 200 && deleted(f.del, asMap(v3)) {
				r.Findings = append(r.Findings, fmt.Sprintf("delete refused after the entry was changed (%s; the update step changed %s); deleted after writing it back", trunc(raw), changedField))
				code, v, raw, err = c3, v3, raw3, err3
			}
		}
	}
	res, _ := v.(map[string]any)
	switch {
	case err != nil || code != 200:
		r.Findings = append(r.Findings, fmt.Sprintf("del: HTTP %d %s", code, trunc(raw)))
	case gap.Has(f.del.Gaps, gap.ResultNotReturned) && len(raw) == 0:
		r.Steps = append(r.Steps, "del") // empty answer, as the spec says
	case !deleted(f.del, res):
		r.Findings = append(r.Findings, "del: "+trunc(raw))
	default:
		c.schema(f.del, "POST", f.del.Path+"/{uuid}", v)
		r.Steps = append(r.Steps, "del")
	}
	// deleting an entry another one names: refused, or what becomes of it
	if slices.Contains(r.Steps, "del") {
		w.inUseStep(f, a, r)
	}
	for _, cl := range a.cleanups {
		r.Findings = append(r.Findings, cl()...)
	}
	a.cleanups = nil
	r.Notes = append(r.Notes, a.late...)
	r.Status = status(r.Findings)
	if setRefused && len(r.Findings) == 1 {
		// trust/cert: without "action": "manual" a change means to issue
		// the certificate again. The data names the own code; which values
		// it wants is not derived
		if g, ok := gap.First(f.set.Gaps, func(c gap.Code) bool { return c == gap.CustomLogic || c == gap.CustomSave }); ok {
			r.Status = StatusKnownGap
			r.Findings = append(r.Findings, "expected ("+string(g.Code)+"): "+g.Detail)
		}
	}
	if r.Status == StatusMismatch {
		r = knownGap(r, f.get)
	}
	return r
}

// updateStep changes one field of the entry and reads it back, and notes
// the outcome in r. It returns the field changed, and whether the set's own
// code refused the change with a message (an error page, not validations).
func updateStep(c *Client, f *family, uuid string, a *added, r *Result) (field string, refused bool) {
	if f.set == nil {
		r.Notes = append(r.Notes, "update not tested (no set endpoint)")
		return "", false
	}
	chosen := maps.Clone(a.chosen)
	if len(f.add.Takes) > 0 {
		// what the add could not be told is what an update is for
		for _, k := range f.add.Computed {
			if !slices.Contains(f.set.Computed, k) {
				chosen[k] = true
			}
		}
	}
	changes := changeable(f.entry, a.body, chosen, f.set)
	if len(changes) == 0 {
		r.Notes = append(r.Notes, "update not tested (no field to change)")
		return "", false
	}
	var rejected string
	for _, ch := range changes {
		code, v, raw, err := c.do("POST", f.set.Path+"/"+uuid, f.set.Request(setBody(f.set, withNeeds(f.set.Needs, func() (map[string]any, error) { return getEntry(c, f.get, uuid) }, map[string]string{ch.field: ch.value}))))
		res := asMap(v)
		switch {
		case err != nil || code != 200:
			r.Findings = append(r.Findings, fmt.Sprintf("set: HTTP %d %s", code, trunc(raw)))
			return ch.field, err == nil && res["errorMessage"] != nil
		case !stored(f.set, res) && res["validations"] != nil:
			// the changed value broke a rule involving other fields; this
			// says nothing about the endpoint: try the next field
			rejected = fmt.Sprintf("%s=%q rejected: %s", ch.field, ch.value, trunc(raw))
			continue
		case !stored(f.set, res):
			r.Findings = append(r.Findings, "set "+ch.field+": "+trunc(raw))
			return ch.field, false
		}
		c.schema(f.set, "POST", f.set.Path+"/{uuid}", v)
		r.Steps = append(r.Steps, "set")
		if fs := readBack(c, f.get, uuid, map[string]any{ch.field: ch.value}, "set"); len(fs) > 0 {
			r.Findings = append(r.Findings, fs...)
		} else {
			r.Steps = append(r.Steps, "read-back-set")
		}
		return ch.field, false
	}
	r.Notes = append(r.Notes, "update not tested ("+rejected+")")
	return "", false
}

// setBody is the object a set sends: the values, and what the data says goes with
// every change.
func setBody(set *ir.Endpoint, vals map[string]string) map[string]any {
	body := map[string]any{}
	for p, v := range set.Sends {
		assign(body, p, v)
	}
	for p, v := range vals {
		assign(body, p, v)
	}
	return body
}

// alwaysSent: the fields setBody adds to every change.
func alwaysSent(set *ir.Endpoint) []string {
	return slices.Sorted(maps.Keys(set.Sends))
}

// stored and deleted: what a write's answer says (controller.Answer).
func stored(e *ir.Endpoint, resp map[string]any) bool {
	saved, _ := e.Answer.Judge(resp)
	return saved
}

func deleted(e *ir.Endpoint, resp map[string]any) bool {
	gone, _ := e.Answer.JudgeDelete(resp)
	return gone
}

// readBack gets the entry and compares every sent field (write form).
// Differences are findings prefixed "read-back".
func readBack(c *Client, get *ir.Endpoint, uuid string, sent map[string]any, step string) []string {
	got, err := getEntry(c, get, uuid)
	if err != nil {
		return []string{fmt.Sprintf("get/%s after %s: %v", uuid, step, err)}
	}
	var out []string
	var walk func(prefix string, s map[string]any)
	walk = func(prefix string, s map[string]any) {
		var ks []string
		for k := range s {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			p := strings.TrimPrefix(prefix+"."+k, ".")
			if sub, ok := s[k].(map[string]any); ok {
				walk(p, sub)
				continue
			}
			want, _ := s[k].(string)
			have := writeValue(lookup(got, p))
			if hs, ok := have.(string); !ok || !sameValue(want, hs) {
				out = append(out, fmt.Sprintf("read-back after %s: %s sent %q, read %v", step, p, want, have))
			}
		}
	}
	walk("", sent)
	return out
}

// getEntry reads one entry: the object under the wrapper key.
func getEntry(c *Client, get *ir.Endpoint, uuid string) (map[string]any, error) {
	code, v, raw, err := c.do("GET", get.Path+"/"+uuid, nil)
	if err != nil || code != 200 {
		return nil, fmt.Errorf("HTTP %d %s", code, trunc(raw))
	}
	c.schema(get, "GET", get.Path+"/{uuid}", v)
	root, _ := v.(map[string]any)
	if get.Outer != "" {
		root, _ = root[get.Outer].(map[string]any)
	}
	got, ok := root[get.Wrapper].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("root key %s missing", get.Wrapper)
	}
	return get.Split(got), nil
}

// sameValue compares written and read values; comma-separated lists are
// compared as sets (the server may reorder them).
func sameValue(a, b string) bool {
	if a == b {
		return true
	}
	if decodeRows(a) != nil {
		return false // rows keep their order
	}
	if !strings.Contains(a, ",") && !strings.Contains(b, ",") {
		return false
	}
	as, bs := strings.Split(a, ","), strings.Split(b, ",")
	sort.Strings(as)
	sort.Strings(bs)
	return strings.Join(as, ",") == strings.Join(bs, ",")
}

// change is one field and a new value for the set step.
type change struct{ field, value string }

// maxChanges bounds the changes the set step tries: a value may break a
// rule involving other fields (a page's content is required without a
// redirect), then the next field shows whether the list can be changed.
const maxChanges = 6

// changeable lists fields for the set step, each with a new value that
// satisfies the field's mask: the description first, then the other fields
// we chose, then any other field of the entry that stores what it is sent
// (switches first: both of their values are valid).
func changeable(entry *model.Node, body map[string]any, chosen map[string]bool, set *ir.Endpoint) []change {
	var order, rest, switches, others []string
	for _, name := range []string{"description", "descr"} {
		if chosen[name] {
			order = append(order, name)
		}
	}
	for f := range chosen {
		if !slices.Contains(order, f) && !strings.Contains(f, ".") {
			rest = append(rest, f)
		}
	}
	if entry != nil {
		for _, ch := range entry.Children {
			if ch.Kind != model.KindField || chosen[ch.Name] || ch.Volatile || ch.ServerSet() || len(ch.Gaps) > 0 {
				continue
			}
			if ch.BaseType == "BooleanField" {
				switches = append(switches, ch.Name)
			} else {
				others = append(others, ch.Name)
			}
		}
	}
	sort.Strings(rest)
	sort.Strings(switches)
	sort.Strings(others)
	var out []change
	for _, f := range slices.Concat(order, rest, switches, others) {
		_, forced := set.Forced[f]
		n := node(entry, f)
		if n.WriteOnly() || forced || slices.Contains(set.Computed, f) || slices.Contains(set.Transformed, f) {
			continue
		}
		cur, _ := lookup(body, f).(string)
		for _, cand := range candidates(n, nil) {
			if cand != cur {
				out = append(out, change{f, cand})
				break
			}
		}
		if len(out) == maxChanges {
			break
		}
	}
	return out
}

func notRequiredInModel(entry *model.Node, fields []string) []string {
	var out []string
	for _, f := range fields {
		n := node(entry, f)
		if n == nil || !(n.Required && n.Default == nil) {
			out = append(out, f)
		}
	}
	return out
}

// entryGet picks the get endpoint of an entry list: the one taking a uuid
// with the add endpoint's wrapper (os-wol has getHost and getwake for the
// same list; only getHost reads an entry).
func entryGet(gets []*ir.Endpoint, add *ir.Endpoint) *ir.Endpoint {
	var best *ir.Endpoint
	for _, g := range gets {
		takesUUID := len(g.Params) > 0
		switch {
		case g.Wrapper == add.Wrapper && takesUUID:
			return g
		case best == nil || (g.Wrapper == add.Wrapper && best.Wrapper != add.Wrapper):
			best = g
		}
	}
	return best
}

// searchIDs: the uuids the family's search lists, nil without a search or
// when it fails.
func searchIDs(c *Client, f *family) map[string]bool {
	if f.search == nil {
		return nil
	}
	code, v, _, err := searchAll(c, f.search)
	if err != nil || code != 200 {
		return nil
	}
	ids := map[string]bool{}
	rows, _ := asMap(v)["rows"].([]any)
	for _, row := range rows {
		if id, _ := asMap(row)["uuid"].(string); id != "" {
			ids[id] = true
		}
	}
	return ids
}

// searchMethod is GET, or POST for a search that takes nothing else.
func searchMethod(search *ir.Endpoint) string {
	if slices.Contains(search.Methods, "POST") && !slices.Contains(search.Methods, "GET") {
		return "POST"
	}
	return "GET"
}

// searchAll asks a list's search for all its rows.
func searchAll(c *Client, search *ir.Endpoint) (int, any, []byte, error) {
	if searchMethod(search) == "POST" {
		return c.do("POST", search.Path, map[string]any{"current": 1, "rowCount": -1})
	}
	return c.do("GET", search.Path+"?current=1&rowCount=-1", nil)
}

// newWriter knows every list an entry can be created in.
func newWriter(c *Client, rel *ir.Release, models map[string]*model.Model, packages map[string]bool) *writer {
	w := &writer{c: c, byList: map[string]*family{}, byID: map[string]*family{}, settings: settingsPairs(rel), models: models, otherwise: madeOtherwise(rel)}
	w.modelGets = modelGets(rel)
	// prerequisites: the first family of a list (in key order) serves. The
	// core is on every instance, so its lists serve also when the run does
	// not test the core (a plugin group on one VM of a parallel run,
	// tools/parallel.sh): os-ndp-proxy-go's alias field needs a firewall
	// alias either way.
	withCore := maps.Clone(packages)
	withCore[ir.CorePackage] = true
	prereq, prereqKeys := cycleFamilies(rel, models, withCore)
	for _, k := range prereqKeys {
		f := prereq[k]
		if lk := listKey(f.add.Model, f.add.ModelPath); w.byList[lk] == nil {
			w.byList[lk] = f
		}
		if id := resourceID(f.add); w.byID[id] == nil {
			w.byID[id] = f
		}
	}
	return w
}

// modelGets: the get of the whole model, by model class (the first in path
// order where a controller has several).
func modelGets(rel *ir.Release) map[string]*ir.Endpoint {
	out := map[string]*ir.Endpoint{}
	for _, e := range rel.Endpoints {
		if e.Kind == ir.KindModelGet && e.Wrapper != "" && (out[e.Model] == nil || e.Path < out[e.Model].Path) {
			out[e.Model] = e
		}
	}
	return out
}

// relationCache: how long after an entry is made field n may not offer it
// yet (the longest model.Relation.Cache of its relations), with a margin.
func relationCache(n *model.Node) time.Duration {
	most := 0
	for _, r := range n.Relations {
		most = max(most, r.Cache)
	}
	if most == 0 {
		return 0
	}
	return time.Duration(most+2) * time.Second
}

// waitFresh: some field of refused names an entry made for it whose list may
// not be offered yet (fresh); it waits a little, true while that may still
// change the answer.
func waitFresh(refused []string, fresh map[string]time.Time) bool {
	for _, fld := range refused {
		if until, ok := fresh[fld]; ok && time.Now().Before(until) {
			time.Sleep(min(freshPoll, time.Until(until)))
			return true
		}
	}
	return false
}

// freshPoll: how often a request refused for a fresh entry is sent again.
var freshPoll = 3 * time.Second

// usable: cands without the keys field n would name an entry a cycle works
// on by (writer.busy: an entry must not depend on itself), or an entry
// deleted less than its relation's cache ago (Client.deleted: the list may
// still offer it, but it is gone; a new interface assignment would take a
// bridge that no longer exists). A deleted entry the relation's filters
// keep out was never offered through it and blocks nothing: an assignment
// names other assignments only for wireless clones (filter _wlan), so a
// deleted assignment on vtnet3 does not hold the device vtnet3.
func (w *writer) usable(f *family, n *model.Node, cands []string) []string {
	if n == nil {
		return cands
	}
	var skip []string
	if f != nil && w.isDevice(f) {
		// a device the test makes (a bridge, a LAGG) never takes the
		// interface the test reaches the firewall through: applied, it
		// would cut the test off (testvm forwards the API to the LAN)
		skip = append(skip, connection, w.connectionDevice())
	}
	for _, r := range n.Relations {
		fam := w.byList[listKey(r.Source, r.Items)]
		if fam == nil || fam.get == nil {
			continue
		}
		lk := listKey(fam.add.Model, fam.add.ModelPath)
		for _, d := range w.c.deleted[lk] {
			if time.Since(d.at) < time.Duration(r.Cache+2)*time.Second && !filteredOut(r, d.row) {
				if k, ok := keyIn(r, d.id, d.row); ok {
					skip = append(skip, k)
				}
			}
		}
		for _, id := range w.busy[lk] {
			// read as exists does, not checked against the schema: an entry
			// that is gone answers []
			_, v, _, _ := w.c.do("GET", fam.get.Path+"/"+id, nil)
			root := asMap(v)
			if fam.get.Outer != "" {
				root = asMap(root[fam.get.Outer])
			}
			row, _ := root[fam.get.Wrapper].(map[string]any)
			if k, ok := keyIn(r, id, row); ok && !filteredOut(r, row) {
				skip = append(skip, k)
			}
		}
	}
	// without the connection, the spare first (withoutConnection)
	return withoutConnection(n, slices.DeleteFunc(slices.Clone(cands), func(c string) bool { return slices.Contains(skip, c) }))
}

// filteredOut: the filters of rel decidedly keep the entry with values row out;
// false when the row lacks a filtered field or a filter has no Go form.
func filteredOut(rel model.Relation, row map[string]any) bool {
	vals := map[string]string{}
	for _, fl := range rel.Filters {
		v, ok := row[fl.Field]
		if !ok {
			return false
		}
		vals[fl.Field] = wireString(v)
	}
	match, ok := rel.Admits(vals)
	return ok && !match
}

// simplestFirst: rels ordered by how many fields naming other
// entries an entry of each list has, fewest first (stable): the device of an
// interface assignment is made a loopback, which needs nothing, before a
// bridge, which needs members (assignments again), so prerequisite chains
// stay short and free of cycles.
func (w *writer) simplestFirst(rels []model.Relation) []model.Relation {
	needs := func(r model.Relation) int {
		f := w.byList[listKey(r.Source, r.Items)]
		if f == nil || f.entry == nil {
			return 1 << 10 // a list nothing adds to: last
		}
		n := 0
		for _, p := range probeFields(f.entry, "") {
			if len(p.node.Relations) > 0 {
				n++
			}
		}
		return n
	}
	out := slices.Clone(rels)
	slices.SortStableFunc(out, func(a, b model.Relation) int { return needs(a) - needs(b) })
	return out
}

// deletedEntry: an entry remove deleted, as it was, and when.
type deletedEntry struct {
	id  string
	row map[string]any
	at  time.Time
}

// forget records entry id of f (row: as it was) as deleted now.
func (w *writer) forget(f *family, id string, row map[string]any) {
	if w.c.deleted == nil {
		w.c.deleted = map[string][]deletedEntry{}
	}
	lk := listKey(f.add.Model, f.add.ModelPath)
	w.c.deleted[lk] = append(w.c.deleted[lk], deletedEntry{id, row, time.Now()})
}

// connection: the interface assignment the test reaches the firewall
// through (tools/testvm.sh forwards the API to 192.168.1.1 on the LAN).
const connection = "lan"

// assignments: the list of interface assignments, whose field if names the
// devices an assignment takes.
var assignments = listKey(`OPNsense\Interfaces\NetworkInterface`, "interface")

// isDevice: entries of f are devices an interface assignment can take (the
// lists its field if names: bridges, LAGGs, VLANs, ...).
func (w *writer) isDevice(f *family) bool {
	a := w.byList[assignments]
	if a == nil || a.entry == nil {
		return false
	}
	dev := node(a.entry, "if")
	if dev == nil {
		return false
	}
	return slices.ContainsFunc(dev.Relations, func(r model.Relation) bool { return w.byList[listKey(r.Source, r.Items)] == f })
}

// connectionDevice: the device of the connection's assignment ("" when it
// cannot be read): a LAGG names devices, not assignments.
func (w *writer) connectionDevice() string {
	a := w.byList[assignments]
	if a == nil || a.get == nil {
		return ""
	}
	row, err := getEntry(w.c, a.get, connection)
	if err != nil {
		return ""
	}
	return wireString(row["if"])
}

// namesAssignments: field n names interface assignments.
func namesAssignments(n *model.Node) bool {
	return n != nil && slices.ContainsFunc(n.Relations, func(r model.Relation) bool { return listKey(r.Source, r.Items) == assignments })
}

// spare: the interface assignment tools/testvm.sh sets up besides the
// connection (second_interface: enabled, static IPv4 on vtnet2). It takes
// the connection's place: the interface offered next may be the loopback
// or one the test made without an address, where a value valid on a real
// interface is refused (a CARP address on lo0, a DHCP subnet on a tunnel).
const spare = "opt1"

// withoutConnection: vals without the connection when n names interface
// assignments, the spare first. An entry naming the interface the test
// reaches the firewall through can cut the test off once applied: a captive
// portal zone redirects every HTTPS connection to the firewall to its portal.
func withoutConnection(n *model.Node, vals []string) []string {
	if !namesAssignments(n) {
		return vals
	}
	out := slices.DeleteFunc(slices.Clone(vals), func(v string) bool { return v == connection || v == spare })
	if slices.Contains(vals, spare) {
		out = slices.Insert(out, 0, spare)
	}
	return out
}

// keepConnection: the fields of an entry about to be added that name the
// connection, in the body or by their default when the body leaves them
// out (a captive portal zone's interfaces default to "lan"), name another
// interface: one offered, else one made for it. Returns why the entry
// cannot be added without the connection ("" when it can).
func (w *writer) keepConnection(f *family, tmpl, body map[string]any, depth int, res *added, fresh map[string]time.Time) string {
	if f.entry == nil {
		return ""
	}
	for _, ch := range f.entry.Children {
		if ch.Kind != model.KindField || !namesAssignments(ch) {
			continue
		}
		sep := ","
		if ch.List != nil && ch.List.Separator != "" {
			sep = ch.List.Separator
		}
		cur, given := body[ch.Name]
		v := wireString(cur)
		if !given && ch.Default != nil {
			v = *ch.Default
		}
		if !slices.Contains(strings.Split(v, sep), connection) {
			continue
		}
		if rest := withoutConnection(ch, strings.Split(v, sep)); slices.ContainsFunc(rest, func(s string) bool { return s != "" }) {
			assign(body, ch.Name, strings.Join(rest, sep))
			res.chosen[ch.Name] = true
			continue
		}
		if cands := withoutConnection(ch, w.usable(f, ch, candidates(ch, lookup(tmpl, ch.Name)))); len(cands) > 0 {
			assign(body, ch.Name, cands[0])
			res.chosen[ch.Name] = true
			continue
		}
		if depth >= maxDepth {
			return ch.Name + " would name " + connection + ", the interface the test reaches the firewall through, and nothing else is offered"
		}
		id, note, cleanup := w.prerequisiteValue(ch, depth+1)
		if id == "" {
			return ch.Name + " would name " + connection + ", the interface the test reaches the firewall through; none other made: " + note
		}
		assign(body, ch.Name, id)
		res.chosen[ch.Name] = true
		res.notes = append(res.notes, note)
		res.cleanups = append([]func() []string{cleanup}, res.cleanups...)
		if c := relationCache(ch); c > 0 {
			fresh[ch.Name] = time.Now().Add(c)
		}
	}
	return ""
}
