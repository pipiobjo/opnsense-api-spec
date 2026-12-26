// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// What a delete does with the entries that refer to the deleted one
// (ir.InUse): for each relation field of a list, an entry of the list it
// names is created, an entry of this list naming it is added, and the named
// entry is deleted. The firewall refuses, deletes the referring entry with
// it, removes the reference from it, or leaves it naming an entry that is
// gone (what the entry stores tells, writer.stored); which, the data says
// per field. Where the delete's apply does it, the apply runs before the
// entry is read.

package verify

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// How one check of a delete compared with the data (Result.InUse, counted by
// Summarize): as the data says; as the data says of the field together
// with others that name the entry too (combined: the firewall takes the
// value only so, a bridge's stp only for members; the field's own effect
// is not seen); an outcome the data does not state (a
// finding), or does not state where the delete carries the gap
// in-use-unknown (its own code is not reviewed); not tested; otherwise
// than said.
const (
	InUseConfirmed  = "confirmed"
	InUseCombined   = "combined"
	InUseUndeclared = "undeclared"
	InUseExplained  = "explained"
	InUseNotTested  = "not-tested"
	InUseMismatch   = "mismatch"
)

// maxNamed bounds the entries one check tries to name.
const maxNamed = 4

// inUseStep runs the check for each relation field of f's entries; a is the
// add of the cycle, whose values the referring entry takes.
func (w *writer) inUseStep(f *family, a *added, r *Result) {
	if f.entry == nil || len(f.add.Takes) > 0 || a.body == nil || gap.Has(f.add.Gaps, gap.IDNotReturned) {
		// an entry added without its uuid could not be deleted again
		return
	}
	for _, pf := range probeFields(f.entry, "") {
		named := naming(pf.node)
		if named == nil {
			continue
		}
		note, findings, outcome := w.inUse(f, a.body, pf)
		if outcome != "" {
			if r.InUse == nil {
				r.InUse = map[string]int{}
			}
			r.InUse[outcome]++
		}
		if note != "" {
			r.Notes = append(r.Notes, note)
		}
		r.Findings = append(r.Findings, findings...)
	}
}

// inUse checks one relation field; a note, or a finding when the firewall
// does otherwise than the data says, and how it compared ("" when the field
// names no list the check can delete from).
func (w *writer) inUse(f *family, sample map[string]any, pf probeField) (note string, findings []string, outcome string) {
	named := naming(pf.node)
	var to *family
	for _, rel := range named.Relations {
		if t := w.byList[listKey(rel.Source, rel.Items)]; t != nil && t.del != nil && t.get != nil && t != f {
			to = t
			break
		}
	}
	if to == nil {
		return "", nil, ""
	}
	what := fmt.Sprintf("deleting an entry of %s that %s names", to.add.ModelPath, pf.path)
	// an entry made before, the next one when the entry added for the check
	// is refused with it (a unique name the entry made before took), and a
	// new one last; a few at most, each try adds and deletes entries. Where
	// that names none, the referring entry first (referringFirst)
	offered := func() []string { return w.templateOffers(f, pf.path) }
	passed := map[string]bool{}
	var id, key, ref, why string
	var drop func() []string // deletes the entry named, if the check made it
	for range maxNamed {
		var cleanup func() []string
		if id, key, cleanup, why = w.nameIn(f, to, named, pf.path, sample, passed, offered); id == "" {
			findings = append(findings, w.after(cleanup)...)
			break
		}
		if ref, why = w.referring(f, sample, pf.path, key); ref != "" {
			drop = cleanup
			break
		}
		if cleanup != nil {
			findings = append(findings, w.after(cleanup)...)
			break
		}
		passed[id] = true
	}
	var also []string // other fields of the entry that name it too (combined)
	if ref == "" {
		first := ""
		if id, key, ref, drop, first = w.referringFirst(f, to, named, pf.path, sample); ref == "" {
			findings = append(findings, w.after(drop)...)
			others := ""
			if id, key, ref, also, drop, others = w.referringWithOthers(f, to, named, pf.path, sample); ref == "" {
				return fmt.Sprintf("%s: not tested (%s; added first: %s%s)", what, why, first, others), append(findings, w.after(drop)...), InUseNotTested
			}
		}
	}
	stated, said := to.del.InUse.Effect(f.add.Model, f.add.ModelPath, pf.path)
	// what the delete needs first (an interface assignment unlocked) is met,
	// so a refusal is the reference's, not the lock's
	if w.staged(f) && f.add.Apply != "" {
		// the referring entry is kept in memory until applied (an interface
		// assignment naming a gateway), and the delete looks at what is
		// applied (delGateway reads interfaces.*.gateway of config.xml)
		if ac, _, araw, err := w.c.do("POST", f.add.Apply, map[string]any{}); err != nil || ac != 200 {
			findings = append(findings, fmt.Sprintf("applying the entry of %s added for this check (%s): HTTP %d %s", f.add.ModelPath, f.add.Apply, ac, trunc(araw)))
		}
	}
	held, _ := getEntry(w.c, to.get, id)
	d := w.remove(to, id, held, false)
	findings = append(findings, d.findings...)
	dc, dv, draw := d.code, d.v, d.raw
	if said && stated.Apply && to.del.Apply != "" && dc == 200 {
		// the effect comes with the delete's apply (the interface
		// assignment's reconfigure removes the rules on it)
		if ac, _, araw, err := w.c.do("POST", to.del.Apply, map[string]any{}); err != nil || ac != 200 {
			findings = append(findings, fmt.Sprintf("applying the deletion (%s): HTTP %d %s", to.del.Apply, ac, trunc(araw)))
		}
	}
	aStays, bStays := w.exists(to, id), w.exists(f, ref)
	var now map[string]any
	if bStays {
		now, _ = getEntry(w.c, f.get, ref)
	}
	field, unread := wireString(lookup(now, pf.path)), ""
	if bStays && !aStays && !slices.Contains(strings.Split(field, ","), key) {
		// a get shows only the values its field offers: a reference left to
		// the deleted entry reads as empty there
		var ok bool
		if field, ok = w.stored(f, ref, pf.path); !ok {
			unread = "what the entry of " + f.add.ModelPath + " holds now is neither in the configuration nor in a search row"
		}
	}
	got := inUseOutcome(aStays, bStays, dc, asMap(dv), field, key)
	if bStays {
		if got == model.EffectKept && f.set != nil {
			// the entry still names the deleted one; a model that checks
			// all its fields on every write (an interface assignment naming
			// a deleted IPv6 gateway) refuses any change, the unlock its
			// delete needs too, until the reference is gone
			// delete until the reference is gone: empty, else (a field
			// required at run time) another entry it offers
			t := entryTarget(w.c, f.get, f.set, ref, f.entry)
			var last answer
			for _, v := range append([]string{""}, withoutConnection(node(f.entry, pf.path), optionKeys(lookup(now, pf.path)))...) {
				if v == key {
					continue
				}
				if last = t.write(map[string]string{pf.path: v}); last.saved {
					break
				}
			}
			if !last.saved {
				findings = append(findings, fmt.Sprintf("removing the reference left in %s before deleting the entry: %s", pf.path, trunc(last.raw)))
			}
			now, _ = getEntry(w.c, f.get, ref)
		}
		if d := w.remove(f, ref, now, false); d.err != nil || d.code != 200 || !d.gone {
			findings = append(findings, fmt.Sprintf("deleting the entry of %s added for this check: HTTP %d %s%s", f.add.ModelPath, d.code, trunc(d.raw), because(d.findings)))
		}
	}
	if !aStays {
		if w.gone == nil {
			w.gone = map[string]bool{}
		}
		w.gone[id] = true
	}
	findings = append(findings, w.after(drop)...)
	if unread != "" {
		return fmt.Sprintf("%s: not tested (%s)", what, unread), findings, InUseNotTested
	}
	// the entry names only the deleted one: an effect that holds while it
	// is the field's only value applies
	want := ""
	if said {
		want = stated.Effect
	}
	if len(also) > 0 {
		want = combined(to.del.InUse, f.add.Model, f.add.ModelPath, append([]string{pf.path}, also...))
	}
	if got == "" {
		got = fmt.Sprintf("not deleted, HTTP %d %s", dc, trunc(draw))
	}
	// every outcome is one a consumer plans for: the data states each, or
	// says that it does not know (the delete's own code is not reviewed)
	switch {
	case got == want && len(also) > 0:
		// the field's own effect is not seen: the firewall takes the value
		// only with the same entry in another field
		return fmt.Sprintf("%s: %s, as the data says of it together with %s (its own effect not seen)", what, got, strings.Join(also, ", ")), findings, InUseCombined
	case got == want:
		return fmt.Sprintf("%s: %s, as the data says", what, got), findings, InUseConfirmed
	case want == "" && gap.Has(to.del.Gaps, gap.InUseUnknown):
		return fmt.Sprintf("%s: %s; the data does not say, its gap %s does", what, got, gap.InUseUnknown), findings, InUseExplained
	case want == "":
		return "", append(findings, fmt.Sprintf("%s: %s; the data does not say", what, got)), InUseUndeclared
	}
	return "", append(findings, fmt.Sprintf("%s: %s, the data says %s", what, got, want)), InUseMismatch
}

// inUseOutcome: what the delete did, from whether the deleted entry (named)
// and the referring one still exist, the delete's answer and what the
// referring entry's field holds now; "" when it is none of these.
func inUseOutcome(named, referring bool, code int, answer map[string]any, field, id string) string {
	switch {
	case named && code >= 500 && answer["errorMessage"] != nil:
		return model.EffectRefused
	case named:
		return ""
	case !referring:
		return model.EffectDeleted
	case slices.Contains(strings.Split(field, ","), id):
		return model.EffectKept
	}
	// field is what the entry stores (writer.stored), not what a get shows
	return model.EffectCleared
}

// configPath: the whole configuration the firewall keeps (config.xml).
const configPath = "/api/core/backup/download/this"

// stored: what field path of entry ref of f holds. A get shows a field that
// names entries with the values it offers only, so a reference left to a
// deleted entry reads as empty there; and OPNsense checks only the fields a
// write changes, so writing the entry again would not tell either. The
// configuration keeps an entry as the element with attribute uuid. A model
// that keeps its entries under their own names (interface assignments:
// <opt1>) and writes them there only when applied shows them in its search
// rows. ok is false when neither has the entry.
func (w *writer) stored(f *family, ref, path string) (string, bool) {
	if _, _, raw, err := w.c.do("GET", configPath, nil); raw != nil {
		var nj *NonJSON
		if err == nil || errors.As(err, &nj) {
			if v, ok := storedIn(raw, ref, path); ok {
				return v, true
			}
		}
	}
	if f.search == nil {
		return "", false
	}
	_, v, _, err := searchAll(w.c, f.search)
	if err != nil {
		return "", false
	}
	rows, _ := asMap(v)["rows"].([]any)
	for _, row := range rows {
		if r := asMap(row); r["uuid"] == ref {
			if v, ok := r[path]; ok {
				return wireString(v), true
			}
			if v := lookup(r, path); v != nil {
				return wireString(v), true
			}
		}
	}
	return "", false
}

// storedIn: the text of element path (dotted, below the entry) of the entry
// with attribute uuid in configuration cfg; "" when the entry has no such
// element. ok is false when the entry is not there.
func storedIn(cfg []byte, uuid, path string) (string, bool) {
	d := xml.NewDecoder(bytes.NewReader(cfg))
	want := strings.Split(path, ".")
	var below []string // element names from the entry down; in: inside it
	var val strings.Builder
	in := false
	for {
		tok, err := d.Token()
		if err != nil {
			return "", false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if in {
				below = append(below, t.Name.Local)
				continue
			}
			in = slices.ContainsFunc(t.Attr, func(a xml.Attr) bool { return a.Name.Local == "uuid" && a.Value == uuid })
		case xml.EndElement:
			if !in {
				continue
			}
			if len(below) == 0 {
				return strings.TrimSpace(val.String()), true
			}
			below = below[:len(below)-1]
		case xml.CharData:
			if in && slices.Equal(below, want) {
				val.Write(t)
			}
		}
	}
}

// nameIn: an entry of list to that field path of f's entries can name, its
// uuid and the key the field names it by, and what deletes it again (nil for
// one made before). First an entry this run made and has not deleted yet
// and not passed: a list whose values must be unique (a subnet, an area id, a
// public key, an address) has none left for another one. Not one the sample
// of f names in another field: the entry added for the check takes the
// sample's other values with it. Else a new one. offered: the keys the field
// offers now. why: the reason when there is none.
func (w *writer) nameIn(f, to *family, named *model.Node, path string, sample map[string]any, passed map[string]bool, offered func() []string) (id, key string, cleanup func() []string, why string) {
	inSample := map[string]bool{}
	for _, p := range probeFields(f.entry, "") {
		if p.path == path {
			continue
		}
		for _, v := range strings.Split(wireString(lookup(sample, p.path)), ",") {
			inSample[v] = true
		}
	}
	keys := offered()
	for _, made := range slices.Backward(w.made[listKey(to.add.Model, to.add.ModelPath)]) {
		if w.gone[made] || passed[made] || len(keys) == 0 {
			// without options, nothing tells whether the field can name it
			continue
		}
		if k := w.keyOf(to, named.Relations, made, keys); k != "" && !inSample[k] && !inSample[made] {
			return made, k, nil, ""
		}
	}
	// an entry of this list, not of another the field names too (an
	// assignment's device: a bridge for the bridge's delete, not a loopback)
	own := *named
	own.Relations = slices.DeleteFunc(slices.Clone(named.Relations), func(r model.Relation) bool { return w.byList[listKey(r.Source, r.Items)] != to })
	id, why, cleanup = w.prerequisite(&own, 1)
	if id == "" {
		return "", "", nil, "no entry of it created: " + why
	}
	if !w.exists(to, id) {
		// another relation of the field made it
		return "", "", cleanup, "the entry created is of another list"
	}
	// a list kept by a configd action's cache offers it up to that long
	// after (model.Relation.Cache)
	until := time.Now().Add(relationCache(named))
	for key = w.keyOf(to, named.Relations, id, offered()); key == "" && time.Now().Before(until); key = w.keyOf(to, named.Relations, id, offered()) {
		time.Sleep(min(freshPoll, time.Until(until)))
	}
	if key == "" {
		return "", "", cleanup, "the entry created is not offered for " + path
	}
	return id, key, cleanup, ""
}

// templateOffers: the keys field path of a new entry of f offers.
func (w *writer) templateOffers(f *family, path string) []string {
	code, v, _, err := w.c.do("GET", f.get.Path, nil)
	if err != nil || code != 200 {
		return nil
	}
	root := asMap(v)
	if f.get.Outer != "" {
		root = asMap(root[f.get.Outer])
	}
	return optionKeys(lookup(f.get.Split(asMap(root[f.get.Wrapper])), path))
}

// keyOf: the key a field offers entry id of list to by, among keys: its uuid,
// else the key its relation to that list names (a gateway's name, a
// loopback's lo<deviceId>), else any value of the entry offered (a
// certificate's refid); "" when it is not offered. A field that offers
// nothing (its get shows no options: a rule's source names an alias in
// free text) is given the key its relation names, else the uuid.
func (w *writer) keyOf(to *family, rels []model.Relation, id string, keys []string) string {
	if slices.Contains(keys, id) {
		return id
	}
	var named []model.Relation
	for _, rel := range rels {
		if listKey(rel.Source, rel.Items) == listKey(to.add.Model, to.add.ModelPath) {
			named = append(named, rel)
		}
	}
	if len(keys) == 0 && !slices.ContainsFunc(named, func(r model.Relation) bool { return r.Key != "" || r.Prefix != "" || r.Suffix != "" }) {
		return id
	}
	e, err := getEntry(w.c, to.get, id)
	if err != nil {
		return ""
	}
	for _, rel := range named {
		if k, ok := keyIn(rel, id, e); ok && (len(keys) == 0 || slices.Contains(keys, k)) {
			return k
		}
	}
	if len(keys) == 0 {
		return id
	}
	for _, k := range slices.Sorted(maps.Keys(e)) {
		if v := wireString(e[k]); v != "" && slices.Contains(keys, v) {
			return v
		}
	}
	return ""
}

// referring adds an entry of f from sample whose field path names key, and
// returns its uuid; why: the reason when there is none. Where a rule over
// several fields refuses the value with the sample's others (os-caddy's
// static key with a TLS SNI matcher), or the entry drops it (dnsmasq's
// set_tag of an option of type "set"), the entry is added as the sample has
// it and the field written then (nameFrom).
func (w *writer) referring(f *family, sample map[string]any, path, key string) (ref, why string) {
	body := cloneBody(sample)
	assign(body, path, key)
	ref, refusal := w.addFrom(f, body)
	if ref != "" && w.keeps(f, ref, path) {
		return ref, ""
	}
	whyNot := "an entry naming it was not added: " + refusal
	if ref != "" {
		whyNot = "the entry added does not keep it"
		if f.set == nil {
			return "", whyNot + w.dropAdded(f, ref)
		}
	} else {
		if f.set == nil {
			return "", whyNot
		}
		if ref, refusal = w.addFrom(f, cloneBody(sample)); ref == "" {
			return "", whyNot + "; nor without it: " + refusal
		}
	}
	if w.nameFrom(f, ref, path, key) {
		return ref, ""
	}
	return "", whyNot + w.dropAdded(f, ref)
}

// referringFirst: the entry of f added from sample first, then the entry of
// list to its field path names (nameIn), then the field written (nameFrom).
// For what the other order cannot: an entry of the same list whose values
// must be unique takes the sample's (a monit service another one depends
// on), and a field that offers its entries only for an entry's other values
// (the gateways of an interface). Results as nameIn, and the entry of f.
func (w *writer) referringFirst(f, to *family, named *model.Node, path string, sample map[string]any) (id, key, ref string, cleanup func() []string, why string) {
	if f.set == nil {
		return "", "", "", nil, "no set to write " + path + " with"
	}
	ref, refusal := w.addFrom(f, cloneBody(sample))
	if ref == "" {
		return "", "", "", nil, "an entry to name it was not added: " + refusal
	}
	offered := func() []string {
		held, _ := getEntry(w.c, f.get, ref)
		return optionKeys(lookup(held, path))
	}
	passed := map[string]bool{}
	for range maxNamed {
		if id, key, cleanup, why = w.nameIn(f, to, named, path, sample, passed, offered); id == "" {
			return "", "", "", cleanup, why + w.dropAdded(f, ref)
		}
		if w.nameFrom(f, ref, path, key) {
			return id, key, ref, cleanup, ""
		}
		if cleanup != nil {
			break
		}
		passed[id] = true
	}
	return "", "", "", cleanup, "the entry added does not keep it" + w.dropAdded(f, ref)
}

// nameFrom writes key into field path of entry ref of f: alone, with the
// values of other fields the sample gives for the field, else with those the
// field probes look for (findContext); whether the entry has it then.
func (w *writer) nameFrom(f *family, ref, path, key string) bool {
	t := entryTarget(w.c, f.get, f.set, ref, f.entry)
	try := func(ctx map[string]string) bool {
		vals := maps.Clone(ctx)
		if vals == nil {
			vals = map[string]string{}
		}
		vals[path] = key
		return t.write(vals).saved && w.keeps(f, ref, path)
	}
	if try(nil) {
		return true
	}
	for _, c := range t.with[path] {
		if try(c.Values) {
			return true
		}
	}
	orig, _ := t.read()
	var tried []map[string]string
	ctx, _ := t.findContext(path, key, probeFields(f.entry, ""), orig, &tried)
	return ctx != nil && w.keeps(f, ref, path)
}

// addFrom adds an entry of f with body; its uuid, or why not.
func (w *writer) addFrom(f *family, body map[string]any) (string, string) {
	code, v, raw, err := w.c.do("POST", f.add.Path, f.add.Request(wireBody(f.entry, body)))
	id, _ := asMap(v)["uuid"].(string)
	if saved, _ := f.add.Answer.Judge(asMap(v)); err != nil || code != 200 || !saved || id == "" {
		return "", fmt.Sprintf("HTTP %d %s", code, trunc(raw))
	}
	return id, ""
}

// keeps: entry id of f names something in field path. Any value: it is the
// one written (a field may show its entries by another key than the one
// written, os-frr's prefix lists by name).
func (w *writer) keeps(f *family, id, path string) bool {
	held, _ := getEntry(w.c, f.get, id)
	return strings.Trim(wireString(lookup(held, path)), ",") != ""
}

// dropAdded deletes entry id of f added for the check; "" or why not, to
// append to a note.
func (w *writer) dropAdded(f *family, id string) string {
	held, _ := getEntry(w.c, f.get, id)
	if d := w.remove(f, id, held, false); d.err != nil || d.code != 200 || !d.gone {
		return fmt.Sprintf("; deleting the entry of %s added for this check: HTTP %d %s", f.add.ModelPath, d.code, trunc(d.raw))
	}
	return ""
}

// after runs a prerequisite's cleanup and returns its findings.
func (w *writer) after(cleanup func() []string) []string {
	if cleanup == nil {
		return nil
	}
	return cleanup()
}

func cloneBody(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	out := map[string]any{}
	_ = json.Unmarshal(b, &out)
	return out
}

// exists: the search lists the entry, or without a search its get answers
// with it. Some controllers answer the get of an entry that is gone with a
// blank one; the get is not checked against the schema, since an entry that
// is gone answers [] where the schema describes an object.
func (w *writer) exists(f *family, uuid string) bool {
	if f.search != nil {
		if ids := searchIDs(w.c, f); ids != nil {
			return ids[uuid]
		}
	}
	get := f.get
	code, v, _, err := w.c.do("GET", get.Path+"/"+uuid, nil)
	if err != nil || code != 200 {
		return false
	}
	root := asMap(v)
	if get.Outer != "" {
		root = asMap(root[get.Outer])
	}
	_, ok := root[get.Wrapper].(map[string]any)
	return ok
}

// referringWithOthers: an entry of f that names a new entry of list to in
// field path and in another field of the sample naming that list, where
// the firewall takes path only together with them (a bridge's stp, edge or
// span only for its members). The others, and the results of nameIn; why:
// "; with <others>: <reason>" when it tried and made none.
func (w *writer) referringWithOthers(f, to *family, named *model.Node, path string, sample map[string]any) (id, key, ref string, others []string, cleanup func() []string, why string) {
	for _, p := range probeFields(f.entry, "") {
		if p.path == path || naming(p.node) == nil {
			continue
		}
		if slices.ContainsFunc(p.node.Relations, func(r model.Relation) bool { return w.byList[listKey(r.Source, r.Items)] == to }) {
			others = append(others, p.path)
		}
	}
	if len(others) == 0 {
		return "", "", "", nil, nil, ""
	}
	with := "; with another field: "
	id, key, cleanup, why = w.nameIn(f, to, named, path, sample, map[string]bool{}, func() []string { return w.templateOffers(f, path) })
	if id == "" {
		return "", "", "", nil, cleanup, with + why
	}
	// one other field at a time: a bridge takes stp with members, but no
	// member as its span
	var refusals []string
	for _, o := range others {
		body := cloneBody(sample)
		assign(body, path, key)
		assign(body, o, key)
		ref, refusal := w.addFrom(f, body)
		if ref != "" && w.keeps(f, ref, path) {
			return id, key, ref, []string{o}, cleanup, ""
		}
		if ref != "" {
			w.dropAdded(f, ref)
			refusal = "the entry added does not keep it"
		}
		refusals = append(refusals, o+": "+refusal)
	}
	return "", "", "", nil, cleanup, with + strings.Join(refusals, "; ")
}

// combined: what the data says a delete does to an entry of list items of
// class that names the deleted one in all of fields: a refusal by any
// refuses, a deletion by any deletes the entry; else the first field's own
// effect. "" when the data names one of them not.
func combined(u *ir.InUse, class, items string, fields []string) string {
	effects := map[string]bool{}
	for _, fld := range fields {
		fe, ok := u.Effect(class, items, fld)
		if !ok {
			return ""
		}
		effects[fe.Effect] = true
	}
	switch {
	case effects[model.EffectRefused]:
		return model.EffectRefused
	case effects[model.EffectDeleted]:
		return model.EffectDeleted
	}
	fe, _ := u.Effect(class, items, fields[0])
	return fe.Effect
}
