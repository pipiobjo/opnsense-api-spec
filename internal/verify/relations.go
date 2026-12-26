// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Fields that name entries of another list (model.Relation). The firewall
// offers the entries there are, and a fresh one has none: before such a field
// is probed, the entries it can name are created.

package verify

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"sync/atomic"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// relatedEntries: two, so that a list's separator and order show, and that a
// field for one entry refuses two.
const relatedEntries = 2

// relate creates the entries the relation fields of root can name, where the
// object t reads offers fewer than two or a rule over several fields decides. It returns what deletes them again,
// newest first, and a note for every field left without any.
func (w *writer) relate(t *target, root *model.Node) (cleanups []func() []string, notes []string) {
	if root == nil {
		return nil, nil
	}
	for _, f := range probeFields(root, "") {
		named := naming(f.node)
		if named == nil {
			continue
		}
		offered := func() ([]string, bool) {
			got, err := t.read()
			return optionKeys(lookup(got, f.path)), err == nil
		}
		keys, ok := offered()
		if !ok {
			continue // the probing says why
		}
		missing := relatedEntries - min(len(keys), relatedEntries)
		if gap.Has(f.node.Gaps, gap.ModelValidation) {
			missing = relatedEntries
		}
		for range missing {
			before := keys
			cleanup := w.nameable(named)
			if cleanup == nil {
				break
			}
			// the key is not always the uuid: a certificate has its refid
			id := ""
			if keys, ok = offered(); ok {
				if i := slices.IndexFunc(keys, func(k string) bool { return !slices.Contains(before, k) }); i >= 0 {
					id = keys[i]
				}
			}
			if id == "" {
				// the relation's filter leaves it out, or the list is another
				cleanup()
				break
			}
			if t.own == nil {
				t.own = map[string][]string{}
			}
			t.own[f.path] = append(t.own[f.path], id)
			cleanups = append([]func() []string{cleanup}, cleanups...)
		}
		if len(keys) == 0 {
			notes = append(notes, fmt.Sprintf("%s: no entry it can name was created", f.path))
		}
		if keys, ok := offered(); ok {
			t.related = append(t.related, w.relationEvidence(f.path, named, keys)...)
		}
	}
	return cleanups, notes
}

// sourceValues: values that make an entry of a list (model.ClassKey) easier to
// create than its own sample does, from those the relation's filters chose
// (with): a VPN server that asks for no certificate needs no authority
// first; a gateway on the first interface added to a VM (opt1), an IPv4 one
// as a far gateway, outside any subnet of the interface.
var sourceValues = map[string]func(with map[string]string) map[string]string{
	model.ClassKey(`OPNsense\OpenVPN\OpenVPN`): func(map[string]string) map[string]string {
		return map[string]string{"role": "server", "cert": "", "verify_client_cert": "none", "authmode": "Local Database"}
	},
	// an interface assignment whose IPv6 type a filter asks for: OPNsense
	// keeps it as the legacy ipaddrv6 (dhcp6, 6rd, 6to4, what
	// track6-interface offers), the API takes it as type6
	model.ClassKey(`OPNsense\Interfaces\NetworkInterface`): func(with map[string]string) map[string]string {
		if with["ipaddrv6"] == "" {
			return nil
		}
		return map[string]string{"type6": "dhcp6", "ipaddrv6": ""}
	},
	// a gateway beyond the interface's network (fargw) on WAN, with an
	// address and a monitor of its own: each gateway needs a monitor no other
	// has (measured on 26.7.11p3); an interface a filter asks for stays
	model.ClassKey(`OPNsense\Routing\Gateways`): func(with map[string]string) map[string]string {
		out := map[string]string{"interface": "wan", "fargw": "1", "monitor_disable": "1"}
		if with["interface"] != "" {
			out["interface"] = with["interface"]
		}
		if with["ipprotocol"] == "inet6" {
			out["gateway"], out["monitor"] = freshAddress(6), freshAddress(6)
		} else {
			out["ipprotocol"], out["gateway"], out["monitor"] = "inet", freshAddress(4), freshAddress(4)
		}
		return out
	},
}

// freshAddress: an address of the documentation networks (192.0.2.0/24,
// 2001:db8::/64) no earlier call of this run gave.
func freshAddress(family int) string {
	n := freshAddresses.Add(1)%240 + 10
	if family == 6 {
		return fmt.Sprintf("2001:db8::%x", n)
	}
	return fmt.Sprintf("192.0.2.%d", n)
}

var freshAddresses atomic.Int64

// revocationLists: the configuration's revocation lists (model.Relation.Config),
// which no model serves; see writer.revocationList.
const revocationLists = "crl"

// naming: the field when it names entries of a list (model.Relation); nil when
// it names none.
func naming(n *model.Node) *model.Node {
	if len(n.Relations) > 0 {
		return n
	}
	return nil
}

// nameable creates one entry field n can name and returns what deletes it; nil
// when none was created.
func (w *writer) nameable(n *model.Node) func() []string {
	if n.Relations[0].Config == revocationLists {
		return w.revocationList()
	}
	if e := w.otherwise[listKey(n.Relations[0].Source, n.Relations[0].Items)]; e.set != nil {
		if e.set.Key != "" {
			return w.switchedOn(e)
		}
		return w.saved(e)
	}
	id, _, cleanup := w.prerequisite(n, 1)
	if id == "" {
		return nil
	}
	return cleanup
}

// revocationList creates an authority and its empty revocation list. Lists have
// no model: the controller writes them to the configuration itself.
func (w *writer) revocationList() func() []string {
	f := w.byList[listKey(`OPNsense\Trust\Ca`, "ca")]
	if f == nil || f.get == nil {
		return nil
	}
	id, _, drop := w.create(f, nil, 1)
	if id == "" {
		return nil
	}
	ca, err := getEntry(w.c, f.get, id)
	ref := wireString(ca["refid"])
	if err != nil || ref == "" {
		drop()
		return nil
	}
	body := map[string]any{"crl": map[string]any{"crlmethod": "internal", "descr": "contracttest1", "lifetime": "9999", "serial": "0"}}
	code, v, _, err := w.c.do("POST", "/api/trust/crl/set/"+ref, body)
	if err != nil || code != 200 || asMap(v)["status"] == "failed" {
		drop()
		return nil
	}
	return func() []string {
		var fs []string
		if code, _, raw, err := w.c.do("POST", "/api/trust/crl/del/"+ref, map[string]any{}); err != nil || code != 200 {
			fs = append(fs, fmt.Sprintf("deleting the revocation list of %s: HTTP %d %s", ref, code, trunc(raw)))
		}
		return append(fs, drop()...)
	}
}

// madeOtherwise: the lists of rel whose entries no ordinary add makes: the
// firewall knows them by a fixed key (the intrusion detection's rulesets), or
// one action adds and updates (captive portal templates).
func madeOtherwise(rel *ir.Release) map[string]family {
	out := map[string]family{}
	for _, e := range rel.Endpoints {
		if e.ModelPath == "" || e.Model == "" {
			continue
		}
		k := listKey(e.Model, e.ModelPath)
		f := out[k]
		switch {
		case e.Kind == ir.KindItemSet && !e.Map && (e.Key != "" || e.IDField != ""):
			f.set = e
		case e.Kind == ir.KindItemSearch && !e.Map:
			f.search = e
		case e.Kind == ir.KindItemDel:
			f.del = e
		}
		out[k] = f
	}
	maps.DeleteFunc(out, func(_ string, f family) bool {
		return f.set == nil || f.search == nil || f.set.Key == "" && f.del == nil
	})
	return out
}

// switchedOn enables the first entry of a list with a fixed key that is off.
func (w *writer) switchedOn(f family) func() []string {
	code, v, _, err := searchAll(w.c, f.search)
	rows, _ := asMap(v)["rows"].([]any)
	if err != nil || code != 200 {
		return nil
	}
	for _, r := range rows {
		key, _ := asMap(r)[f.set.Key].(string)
		if key == "" || wireString(asMap(r)["enabled"]) != "0" {
			continue
		}
		path := f.set.Path + "/" + url.PathEscape(key)
		turn := func(v string) bool {
			code, a, _, err := w.c.do("POST", path, f.set.Request(map[string]any{"enabled": v}))
			return err == nil && code == 200 && stored(f.set, asMap(a))
		}
		if !turn("1") {
			return nil
		}
		return func() []string {
			if !turn("0") {
				return []string{"not switched off again: " + path}
			}
			return nil
		}
	}
	return nil
}

// saved makes an entry with the action that also updates, from its sample under
// another name each time.
func (w *writer) saved(f family) func() []string {
	before, err := searchRows(w.c, f.search)
	if err != nil {
		return nil
	}
	body := map[string]any{}
	w.applySample(&family{add: f.set, entry: &model.Node{}}, nil, body, nil, 0, &added{chosen: map[string]bool{}, injected: map[string]bool{}, tried: map[string]int{}})
	name := wireString(body[f.set.Replaces])
	if name == "" {
		return nil
	}
	body[f.set.Replaces] = fmt.Sprintf("%s%d", name, len(before))
	if code, _, _, err := w.c.do("POST", f.set.Path, f.set.Request(body)); err != nil || code != 200 {
		return nil
	}
	after, _ := searchRows(w.c, f.search)
	for id := range after {
		if before[id] == nil {
			return func() []string {
				code, v, raw, err := w.c.do("POST", f.del.Path+"/"+id, map[string]any{})
				if err != nil || code != 200 || !deleted(f.del, asMap(v)) {
					return []string{"not deleted again: " + f.del.Path + " " + trunc(raw)}
				}
				return nil
			}
		}
	}
	return nil
}

// filterNeed: values for a new entry of list entry that the filters of a
// relation let through, on top of those its sample has. What no value is known
// for is left to the entry's own values.
func filterNeed(filters []model.Filter, entry *model.Node, own map[string]string) *need {
	vals := map[string]string{}
	for _, f := range filters {
		n := node(entry, f.Field)
		if n == nil {
			continue
		}
		if n.BaseType == "BooleanField" {
			vals[f.Field] = "1"
			continue
		}
		if _, ok := f.Match(""); !ok {
			continue // Go cannot express the pattern
		}
		if match, _ := f.Match(own[f.Field]); own[f.Field] != "" && match {
			continue
		}
		var tries []string
		for _, o := range n.Options {
			tries = append(tries, o.Value)
		}
		if len(n.Options) == 0 {
			tries = candidates(n, nil)
			for _, v := range examples(f.Pattern) {
				// the pattern may be a part only: "unix@" of a socket's name
				tries = append(tries, v+"ct1", v)
			}
			tries = filterRules(tries, n.Limits())
		}
		if i := slices.IndexFunc(tries, func(v string) bool { match, _ := f.Match(v); return v != "" && match }); i >= 0 {
			vals[f.Field] = tries[i]
		}
	}
	if len(vals) == 0 {
		return nil
	}
	return &need{Values: vals}
}

// relationEvidence: what the keys a field offers say about the relations the
// data describes from a code form nobody reviewed (model.Relation.Unreviewed,
// ADR 0018). Each entry of such a list that passes the relation's filters
// should be offered as Prefix + its Key (its id when "") + Suffix: one probe
// per relation, agreed when all such entries are offered, refuting when one
// is not. No probe where no entry can be told: the list has none, its rows
// do not show the key or a filter's field, or a filter Go cannot match.
func (w *writer) relationEvidence(field string, n *model.Node, offered []string) []Probe {
	var out []Probe
	for _, rel := range n.Relations {
		f := w.byList[listKey(rel.Source, rel.Items)]
		if rel.Unreviewed == "" || rel.Config != "" || f == nil || f.search == nil {
			continue
		}
		rows, err := searchRows(w.c, f.search)
		if err != nil {
			continue
		}
		var missing, found []string
		for _, id := range slices.Sorted(maps.Keys(rows)) {
			key, ok := expectedKey(rel, id, rows[id])
			if !ok {
				continue
			}
			if slices.Contains(offered, key) {
				found = append(found, key)
			} else {
				missing = append(missing, key)
			}
		}
		p := Probe{Field: field, Claim: ClaimRelation, Accept: true, Forms: []string{rel.Unreviewed}, Offered: offered}
		switch {
		case len(missing) > 0:
			p.Value, p.Outcome = missing[0], OutcomeRefutes
		case len(found) > 0:
			p.Value, p.Outcome = found[0], OutcomeAgreed
		default:
			continue
		}
		out = append(out, p)
	}
	return out
}

// expectedKey: the key a field offers for entry id (its search row) of rel's
// list; false when the row does not tell it or whether the filters let it
// through (a search row does not show every field: a field it lacks is
// unknown, not missing).
func expectedKey(rel model.Relation, id string, row map[string]any) (string, bool) {
	vals := map[string]string{}
	for _, fl := range rel.Filters {
		v, ok := row[fl.Field]
		if !ok {
			return "", false
		}
		vals[fl.Field] = wireString(v)
	}
	if match, ok := rel.Admits(vals); !match || !ok {
		return "", false
	}
	return keyIn(rel, id, row)
}

// keyIn: the value a field of relation rel names entry id by, row its
// values: the uuid or its key, with prefix and suffix; false when the
// entry has no key.
func keyIn(rel model.Relation, id string, row map[string]any) (string, bool) {
	key := id
	if rel.Key != "" {
		v, ok := row[rel.Key]
		if key = wireString(v); !ok || key == "" {
			return "", false
		}
	}
	return rel.Prefix + key + rel.Suffix, true
}
