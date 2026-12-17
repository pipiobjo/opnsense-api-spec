// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
)

// unconfirmedJSON: settings the contract test cannot confirm, and why.
//
//go:embed unconfirmed.json
var unconfirmedJSON []byte

// See: the reason is that the value goes and comes by another field; the data has
// to say so there (stored_in), or the reason does not count: a consumer cannot know
// what is only written here.
type unconfirmedEntry struct{ Resource, Field, Reason, See string }

var unconfirmedReasons = func() []unconfirmedEntry {
	var f struct{ Entries []unconfirmedEntry }
	if err := json.Unmarshal(unconfirmedJSON, &f); err != nil {
		panic("unconfirmed.json: " + err.Error()) // embedded; TestUnconfirmedList reads it
	}
	return f.Entries
}()

// What is known of every field of these kinds; the list names the others.
const (
	reasonWriteOnly = "accepted, but never shown when read"
	reasonNone      = "reason not known"
)

// reasonFor says why field name of resource id is not confirmed.
func reasonFor(id, name string, f *Field, res *Resource, hash string) string {
	id, _, _ = strings.Cut(id, "@")
	for _, e := range unconfirmedReasons {
		if e.Resource == id && (e.Field == name || e.Field == "*") {
			if e.See != "" && !slices.ContainsFunc(res.Fields[e.See], func(v *Field) bool { return applies(v.In, hash) && strings.Contains(v.StoredIn, name) }) {
				return reasonNone
			}
			return e.Reason
		}
	}
	if f.WriteOnly {
		return reasonWriteOnly
	}
	return reasonNone
}

// unconfirmed notes the settings of res whose value was not written and read
// back. A resource without a set, or the form of a tool, has none.
func (v *ResVerify) unconfirmed(id string, res *Resource, api *API, hash string) {
	if api.NotStored || api.Operations["set"] == nil && api.Operations["add"] == nil {
		return
	}
	for name, vs := range res.Fields {
		for _, f := range vs {
			if !applies(f.In, hash) || readOnly(res, name, f, hash) || v.confirmed[name] {
				continue
			}
			if v.Unconfirmed == nil {
				v.Unconfirmed = map[string]string{}
			}
			v.Unconfirmed[name] = reasonFor(id, name, f, res, hash)
		}
	}
}

// WithoutReason lists the settings that this generator's contract tests neither
// confirmed nor have a reason for, as "<release> <resource> <field>".
func WithoutReason(docs map[string]*Doc) []string {
	found := map[string]bool{}
	for _, d := range docs {
		tested := map[string]string{} // fragment -> release
		for id, res := range d.Resources {
			for hash, bySeries := range res.bySeries {
				for _, v := range bySeries {
					if v.Generator == ir.GeneratorVersion {
						tested[hash] = v.Release
					}
					for name, why := range v.Unconfirmed {
						if why == reasonNone && v.Generator == ir.GeneratorVersion {
							found[fmt.Sprintf("%s %s %s", v.Release, id, name)] = true
						}
					}
				}
			}
		}
		for hash, r := range tested {
			for w, why := range d.Missing[hash] {
				if why == reasonNone {
					found[r+" "+w] = true
				}
			}
		}
	}
	return slices.Sorted(maps.Keys(found))
}
