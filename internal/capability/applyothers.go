// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	"maps"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// applyOthers: the follow-ups of model m that a resource of kind at path
// writes: a list in a section the producer reads, or settings that hold a
// value of such a section (Kea's settings: general, not the reservations).
func applyOthers(m *model.Model, kind, path string) []*ApplyOther {
	var out []*ApplyOther
	for _, f := range m.FollowUps {
		writes := false
		for _, s := range f.Sections {
			if kind == "entries" {
				first, _, _ := strings.Cut(path, ".")
				writes = writes || first == s
			} else {
				writes = writes || holdsSetting(m.Find(s))
			}
		}
		if !writes {
			continue
		}
		a := &ApplyOther{Path: f.Apply, Because: f.Because}
		for _, c := range f.When {
			a.When = append(a.When, &When{Field: c.Field, Equals: c.Value, class: strings.ToLower(c.Class)})
		}
		out = append(out, a)
	}
	return out
}

// holdsSetting: n holds a value outside any list.
func holdsSetting(n *model.Node) bool {
	if n == nil || n.Kind == model.KindArray {
		return false
	}
	if n.Kind == model.KindField {
		return true
	}
	return slices.ContainsFunc(n.Children, holdsSetting)
}

// resolveConditions names the settings resource of each condition's model
// class, over all packages. A follow-up whose conditions name a model no
// settings resource describes is dropped: the client could not decide it.
func resolveConditions(docs map[string]*Doc) {
	settings := map[string]string{}
	for _, d := range docs {
		for _, id := range slices.Sorted(maps.Keys(d.Resources)) {
			r := d.Resources[id]
			if r.Kind != "settings" {
				continue
			}
			for _, a := range r.API {
				if c := strings.ToLower(a.Model); settings[c] == "" {
					settings[c] = id
				}
			}
		}
	}
	for _, d := range docs {
		for _, r := range d.Resources {
			for _, a := range r.API {
				a.ApplyOthers = slices.DeleteFunc(a.ApplyOthers, func(o *ApplyOther) bool {
					for _, w := range o.When {
						if w.Resource = settings[w.class]; w.Resource == "" {
							return true
						}
					}
					return false
				})
				if len(a.ApplyOthers) == 0 {
					a.ApplyOthers = nil
				}
			}
		}
	}
}
