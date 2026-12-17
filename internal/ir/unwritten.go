// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"slices"
	"sort"

	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// Unwritten lists the entry lists (ArrayField paths, "<model class>
// <path>") of the release's models that no derived item add, set or del
// operation writes, itself or as the rows of a field, sorted. They show where the generator misses a
// controller's own code (review of 2026-12-12: cron's hand-written setJob
// and ten plugin controllers went unseen while only counted as custom
// actions).
func Unwritten(models []*model.Model, eps []*Endpoint) []string {
	written := map[string]bool{}
	for _, e := range eps {
		switch e.Kind {
		case KindItemAdd, KindItemSet, KindItemDel:
			written[e.Model+" "+e.ModelPath] = true
		}
	}
	var out []string
	for _, m := range models {
		if m.Root == nil {
			continue
		}
		var walk func(n *model.Node, path string)
		walk = func(n *model.Node, path string) {
			for _, c := range n.Children {
				p := c.Name
				if path != "" {
					p = path + "." + c.Name
				}
				switch c.Kind {
				case model.KindArray:
					if k := m.Class + " " + p; !written[k] {
						out = append(out, k)
					}
					walk(c, p)
				case model.KindContainer:
					walk(c, p)
				case model.KindField:
					if c.Rows != nil { // written by the add and set of the list it belongs to
						written[m.Class+" "+c.Rows.Items] = true
					}
				}
			}
		}
		walk(m.Root, "")
	}
	out = slices.DeleteFunc(out, func(k string) bool { return written[k] })
	sort.Strings(out)
	return out
}

// UnwrittenSettings lists the models that have settings (fields outside of
// lists) and no derived set, by class, sorted: a whole page of settings the
// data does not know (FreeRADIUS, Telegraf and others, up to generator 0.37.0).
func UnwrittenSettings(models []*model.Model, eps []*Endpoint) []string {
	written := map[string]bool{}
	for _, e := range eps {
		if e.Kind == KindModelSet {
			written[e.Model] = true
		}
	}
	var has func(n *model.Node) bool
	has = func(n *model.Node) bool {
		return slices.ContainsFunc(n.Children, func(c *model.Node) bool {
			return c.Kind == model.KindField && !c.ServerSet() && !c.Volatile || c.Kind == model.KindContainer && has(c)
		})
	}
	var out []string
	for _, m := range models {
		if m.Root != nil && m.Mount != model.MountMemory && !written[m.Class] && has(m.Root) {
			out = append(out, m.Class)
		}
	}
	slices.Sort(out)
	return out
}
