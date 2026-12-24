// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// InUse: what a delete does when other entries refer to the entry. Referrers:
// the lists whose referring entries the delete deletes or changes (Model is
// always set): the action's own code handles them first
// (controller.Referrer), or the field keeps its value in the deleted entries
// themselves (storedReferrers). Refused: while anything else in the
// configuration names the entry, the firewall refuses the deletion (HTTP 500
// with an errorMessage naming what does); nothing is deleted. The check is
// delBase's (the controller switches it on) or the delete action's own
// (controller.Action.RefusesInUse). Kept: the delete does not look for
// entries naming it; every one Referrers does not list keeps naming an entry
// that is gone (OPNsense's delBase without its check). Neither Refused nor
// Kept where the delete has the gap custom-logic: its own code runs around
// delBase and may do either.
type InUse struct {
	Refused   bool                  `json:"refused,omitempty"`
	Kept      bool                  `json:"kept,omitempty"`
	Referrers []controller.Referrer `json:"referrers,omitempty"`
}

// inUse: a delete through delBase.
func inUse(c *controller.Controller, a *controller.Action) *InUse {
	u := &InUse{Refused: c.DelRefuses || a.RefusesInUse}
	u.Kept = !u.Refused
	for _, r := range a.Referrers {
		if r.Model == "" {
			r.Model = c.ModelClass
		}
		u.Referrers = append(u.Referrers, r)
	}
	return u
}

// Handles: the delete deletes or changes the entries of the list items of
// the model class whose field names the deleted entry; the effect, or ""
// when it leaves them to Refused or Kept.
func (u *InUse) Handles(class, items, field string) string {
	if u == nil {
		return ""
	}
	i := slices.IndexFunc(u.Referrers, func(r controller.Referrer) bool {
		return model.ClassKey(r.Model) == model.ClassKey(class) && r.Items == items && r.Field == field
	})
	if i < 0 {
		return ""
	}
	return u.Referrers[i].Effect
}

// completeInUse: a delete whose own code may do more than delBase does not
// say Kept (a refusal its code shows stays); and a field that names entries
// of the list and keeps its value in them (model.Node.StoredIn: a WireGuard client's servers
// are the servers' peers, a user's groups the groups' members) loses the
// reference with the deleted entry: cleared.
func completeInUse(eps []*Endpoint, models map[string]*model.Model) {
	stored := storedReferrers(models)
	for _, e := range eps {
		if e.InUse == nil {
			continue
		}
		if gap.Has(e.Gaps, gap.CustomLogic) {
			e.InUse.Kept = false
		}
		for _, r := range stored[model.ClassKey(e.Model)+"#"+e.ModelPath] {
			if e.InUse.Handles(r.Model, r.Items, r.Field) == "" {
				e.InUse.Referrers = append(e.InUse.Referrers, r)
			}
		}
		slices.SortFunc(e.InUse.Referrers, func(a, b controller.Referrer) int {
			return strings.Compare(a.Model+"#"+a.Items+"#"+a.Field, b.Model+"#"+b.Items+"#"+b.Field)
		})
	}
}

// storedReferrers: per list ("<class key>#<items>"), the fields of entries
// of other lists that name its entries and keep their value in them.
func storedReferrers(models map[string]*model.Model) map[string][]controller.Referrer {
	out := map[string][]controller.Referrer{}
	for _, m := range models {
		if m.Root == nil {
			continue
		}
		var walk func(n *model.Node, path, items string)
		walk = func(n *model.Node, path, items string) {
			for _, c := range n.Children {
				p := c.Name
				if path != "" {
					p = path + "." + c.Name
				}
				switch {
				case c.Kind == model.KindArray:
					walk(c, p, p)
				case c.Kind == model.KindField && c.StoredIn != "" && items != "":
					for _, rel := range c.Relations {
						k := model.ClassKey(rel.Source) + "#" + rel.Items
						out[k] = append(out[k], controller.Referrer{Model: m.Class, Items: items, Field: strings.TrimPrefix(p, items+"."), Effect: controller.ReferrerCleared})
					}
				default:
					walk(c, p, items)
				}
			}
		}
		walk(m.Root, "", "")
	}
	return out
}
