// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"slices"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// InUse: what a delete does when other entries refer to the entry, through a
// relation field. Referrers: the lists whose referring entries the action
// deletes or changes first (controller.Referrer; Model is always set).
// Refused: any other referring entry makes the firewall refuse the
// deletion (HTTP 500 with errorTitle "Item <list> {<name>} in use by:" and
// an errorMessage naming them); nothing is deleted.
type InUse struct {
	Refused   bool                  `json:"refused,omitempty"`
	Referrers []controller.Referrer `json:"referrers,omitempty"`
}

// inUse: a delete through delBase; nil when it says nothing.
func inUse(c *controller.Controller, a *controller.Action) *InUse {
	u := &InUse{Refused: c.DelRefuses}
	for _, r := range a.Referrers {
		if r.Model == "" {
			r.Model = c.ModelClass
		}
		u.Referrers = append(u.Referrers, r)
	}
	if !u.Refused && len(u.Referrers) == 0 {
		return nil
	}
	return u
}

// Handles: the delete deletes or changes the entries of the list items of
// the model class whose field names the deleted entry; the effect, or ""
// when it leaves them to Refused.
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
