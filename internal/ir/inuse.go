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

// InUse: what a delete does with each field that names the deleted entry
// (ADR 0036). Fields: every field of the release whose relation names the
// entries of the deleted list, with its effect. Note: what the delete
// refuses besides (a system user, a locked interface). A delete without
// InUse has the gap in-use-unknown: its own code was not reviewed.
type InUse struct {
	Fields []FieldEffect `json:"fields,omitempty"`
	Note   string        `json:"note,omitempty"`
}

// FieldEffect: field Field of the entries of list Items of model class
// Model (Items "": a field of the model's settings, Field its path) and
// what the delete does to such an entry (model.Effect*): refused, deleted,
// cleared, kept. OnlyValue: Effect holds while the deleted entry is the
// field's only value; with others Otherwise. Apply: the delete's apply
// endpoint does it, the delete itself keeps the reference until then.
type FieldEffect struct {
	Model     string `json:"model"`
	Items     string `json:"items,omitempty"`
	Field     string `json:"field"`
	Effect    string `json:"effect"`
	OnlyValue bool   `json:"only_value,omitempty"`
	Otherwise string `json:"otherwise,omitempty"`
	Apply     bool   `json:"apply,omitempty"`
}

// Effect: what the delete does to entries of list items of class whose
// field names the deleted entry; ok is false when the data names no such
// field.
func (u *InUse) Effect(class, items, field string) (FieldEffect, bool) {
	if u == nil {
		return FieldEffect{}, false
	}
	i := slices.IndexFunc(u.Fields, func(f FieldEffect) bool {
		return model.ClassKey(f.Model) == model.ClassKey(class) && f.Items == items && f.Field == field
	})
	if i < 0 {
		return FieldEffect{}, false
	}
	return u.Fields[i], true
}

// deletion: what the code of a delete endpoint says, for completeInUse.
type deletion struct {
	check     *model.DeleteCheck
	form      string
	known     bool
	refuses   bool // the class switches delBase's check on (controller.DelRefuses)
	referrers []controller.Referrer
}

// deletionOf reads delete action a of controller c.
func deletionOf(c *controller.Controller, a *controller.Action, types *model.TypeIndex) *deletion {
	d := &deletion{refuses: c.DelRefuses}
	if types != nil {
		d.check, d.form, d.known = types.DeleteCheck(strings.ToLower(a.DeclaredIn), strings.ToLower(a.Name)+"action")
	}
	for _, r := range a.Referrers {
		if r.Model == "" {
			r.Model = c.ModelClass
		}
		d.referrers = append(d.referrers, r)
	}
	return d
}

// referring: a field with a relation to some list, as the rules see it.
type referring struct {
	class, items, field string
	cfgList             string // where other code finds its entries (model.ConfigList)
	key                 string
	multiple, required  bool
	// mvc: directly in an entry of a list of a model kept under its own
	// node (which carries the model's version), where the only_mvc of
	// checkAndThrowValueInUse finds it; a model kept on a legacy list
	// (mount /nat/rule+) has no such node
	mvc bool
}

// referrersTo: per list ("<class key>#<items>"), the fields of the models
// that name its entries.
func referrersTo(models map[string]*model.Model) map[string][]referring {
	out := map[string][]referring{}
	for _, m := range models {
		if m.Root == nil {
			continue
		}
		ownNode := !strings.HasSuffix(m.Mount, "+") && !strings.HasPrefix(m.Mount, ":")
		var walk func(n *model.Node, path, items string, direct bool)
		walk = func(n *model.Node, path, items string, direct bool) {
			for _, c := range n.Children {
				p := c.Name
				if path != "" {
					p = path + "." + c.Name
				}
				switch c.Kind {
				case model.KindArray:
					walk(c, p, p, true)
				case model.KindField:
					field := p
					if items != "" {
						field = strings.TrimPrefix(p, items+".")
					}
					for _, rel := range c.Relations {
						if rel.Source == "" {
							continue
						}
						k := model.ClassKey(rel.Source) + "#" + rel.Items
						out[k] = append(out[k], referring{class: m.Class, items: items, field: field,
							cfgList: model.ConfigList(m, items), key: rel.Key, multiple: c.Multiple, required: c.Required,
							mvc: direct && items != "" && ownNode})
					}
				default:
					walk(c, p, items, false)
				}
			}
		}
		walk(m.Root, "", "", false)
	}
	return out
}

// applies: rule r is about field f.
func applies(r model.Rule, f referring) bool {
	if r.Key != f.key || r.MVC && !f.mvc {
		return false
	}
	if !slices.Contains(r.Lists, "*") && !slices.Contains(r.Lists, f.cfgList) || f.cfgList != "" && slices.Contains(r.Except, f.cfgList) {
		return false
	}
	switch {
	case r.Leaf != "":
		leaf := f.field
		if i := strings.LastIndexByte(leaf, '.'); i >= 0 {
			leaf = leaf[i+1:]
		}
		return leaf == r.Leaf
	case len(r.Fields) > 0:
		return slices.Contains(r.Fields, f.field)
	}
	return true
}

// effectOf: what rules do to field f; the first that applies counts.
func effectOf(rules []model.Rule, f referring) FieldEffect {
	fe := FieldEffect{Model: f.class, Items: f.items, Field: f.field, Effect: model.EffectKept}
	for i, r := range rules {
		if !applies(r, f) {
			continue
		}
		fe.Effect, fe.Apply = r.Effect, r.Apply
		switch {
		case r.Exact && f.multiple:
			// the whole text matches only while it is the field's only value
			fe.OnlyValue, fe.Otherwise = true, effectOf(rules[i+1:], f).Effect
		case r.RefusesEmpty && f.required:
			fe.Effect, fe.OnlyValue, fe.Otherwise = model.EffectRefused, true, model.EffectCleared
		case r.Else != "" && f.multiple:
			fe.OnlyValue, fe.Otherwise = true, r.Else
		}
		return fe
	}
	return fe
}

// completeInUse states, for every delete, the effect on each field that
// names its entries: the referring entries its own code handles
// (controller.Referrer, read from the code) and fields that keep their value
// in the deleted entries themselves (model.Node.StoredIn: a WireGuard
// client's servers are the servers' peers) first, then the rules of its
// code, then delBase's check where the class switches it on; any other
// field keeps naming an entry that is gone. A delete whose code was not
// reviewed says nothing (gap in-use-unknown).
func completeInUse(eps []*Endpoint, models map[string]*model.Model) {
	stored := storedReferrers(models)
	refs := referrersTo(models)
	for _, e := range eps {
		d := e.del
		if d == nil {
			continue
		}
		if !d.known {
			e.InUse = nil
			e.Gaps = append(e.Gaps, gap.New(gap.InUseUnknown, "the delete's own code (form %s) is not reviewed; what it does with the entries naming the deleted one is not stated", d.form))
			continue
		}
		u := &InUse{Note: d.check.Note}
		rules := slices.Clone(d.check.Rules)
		if d.check.Base && d.refuses {
			rules = append(rules, model.BaseRule)
		}
		key := model.ClassKey(e.Model) + "#" + e.ModelPath
		handled := map[string]string{}
		if d.check.Referrers {
			for _, r := range d.referrers {
				handled[model.ClassKey(r.Model)+"#"+r.Items+"#"+r.Field] = r.Effect
			}
		}
		for _, r := range stored[key] {
			handled[model.ClassKey(r.Model)+"#"+r.Items+"#"+r.Field] = r.Effect
		}
		for _, f := range refs[key] {
			fe := effectOf(rules, f)
			if eff, ok := handled[model.ClassKey(f.class)+"#"+f.items+"#"+f.field]; ok {
				fe = FieldEffect{Model: f.class, Items: f.items, Field: f.field, Effect: eff}
			}
			u.Fields = append(u.Fields, fe)
		}
		slices.SortFunc(u.Fields, func(a, b FieldEffect) int {
			return strings.Compare(a.Model+"#"+a.Items+"#"+a.Field, b.Model+"#"+b.Items+"#"+b.Field)
		})
		u.Fields = slices.Compact(u.Fields)
		e.InUse = u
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
