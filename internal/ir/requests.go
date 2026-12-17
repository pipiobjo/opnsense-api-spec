// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// Changes that send only the changed fields keep the others, except where the
// controller reads the request itself. Each case is read in the PHP code; the
// contract test changes one field at a time and looks whether another one
// loses its value (verify/probe.go), so a case missing here is found.

// requestNeeds: set endpoint -> fields every change must send with their stored
// value.
var requestNeeds = map[string][]string{
	// a peer whose request lacks "servers" is taken out of every instance
	"/api/wireguard/client/setClient": {"servers"},
	// the address is split into two fields, and refused when neither is there
	"/api/interfaces/vip_settings/setItem": {"subnet", "subnet_bits"},
	// the device is named after both
	"/api/interfaces/vlan_settings/setItem": {"if", "tag", "vlanif"},
	// the page content is converted from the request, also when it is missing
	"/api/nginx/settings/seterrorpage": {"pagecontent"},
	// the account is written to the system only when its name is in the request
	"/api/auth/user/set": {"name"},
}

// requestSends: set endpoint -> values every change must send unless the caller
// means something else.
var requestSends = map[string]map[string]string{
	// the default "internal" issues the certificate again
	"/api/trust/cert/set": {"action": "manual"},
}

// alwaysComputed: add or set endpoint -> fields its hook assigns under conditions that
// cover every case, so that a value sent is never taken.
var alwaysComputed = map[string][]string{
	// from what the action issues or imports, else from what is stored
	"/api/trust/ca/set":   {"crt", "prv"},
	"/api/trust/ca/add":   {"crt", "prv"},
	"/api/trust/cert/set": {"crt", "prv"},
	"/api/trust/cert/add": {"crt", "prv"},
	// 25.7 and 26.1: who created the rule, and when
	"/api/firewall/d_nat/setRule": {"created.description", "created.time", "created.username"},
	"/api/firewall/d_nat/addRule": {"created.description", "created.time", "created.username"},
}

// takenWhenSent: add or set endpoint -> fields that look computed (an overlay), but
// whose value is the one of the request when it has one, and made up otherwise.
var takenWhenSent = map[string][]string{
	"/api/interfaces/vlan_settings/addItem": {"vlanif"},
	"/api/interfaces/vlan_settings/setItem": {"vlanif"},
}

func markTaken(eps []*Endpoint, models map[string]*model.Model) {
	for _, e := range eps {
		fs := takenWhenSent[e.Path]
		if fs == nil {
			continue
		}
		e.Computed = slices.DeleteFunc(slices.Clone(e.Computed), func(f string) bool { return slices.Contains(fs, f) })
		markFilled(models[strings.ToLower(e.Model)], e.ModelPath, fs)
	}
}

func addRequestNeeds(eps []*Endpoint) {
	for _, e := range eps {
		for _, f := range alwaysComputed[e.Path] {
			if i := slices.Index(e.MayCompute, f); i >= 0 {
				e.MayCompute = slices.Delete(slices.Clone(e.MayCompute), i, i+1)
				e.Computed = append(e.Computed, f)
			}
		}
		if fs := requestNeeds[e.Path]; fs != nil && e.Kind == KindItemSet {
			e.Needs = fs
		}
		if vs := requestSends[e.Path]; vs != nil && e.Kind == KindItemSet {
			e.Sends = vs
		}
	}
}

// dropBrokenToggles: toggleBase switches the field "enabled". Where an entry has
// none, the action ends in HTTP 500 (two lists of os-radsecproxy, two of
// os-relayd, one of os-caddy), so it is no operation of the list.
func dropBrokenToggles(eps []*Endpoint, models map[string]*model.Model) {
	for _, e := range eps {
		if e.Kind != KindItemToggle {
			continue
		}
		m := models[strings.ToLower(e.Model)]
		if m == nil {
			continue
		}
		if n := m.Find(e.ModelPath); n != nil && !slices.ContainsFunc(n.Children, func(c *model.Node) bool { return c.Name == "enabled" }) {
			e.Kind = KindCustom
			e.Gaps = append(e.Gaps, gap.New(gap.CustomAction, "switches the field enabled, which %s does not have: it can only fail", e.ModelPath))
		}
	}
}
