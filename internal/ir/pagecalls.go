// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"slices"

	"github.com/pipiobjo/opnsense-api-spec/internal/pages"
)

// LinkPages compares what each web page calls when something is saved or
// applied with the activations of the resources it edits, and notes the calls
// the data does not have (Endpoint.PageCalls). Such a call can be what makes a
// change effective: ACME's renewal was one (ADR 0032).
func LinkPages(eps []*Endpoint, ps []pages.Page) {
	byKey := map[string]*Endpoint{}
	activates := map[string]bool{}
	for _, e := range eps {
		if k := pages.Key(e.Path); byKey[k] == nil || e.Kind != KindCustom {
			byKey[k] = e
		}
		for _, p := range append([]string{e.Apply}, e.ApplyMore...) {
			activates[p] = true
		}
	}
	for _, p := range ps {
		var edits []*Endpoint
		for _, k := range p.Names {
			if e := byKey[k]; e != nil && isMutation(e.Kind) && e.Kind != KindItemDel && e.Kind != KindItemToggle {
				edits = append(edits, e)
			}
		}
		for _, k := range p.Follow {
			c := byKey[k]
			// an activation of another resource of the page is known; a GET
			// changes nothing
			// reading a state changes nothing either, whatever method it takes
			if c != nil && c.Action == "status" {
				continue
			}
			if c == nil || c.Kind != KindCustom && c.Kind != KindServiceAction || activates[c.Path] || !slices.Contains(c.Methods, "POST") {
				continue
			}
			for _, e := range edits {
				if !slices.Contains(e.PageCalls, c.Path) {
					e.PageCalls = append(e.PageCalls, c.Path)
					slices.Sort(e.PageCalls)
				}
			}
		}
	}
}
