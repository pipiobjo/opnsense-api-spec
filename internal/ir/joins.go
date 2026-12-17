// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"maps"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
)

// Join: the endpoint takes and shows several fields as one value under a key of
// its own: their values in order, joined by Separator. The fields themselves are
// not shown, and one that is sent is overwritten when the key is there too.
type Join struct {
	Key       string   `json:"key"`
	Fields    []string `json:"fields"`
	Separator string   `json:"separator"`
}

// joins: endpoint -> its joined fields, read in the PHP code (getVipOverlay,
// getItemAction). Without it the address of a virtual IP cannot be read, and not
// be changed: setItem refuses a request without "network" and takes the address
// from there. The contract test adds, probes and reads the fields through it.
var joins = map[string][]Join{
	"/api/interfaces/vip_settings/getItem": {{Key: "network", Fields: []string{"subnet", "subnet_bits"}, Separator: "/"}},
	"/api/interfaces/vip_settings/addItem": {{Key: "network", Fields: []string{"subnet", "subnet_bits"}, Separator: "/"}},
	"/api/interfaces/vip_settings/setItem": {{Key: "network", Fields: []string{"subnet", "subnet_bits"}, Separator: "/"}},
}

// addJoins marks the endpoints; what is joined is neither a key of the answer
// that is no field (Adds) nor unknown in the request (gap overlay-unknown).
func addJoins(eps []*Endpoint) {
	for _, e := range eps {
		js := joins[e.Path]
		if js == nil || e.Kind != KindItemGet && e.Kind != KindItemAdd && e.Kind != KindItemSet {
			continue
		}
		e.Joins = js
		for _, j := range js {
			e.Adds = slices.DeleteFunc(slices.Clone(e.Adds), func(k string) bool { return k == j.Key })
		}
		if len(e.Adds) == 0 {
			e.Adds = nil
		}
		e.Gaps = slices.DeleteFunc(slices.Clone(e.Gaps), func(g gap.Gap) bool { return g.Code == gap.OverlayUnknown })
	}
}

// Join puts the joined values of an object in place of their fields.
func (e *Endpoint) Join(object map[string]any) map[string]any {
	if len(e.Joins) == 0 {
		return object
	}
	out := maps.Clone(object)
	for _, j := range e.Joins {
		parts, sent := make([]string, len(j.Fields)), false
		for i, f := range j.Fields {
			s, ok := object[f].(string)
			parts[i], sent = s, sent || ok
			delete(out, f)
		}
		if !sent {
			continue
		}
		out[j.Key] = ""
		if slices.ContainsFunc(parts, func(s string) bool { return s != "" }) {
			out[j.Key] = strings.Join(parts, j.Separator)
		}
	}
	return out
}

// Split puts the fields of an object that was read in place of their joined
// value.
func (e *Endpoint) Split(object map[string]any) map[string]any {
	if len(e.Joins) == 0 || object == nil {
		return object
	}
	out := maps.Clone(object)
	for _, j := range e.Joins {
		s, ok := object[j.Key].(string)
		if !ok {
			continue
		}
		delete(out, j.Key)
		parts := strings.SplitN(s, j.Separator, len(j.Fields))
		for i, f := range j.Fields {
			out[f] = ""
			if i < len(parts) {
				out[f] = parts[i]
			}
		}
	}
	return out
}

// Named is the field a message about key means: the first one that is joined in
// it, or key itself.
func (e *Endpoint) Named(key string) string {
	for _, j := range e.Joins {
		if key == j.Key {
			return j.Fields[0]
		}
	}
	return key
}
