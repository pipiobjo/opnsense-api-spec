// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package model

import "testing"

// TestFilterMatch: a filter matches as preg_match does, a leading negative
// lookahead included (Unless); a form Go cannot express says so.
func TestFilterMatch(t *testing.T) {
	for _, c := range []struct {
		php, v    string
		match, ok bool
	}{
		{"/^(?!0).*$/", "1", true, true}, {"/^(?!0).*$/", "0", false, true}, {"/^(?!0).*$/", "", true, true},
		{"/^(?!0).*$/", "01", false, true}, // the lookahead tests the start only
		{"/^(?!group$)/", "group", false, true}, {"/^(?!group$)/", "groups", true, true}, {"/^(?!group$)/", "group\n", false, true},
		{"/^(?!gre|lo)/", "gre0", false, true}, {"/^(?!gre|lo)/", "lo0", false, true}, {"/^(?!gre|lo)/", "vtnet2", true, true},
		{"/^(?!(g|gr|gre|l|lo)$)/", "gre", false, true}, {"/^(?!(g|gr|gre|l|lo)$)/", "gre0", true, true},
		{"/^(?![)])x/", "x", true, true}, {"/^(?![)])x/", ")x", false, true}, // a parenthesis in a class does not close
		{"/^(?!0?$)/", "", false, true}, {"/^(?!0?$)/", "0", false, true}, {"/^(?!0?$)/", "a", true, true},
		{"/^0?$/", "", true, true}, {"/^0?$/", "1", false, true},
		{"/^(?!a)(?!b)/", "c", false, false}, // two lookaheads: not expressed
		{"/a(?!b)/", "ac", false, false},     // not leading
	} {
		f := NewFilter("x", c.php)
		match, ok := f.Match(c.v)
		if match != c.match || ok != c.ok {
			t.Errorf("%s %q: match %v ok %v, want %v %v (pattern %q unless %q)", c.php, c.v, match, ok, c.match, c.ok, f.Pattern, f.Unless)
		}
	}
}

// TestRelationAdmits: an entry passes a relation's filters as the class
// that offers it tests them: a missing field reads as "0" and is matched
// (InterfaceField: an assignment without enable is not offered on
// /^(?!0).*$/), with FalsePasses a value PHP reads as false passes
// (ModelRelationField); a filter without a Go form leaves it unknown
// unless that rule decides.
func TestRelationAdmits(t *testing.T) {
	enabled := NewFilter("enable", "/^(?!0).*$/")
	external := NewFilter("type", "/^[Ee]xternal.*/")
	odd := NewFilter("x", "/^(?!a)(?!b)/")
	for _, c := range []struct {
		rel       Relation
		row       map[string]string
		match, ok bool
	}{
		{Relation{Filters: []Filter{enabled}}, map[string]string{"enable": "1"}, true, true},
		{Relation{Filters: []Filter{enabled}}, map[string]string{}, false, true},
		{Relation{Filters: []Filter{enabled}}, map[string]string{"enable": "0"}, false, true},
		{Relation{Filters: []Filter{enabled}, FalsePasses: true}, map[string]string{}, true, true},
		{Relation{Filters: []Filter{external}, FalsePasses: true}, map[string]string{"type": "internal"}, false, true},
		{Relation{Filters: []Filter{external}, FalsePasses: true}, map[string]string{"type": ""}, true, true},
		{Relation{Filters: []Filter{odd}}, map[string]string{"x": "c"}, false, false},
		{Relation{Filters: []Filter{odd}, FalsePasses: true}, map[string]string{"x": "0"}, true, true},
	} {
		match, ok := c.rel.Admits(c.row)
		if match != c.match || ok != c.ok {
			t.Errorf("%+v %v: match %v ok %v, want %v %v", c.rel, c.row, match, ok, c.match, c.ok)
		}
	}
}
