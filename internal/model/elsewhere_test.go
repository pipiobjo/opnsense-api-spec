// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package model

import "testing"

// Volatile fields are sorted by what becomes of a value: kept elsewhere, used
// while storing, or nothing.
func TestReviewVolatile(t *testing.T) {
	f := func(name string, volatile bool) *Node { return &Node{Name: name, Kind: KindField, Volatile: volatile} }
	peer := &Node{Name: "client", Kind: KindArray, Children: []*Node{f("name", false), f("servers", true), f("endpoint", true)}}
	cert := &Node{Name: "cert", Kind: KindArray, Children: []*Node{f("commonname", true), f("in_use", true), f("descr", false)}}
	for _, m := range []*Model{
		{Class: `OPNsense\Wireguard\Client`, Root: &Node{Children: []*Node{{Name: "clients", Kind: KindContainer, Children: []*Node{peer}}}}},
		{Class: `OPNsense\Trust\Cert`, Root: &Node{Children: []*Node{cert}}},
	} {
		reviewVolatile(m, nil)
	}
	for _, c := range []struct {
		n                       *Node
		volatile, stored, input bool
	}{
		{peer.Children[0], false, false, false}, {peer.Children[1], false, true, false}, {peer.Children[2], true, false, false},
		{cert.Children[0], true, false, true}, {cert.Children[1], true, false, false}, {cert.Children[2], false, false, false},
	} {
		if c.n.Volatile != c.volatile || (c.n.StoredIn != "") != c.stored || c.n.Input != c.input {
			t.Errorf("%s: volatile %v, stored in %q, input %v", c.n.Name, c.n.Volatile, c.n.StoredIn, c.n.Input)
		}
	}
}

// An input counts only in a release whose code uses it.
func TestInputUsedBy(t *testing.T) {
	for code, want := range map[string]bool{"": false, "if (!$this->ocsp_uri->isEmpty()) { $extns['x'] = 1; }": true} {
		uri := &Node{Name: "ocsp_uri", Kind: KindField, Volatile: true}
		m := &Model{Class: `OPNsense\Trust\Cert`, Root: &Node{Children: []*Node{{Name: "cert", Kind: KindArray, Children: []*Node{uri}}}}}
		reviewVolatile(m, &TypeIndex{code: map[string]string{`opnsense\trust\fieldtypes\certificatecontainerfield`: code}})
		if uri.Input != want {
			t.Errorf("code %q: input %v, want %v", code, uri.Input, want)
		}
	}
}
