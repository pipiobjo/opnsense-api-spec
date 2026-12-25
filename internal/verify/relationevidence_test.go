// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// Claim: a relation described from a code form nobody reviewed is evidence
// for the form when every entry of its list that its filters let through is
// offered as Prefix + Key + Suffix, and against it when one is not; no
// evidence where the rows do not tell the key or a filter, nor for a
// reviewed relation.
func TestRelationEvidence(t *testing.T) {
	rows := []map[string]any{
		{"uuid": "u1", "name": "gw1", "ipprotocol": "inet"},
		{"uuid": "u2", "name": "gw2", "ipprotocol": "inet6"},
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		json.NewEncoder(rw).Encode(map[string]any{"rows": rows})
	}))
	defer srv.Close()
	cl, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	cl.HTTP = srv.Client()
	const src, items = "OPNsense.Routing.Gateways", "gateway_item"
	w := &writer{c: cl, byList: map[string]*family{listKey(src, items): {search: &ir.Endpoint{Path: "/api/routing/settings/searchGateway", Methods: []string{"GET"}}}}}
	inet := []model.Filter{{Field: "ipprotocol", PHP: "/^inet$/", Pattern: "^inet$"}}
	for _, c := range []struct {
		name    string
		rel     model.Relation
		offered []string
		want    Outcome // "": no probe
		value   string
	}{
		{"offered by name", model.Relation{Source: src, Items: items, Key: "name", Filters: inet, Unreviewed: "F 1"}, []string{"gw1", "WAN"}, OutcomeAgreed, "gw1"},
		{"by name, not offered", model.Relation{Source: src, Items: items, Key: "name", Filters: inet, Unreviewed: "F 1"}, []string{"WAN"}, OutcomeRefutes, "gw1"},
		{"by id with a prefix", model.Relation{Source: src, Items: items, Prefix: "g:", Unreviewed: "F 1"}, []string{"g:u1", "g:u2"}, OutcomeAgreed, "g:u1"},
		{"by id, one missing", model.Relation{Source: src, Items: items, Unreviewed: "F 1"}, []string{"u1"}, OutcomeRefutes, "u2"},
		{"the rows do not show the key", model.Relation{Source: src, Items: items, Key: "refid", Unreviewed: "F 1"}, []string{"gw1"}, "", ""},
		{"a filter Go cannot match", model.Relation{Source: src, Items: items, Key: "name", Filters: []model.Filter{{Field: "ipprotocol", PHP: "/^(?!x)/"}}, Unreviewed: "F 1"}, nil, "", ""},
		{"reviewed", model.Relation{Source: src, Items: items, Key: "name"}, nil, "", ""},
		{"a list of the configuration", model.Relation{Config: "crl", Key: "refid", Unreviewed: "F 1"}, nil, "", ""},
	} {
		ps := w.relationEvidence("gateway", &model.Node{Name: "gateway", Relations: []model.Relation{c.rel}}, c.offered)
		switch {
		case c.want == "" && len(ps) != 0:
			t.Errorf("%s: no evidence wanted, got %+v", c.name, ps)
		case c.want != "" && (len(ps) != 1 || ps[0].Outcome != c.want || ps[0].Value != c.value || ps[0].Claim != ClaimRelation ||
			len(ps[0].Forms) != 1 || ps[0].Forms[0] != "F 1"):
			t.Errorf("%s: %+v, want %s %q", c.name, ps, c.want, c.value)
		}
	}
	// the evidence reaches the form (ADR 0018)
	ps := w.relationEvidence("gateway", &model.Node{Relations: []model.Relation{{Source: src, Items: items, Key: "name", Filters: inet, Unreviewed: "F 1"}}}, []string{"gw1"})
	if ev := Forms(nil, []*Result{{Path: "/api/x/set", Probes: ps}}); !ev["F 1"].Confirmed() {
		t.Errorf("agreed relation evidence does not confirm the form: %+v", ev["F 1"])
	}
}

// Claim: the relation evidence relate gathered is part of the field probes'
// result, where Forms reads it.
func TestRelationEvidenceInResult(t *testing.T) {
	p := Probe{Field: "g", Value: "gw1", Claim: ClaimRelation, Accept: true, Outcome: OutcomeAgreed, Forms: []string{"F 1"}}
	tg := target{read: func() (map[string]any, error) { return map[string]any{}, nil },
		write: func(map[string]string) answer { return answer{saved: true} }, related: []Probe{p}}
	r := probeResult(&ir.Endpoint{Path: "/api/x/set"}, tg, &model.Node{Kind: model.KindContainer})
	if len(r.Probes) != 1 || r.Probes[0].Claim != ClaimRelation {
		t.Errorf("probes: %+v", r.Probes)
	}
}
