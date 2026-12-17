// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
)

// A list with a fixed key gives a field something to name once one of its
// entries is on; afterwards it is as it was.
func TestSwitchedOn(t *testing.T) {
	on := map[string]string{"a b.rules": "1", "c.rules": "0", "d.rules": "0"}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if key, ok := strings.CutPrefix(r.URL.Path, "/api/ids/settings/setRuleset/"); ok {
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			on[key] = in["enabled"]
			_ = json.NewEncoder(w).Encode(map[string]any{"result": "saved"})
			return
		}
		var rows []any
		for _, k := range []string{"a b.rules", "c.rules", "d.rules"} {
			rows = append(rows, map[string]any{"filename": k, "enabled": on[k]})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"rows": rows, "total": 3, "rowCount": 3, "current": 1})
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	const ids = `OPNsense\IDS\IDS`
	rel := &ir.Release{Endpoints: []*ir.Endpoint{
		{Path: "/api/ids/settings/listRulesets", Kind: ir.KindItemSearch, Methods: []string{"GET"}, Model: ids, ModelPath: "files.file", Key: "filename"},
		{Path: "/api/ids/settings/setRuleset", Kind: ir.KindItemSet, Methods: []string{"POST"}, Model: ids, ModelPath: "files.file", Key: "filename"},
		{Path: "/api/ids/settings/setPolicy", Kind: ir.KindItemSet, Model: ids, ModelPath: "policies.policy"},
	}}
	lists := madeOtherwise(rel)
	if len(lists) != 1 {
		t.Fatalf("%d lists, want the one with a key", len(lists))
	}
	w := &writer{c: c}
	first := w.switchedOn(lists[listKey(ids, "files.file")])
	second := w.switchedOn(lists[listKey(ids, "files.file")])
	if first == nil || second == nil || on["c.rules"] != "1" || on["d.rules"] != "1" {
		t.Fatalf("not switched on: %v", on)
	}
	if w.switchedOn(lists[listKey(ids, "files.file")]) != nil {
		t.Error("nothing was left to switch on")
	}
	if fs := append(second(), first()...); len(fs) != 0 || on["a b.rules"] != "1" || on["c.rules"] != "0" || on["d.rules"] != "0" {
		t.Errorf("afterwards %v, %v", on, fs)
	}
}
