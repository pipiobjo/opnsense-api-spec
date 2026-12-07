// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// unsavedModel is a firewall whose model refuses every settings write
// until something saved it once (os-tor: defaults that are no option
// count as changed while nothing is stored); adding an entry of the same
// model saves it.
type unsavedModel struct {
	mu      sync.Mutex
	saved   bool
	enabled string
	zones   map[string]string
}

func (f *unsavedModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(v any) { w.Header().Set("Content-Type", "application/json"); _ = json.NewEncoder(w).Encode(v) }
	var in map[string]map[string]any
	if r.Method == "POST" {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}
	p := r.URL.Path
	switch {
	case p == "/api/x/zones/get":
		reply(map[string]any{"zonesmodel": map[string]any{"general": map[string]any{"enabled": f.enabled}, "zones": map[string]any{"zone": map[string]any{}}}})
	case p == "/api/x/zones/set" && !f.saved:
		reply(map[string]any{"result": "failed", "validations": map[string]any{"zonesmodel.general.level": "Option [] not in list."}})
	case p == "/api/x/zones/set":
		if g, ok := in["zonesmodel"]["general"].(map[string]any); ok {
			if v, ok := g["enabled"].(string); ok {
				f.enabled = v
			}
		}
		reply(map[string]any{"result": "saved"})
	case p == "/api/x/zones/getZone":
		reply(map[string]any{"zone": map[string]any{"name": ""}})
	case p == "/api/x/zones/addZone":
		f.saved = true
		f.zones["z1"], _ = in["zone"]["name"].(string)
		reply(map[string]any{"result": "saved", "uuid": "z1"})
	case strings.HasPrefix(p, "/api/x/zones/getZone/"):
		reply(map[string]any{"zone": map[string]any{"name": f.zones[strings.TrimPrefix(p, "/api/x/zones/getZone/")]}})
	case strings.HasPrefix(p, "/api/x/zones/delZone/"):
		delete(f.zones, strings.TrimPrefix(p, "/api/x/zones/delZone/"))
		reply(map[string]any{"result": "deleted"})
	default:
		http.NotFound(w, r)
	}
}

// TestSettingsWrittenOnAFreshModel: the settings write test runs before
// the entry write cycles, so its verdict is the one a fresh firewall gives.
// A model that refuses settings until an entry saved it once is skipped
// ("not valid in its default state"), not passed because another check
// happened to save it first (os-tor on 2026-12-07: written in the
// contract test after its entry cycles, refused on a fresh VM).
func TestSettingsWrittenOnAFreshModel(t *testing.T) {
	f := &unsavedModel{enabled: "0", zones: map[string]string{}}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	c, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	const class = `Test\Zones`
	var eps []*ir.Endpoint
	ep := func(action, path, wrapper string, kind ir.Kind) {
		eps = append(eps, &ir.Endpoint{Path: "/api/x/zones/" + action, Module: "x", Controller: "zones", Action: action, Kind: kind,
			Source: ir.SourceBaseCall, Package: ir.CorePackage, Model: class, ModelPath: path, Wrapper: wrapper})
	}
	ep("get", "", "zonesmodel", ir.KindModelGet)
	ep("set", "", "zonesmodel", ir.KindModelSet)
	ep("getZone", "zones.zone", "zone", ir.KindItemGet)
	ep("addZone", "zones.zone", "zone", ir.KindItemAdd)
	ep("delZone", "zones.zone", "zone", ir.KindItemDel)
	m := &model.Model{Class: class, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "general", Kind: model.KindContainer, Children: []*model.Node{
			{Name: "enabled", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField"},
		}},
		{Name: "zones", Kind: model.KindContainer, Children: []*model.Node{{Name: "zone", Kind: model.KindArray, Children: []*model.Node{
			{Name: "name", Kind: model.KindField, Type: "TextField", BaseType: "TextField"},
		}}}},
	}}}
	rep := Run(c, &ir.Release{Version: "26.7.10", Endpoints: eps, Models: []*model.Model{m}}, map[string]bool{ir.CorePackage: true}, true)
	var settings, entries *Result
	for _, r := range rep.Results {
		if r.Check == CheckWriteCycle && r.Path == "/api/x/zones/set" {
			settings = r
		}
		if r.Check == CheckWriteCycle && r.Path == "/api/x/zones/addZone" {
			entries = r
		}
	}
	if entries == nil || entries.Status != StatusOK {
		t.Fatalf("the entry cycle must pass (it saves the model): %+v", entries)
	}
	if settings == nil || settings.Status != StatusSkipped || !strings.Contains(strings.Join(settings.Findings, " "), "not valid in its default state") {
		t.Errorf("settings: %+v; want skipped on the fresh model", settings)
	}
}
