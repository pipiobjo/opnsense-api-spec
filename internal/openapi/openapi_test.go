// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package openapi

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
	"github.com/pipiobjo/opnsense-api-spec/internal/verify"
)

// fixture app: one Demo module with settings + service controllers
func build(t *testing.T) (*ir.Release, M) {
	t.Helper()
	ms, _, err := model.LoadAll("testdata/app")
	if err != nil {
		t.Fatal(err)
	}
	cs, err := controller.LoadAll("testdata/app")
	if err != nil {
		t.Fatal(err)
	}
	rel := &ir.Release{Version: "0.0.1", Models: ms, Endpoints: ir.Build(ms, cs, nil)}
	doc, _ := Render(rel)
	// round-trip through JSON to work on plain maps
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var out M
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return rel, out
}

func dig(t *testing.T, v any, keys ...string) any {
	t.Helper()
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("not an object at %q", k)
		}
		v, ok = m[k]
		if !ok {
			t.Fatalf("missing key %q", k)
		}
	}
	return v
}

func endpoint(rel *ir.Release, path string) *ir.Endpoint {
	for _, e := range rel.Endpoints {
		if e.Path == path {
			return e
		}
	}
	return nil
}

func TestClassification(t *testing.T) {
	rel, _ := build(t)
	for path, want := range map[string]ir.Kind{
		"/api/demo/settings/get":        ir.KindModelGet,
		"/api/demo/settings/set":        ir.KindModelSet,
		"/api/demo/settings/searchHost": ir.KindItemSearch,
		"/api/demo/settings/addHost":    ir.KindItemAdd,
		"/api/demo/settings/delHost":    ir.KindItemDel,
		"/api/demo/settings/export":     ir.KindCustom,
		"/api/demo/settings/dyn":        ir.KindCustom,
		"/api/demo/service/reconfigure": ir.KindServiceAction,
		"/api/demo/service/status":      ir.KindServiceStatus,
		"/api/demo/accounts/get":        ir.KindItemGet, // getAction($uuid) wrapping getBase
		"/api/demo/accounts/update":     ir.KindItemSet,
		"/api/demo/accounts/set":        ir.KindModelSet, // inherited, untouched
	} {
		e := endpoint(rel, path)
		if e == nil {
			t.Errorf("%s missing", path)
			continue
		}
		if e.Kind != want {
			t.Errorf("%s: kind %s, want %s", path, e.Kind, want)
		}
	}
	if e := endpoint(rel, "/api/demo/settings/delHost"); e.ModelPath != "hosts.host" || !gap.Has(e.Gaps, gap.MultipleHelpers) {
		t.Errorf("delHost must pick the primary path and report the extra call: %+v", e)
	}
	if e := endpoint(rel, "/api/demo/settings/get"); len(e.Gaps) != 1 || e.Source != ir.SourceBase {
		t.Errorf("overridden get must stay typed but carry a gap: %+v", e)
	}
	if e := endpoint(rel, "/api/demo/settings/export"); len(e.Methods) != 1 || e.Methods[0] != "GET" {
		t.Errorf("export method from isGet(): %+v", e.Methods)
	}
	if e := endpoint(rel, "/api/demo/settings/addHost"); e.Apply != "/api/demo/service/reconfigure" {
		t.Errorf("apply endpoint: %q", e.Apply)
	}
}

func TestRenderWrappersAndSchemas(t *testing.T) {
	_, doc := build(t)
	paths := dig(t, doc, "paths").(map[string]any)

	set := dig(t, paths, "/api/demo/settings/set", "post", "requestBody", "content", "application/json", "schema", "properties")
	if _, ok := set.(map[string]any)["demo"]; !ok {
		t.Errorf("set must wrap with $internalModelName 'demo', got %v", set)
	}
	add := dig(t, paths, "/api/demo/settings/addHost", "post", "requestBody", "content", "application/json", "schema", "properties", "host", "$ref")
	if add != "#/components/schemas/Demo.Demo.hosts.host.Write" {
		t.Errorf("addHost body: %v", add)
	}
	if dig(t, paths, "/api/demo/settings/addHost", "post", "x-opnsense-apply") != "/api/demo/service/reconfigure" {
		t.Error("x-opnsense-apply missing")
	}
	for _, p := range []string{"/api/demo/settings/getHost", "/api/demo/settings/getHost/{uuid}"} {
		if _, ok := paths[p]; !ok {
			t.Errorf("path variant %s missing", p)
		}
	}
	search := paths["/api/demo/settings/searchHost"].(map[string]any)
	if _, ok := search["get"]; !ok {
		t.Error("search must allow GET")
	}
	if _, ok := search["post"]; !ok {
		t.Error("search must allow POST")
	}

	schemas := dig(t, doc, "components", "schemas").(map[string]any)
	w := schemas["Demo.Demo.hosts.host.Write"].(map[string]any)
	if req := w["required"].([]any); len(req) != 1 || req[0] != "hostname" {
		t.Errorf("required on add: %v", w["required"])
	}
	mode := dig(t, w, "properties", "mode").(map[string]any)
	if enum := mode["enum"].([]any); len(enum) != 3 || enum[0] != "" || enum[2] != "b-1" {
		t.Errorf("write enum incl. empty for optional: %v", enum)
	}
	r := dig(t, schemas, "Demo.Demo.hosts.host.Read", "properties", "mode", "allOf").([]any)
	if r[0].(map[string]any)["$ref"] != "#/components/schemas/SelectMap" {
		t.Errorf("list field read shape: %v", r)
	}
	// nested sections are named components
	if ref := dig(t, schemas, "Demo.Demo.Write", "properties", "general", "$ref"); ref != "#/components/schemas/Demo.Demo.general.Write" {
		t.Errorf("nested section must be a named component: %v", ref)
	}
	safe := dig(t, schemas, "Demo.Demo.general.Write", "properties", "safesearch").(map[string]any)
	// optional boolean: "" when never set
	if e := safe["enum"].([]any); len(e) != 3 || e[0] != "" || e[1] != "0" {
		t.Errorf("boolean enum: %v", e)
	}
	en := dig(t, schemas, "Demo.Demo.general.Write", "properties", "enabled").(map[string]any)
	if e := en["enum"].([]any); len(e) != 2 || e[0] != "0" {
		t.Errorf("required boolean enum: %v", e)
	}
	derivation := dig(t, paths, "/api/demo/settings/dyn", "get", "x-opnsense-derivation").(map[string]any)
	if derivation["source"] != "signature-only" || len(derivation["gaps"].([]any)) == 0 {
		t.Errorf("untyped action must be marked: %v", derivation)
	}
	for name, goName := range map[string]any{"agentPort": nil, "agent_port": "agent_port2"} {
		p := dig(t, schemas, "Demo.Demo.hosts.host.Write", "properties", name).(map[string]any)
		if p["x-go-name"] != goName || p["x-opnsense-name-collision"] == nil {
			t.Errorf("collision %s not marked: %v", name, p)
		}
	}
	if _, ok := dig(t, schemas, "Demo.Demo.hosts.host.Read").(map[string]any)["patternProperties"]; !ok {
		t.Error("display values must be described by patternProperties")
	}
	// entry list in a model read: named union members
	hosts := dig(t, schemas, "Demo.Demo.hosts.Read", "properties", "host", "oneOf").([]any)
	if hosts[0].(map[string]any)["$ref"] != "#/components/schemas/Demo.Demo.hosts.host.Entries" ||
		hosts[1].(map[string]any)["$ref"] != "#/components/schemas/EmptyList" {
		t.Errorf("entry list union members: %v", hosts)
	}
	// signature-only must stay untyped even when the kind is known
	dyn := dig(t, paths, "/api/demo/settings/dyn", "get", "responses", "200", "content", "application/json", "schema").(map[string]any)
	if len(dyn) != 0 {
		t.Errorf("signature-only response must be untyped: %v", dyn)
	}
	if dig(t, doc, "info", "license", "identifier") != "BSD-2-Clause" ||
		!strings.Contains(dig(t, doc, "x-opnsense-notice").(string), "Deciso B.V.") {
		t.Error("licence and OPNsense notice must travel with the document")
	}
	if dig(t, doc, "openapi") != "3.1.0" {
		t.Error("openapi version")
	}
}

func TestRenderFragmentUsesCommon(t *testing.T) {
	rel, _ := build(t)
	frag, _ := RenderFragment(rel, "os-demo", "0123456789abcdef", "../common/c1.openapi.json")
	b, _ := json.Marshal(frag)
	var doc M
	_ = json.Unmarshal(b, &doc)
	schemas := dig(t, doc, "components", "schemas").(map[string]any)
	if _, ok := schemas["MutationResult"]; ok {
		t.Error("shared schemas must not be defined in a fragment")
	}
	ref := dig(t, doc, "paths", "/api/demo/settings/set", "post", "responses", "200", "content", "application/json", "schema", "$ref")
	if ref != "../common/c1.openapi.json#/components/schemas/MutationResult" {
		t.Errorf("shared schema ref: %v", ref)
	}
	if dig(t, doc, "x-opnsense-fragment", "hash") != "0123456789abcdef" {
		t.Error("fragment identity missing")
	}
	common := RenderCommon("test")
	cs := common["components"].(M)["schemas"].(M)
	for _, n := range CommonSchemas {
		if _, ok := cs[n]; !ok {
			t.Errorf("common document lacks %s", n)
		}
	}
}

func TestRenderVerifiedSample(t *testing.T) {
	rel, _ := build(t)
	ver := &verify.Report{Instance: "0.0.1_1", Date: "2026-11-15T00:00:00Z", Results: []*verify.Result{
		{Path: "/api/demo/settings/addHost", Method: "POST", Check: "write-cycle", Status: "ok",
			Steps: []string{"add", "read-back", "del"}, Sample: map[string]any{"hostname": "ct1"}},
	}}
	doc, _ := RenderVerified(rel, ver)
	b, _ := json.Marshal(doc)
	var v map[string]any
	_ = json.Unmarshal(b, &v)
	ex := dig(t, v, "paths", "/api/demo/settings/addHost", "post", "requestBody", "content", "application/json", "examples", "accepted-by-test-instance", "value", "host", "hostname")
	if ex != "ct1" {
		t.Errorf("example: %v", ex)
	}
	checks := dig(t, v, "paths", "/api/demo/settings/addHost", "post", "x-opnsense-verified", "checks").([]any)
	if steps := checks[0].(map[string]any)["steps"].([]any); len(steps) != 3 {
		t.Errorf("steps: %v", steps)
	}
	// a skipped or failed cycle gives no example
	ver.Results[0].Status = "skipped"
	doc, _ = RenderVerified(rel, ver)
	b, _ = json.Marshal(doc)
	if strings.Contains(string(b), "accepted-by-test-instance") {
		t.Error("only accepted entries may become examples")
	}
}

// TestFilledFieldNotRequired: a field the firewall fills when it is left
// empty is not required when an entry is added, whatever the model says.
func TestFilledFieldNotRequired(t *testing.T) {
	rel, _ := build(t)
	for _, m := range rel.Models {
		if n := m.Find("hosts.host.hostname"); n != nil {
			n.EmptyFilled = true
		}
	}
	doc, _ := Render(rel)
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	w := dig(t, out, "components", "schemas", "Demo.Demo.hosts.host.Write").(map[string]any)
	if w["required"] != nil {
		t.Errorf("required on add: %v", w["required"])
	}
}

// TestSetWithoutUUIDAdds: where a set adds an entry when it is called
// without the uuid, that path is described as the add it is.
func TestSetWithoutUUIDAdds(t *testing.T) {
	rel, _ := build(t)
	for _, e := range rel.Endpoints {
		if e.Path == "/api/demo/settings/setHost" {
			e.Creates, e.Params = true, []controller.Param{{Name: "uuid", Optional: true}}
		}
	}
	doc, _ := Render(rel)
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{"/api/demo/settings/setHost": "Add an entry", "/api/demo/settings/setHost/{uuid}": "Update an entry"} {
		if s, _ := dig(t, out, "paths", path, "post", "summary").(string); !strings.HasPrefix(s, want) {
			t.Errorf("%s: %q", path, s)
		}
	}
}

// TestRowsSchema: a field that holds objects is a list in requests, every
// member required and none with a default; a read also allows the UUIDs the
// get of the whole model shows.
func TestRowsSchema(t *testing.T) {
	def := "deny"
	n := &model.Node{Name: "data", Kind: model.KindField, Type: "TextField", Shape: model.ShapeRows, Required: true,
		Rows: &model.Rows{Items: "acl_item", Fields: []*model.Node{
			{Name: "network", Kind: model.KindField, Type: "NetworkField", Shape: model.ShapeString, Required: true},
			{Name: "action", Kind: model.KindField, Type: "OptionField", BaseType: "BaseListField", Shape: model.ShapeSelect, Required: true,
				Default: &def, Options: []model.Option{{Value: "deny"}, {Value: "allow"}}}}}}
	maps := func(s M) map[string]any {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	w := maps(fieldSchema(n, "Write"))
	action := dig(t, w, "items", "properties", "action").(map[string]any)
	if w["type"] != "array" || w["minItems"] != float64(1) || len(dig(t, w, "items", "required").([]any)) != 2 ||
		action["type"] != "string" || len(action["enum"].([]any)) != 2 || action["default"] != nil {
		t.Errorf("write: %v", w)
	}
	r := maps(fieldSchema(n, "Read"))
	either, _ := r["oneOf"].([]any)
	if len(either) != 2 || either[0].(map[string]any)["type"] != "array" || either[1].(map[string]any)["type"] != "string" {
		t.Errorf("read: %v", r)
	}
}

// TestKeyedSchema: the body of a set whose path takes the key is the entry
// itself, without the key.
func TestKeyedSchema(t *testing.T) {
	m := &model.Model{Class: `OPNsense\Demo\Keyed`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "file", Kind: model.KindArray, Children: []*model.Node{
			{Name: "filename", Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString, Required: true},
			{Name: "enabled", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField", Shape: model.ShapeString, Required: true}}}}}}
	e := &ir.Endpoint{Path: "/api/demo/keyed/setFile", Module: "demo", Controller: "keyed", Action: "setFile", Methods: []string{"POST"},
		Params: []controller.Param{{Name: "filename"}}, Kind: ir.KindItemSet, Source: ir.SourceBaseCall, Model: m.Class, ModelPath: "file", Key: "filename"}
	doc, _ := Render(&ir.Release{Version: "0.0.1", Models: []*model.Model{m}, Endpoints: []*ir.Endpoint{e}})
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	op := dig(t, out, "paths", "/api/demo/keyed/setFile/{filename}", "post")
	props := dig(t, op, "requestBody", "content", "application/json", "schema", "properties").(map[string]any)
	if len(props) != 1 || props["enabled"] == nil || dig(t, op, "x-opnsense-key") != "filename" {
		t.Errorf("body %v", props)
	}
}

// TestMappedSchema: a list read or written as one object has its keys as
// additional properties: a value as the field takes it, or an entry.
func TestMappedSchema(t *testing.T) {
	m := &model.Model{Class: `OPNsense\Demo\Mapped`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "tag", Kind: model.KindArray, Children: []*model.Node{
			{Name: "name", Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString, Required: true},
			{Name: "on", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField", Shape: model.ShapeString, Required: true}}}}}}
	ep := func(action string, kind ir.Kind, method, field, wrapper string) *ir.Endpoint {
		return &ir.Endpoint{Path: "/api/demo/mapped/" + action, Module: "demo", Controller: "mapped", Action: action, Methods: []string{method},
			Kind: kind, Source: ir.SourceBaseCall, Model: m.Class, ModelPath: "tag", Key: "name", Map: true, MapField: field, Wrapper: wrapper}
	}
	one := ep("store", ir.KindItemSet, "POST", "", "preset")
	one.Map, one.Params = false, []controller.Param{{Name: "name"}}
	doc, _ := Render(&ir.Release{Version: "0.0.1", Models: []*model.Model{m}, Endpoints: []*ir.Endpoint{
		ep("getValues", ir.KindItemSearch, "GET", "on", "props"), ep("setValues", ir.KindItemSet, "POST", "on", "props"),
		ep("all", ir.KindItemSearch, "GET", "", ""), one}})
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	const body, answer = "requestBody", "responses"
	at := func(path, method string, more ...string) any {
		return dig(t, out, append([]string{"paths", "/api/demo/mapped/" + path, method}, more...)...)
	}
	if v := at("setValues", "post", body, "content", "application/json", "schema", "properties", "props", "additionalProperties").(map[string]any); v["enum"] == nil && v["$ref"] == nil {
		t.Errorf("a value is written as the field takes it: %v", v)
	}
	if v := at("getValues", "get", answer, "200", "content", "application/json", "schema", "properties", "props", "oneOf").([]any); len(v) != 2 {
		t.Errorf("values read: %v", v)
	}
	entry := at("all", "get", answer, "200", "content", "application/json", "schema", "oneOf").([]any)[0].(map[string]any)["additionalProperties"].(map[string]any)
	if entry["type"] != "object" {
		t.Errorf("entries read: %v", entry)
	}
	props := at("store/{name}", "post", body, "content", "application/json", "schema", "properties", "preset", "properties").(map[string]any)
	if len(props) != 1 || props["on"] == nil {
		t.Errorf("an entry is written under its wrapper, without the key: %v", props)
	}
}

// TestOwnBodySchema: an action that adds and updates takes the entry as the
// whole body, with the id and without what the firewall fills in; an add
// without a body has none, and its answer names the value shown once. The
// operation of an action that belongs to another controller is named after its
// path.
func TestOwnBodySchema(t *testing.T) {
	text := func(n string) *model.Node {
		return &model.Node{Name: n, Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString}
	}
	m := &model.Model{Class: `OPNsense\Demo\Own`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "tpl", Kind: model.KindArray, Children: []*model.Node{text("name"), text("file")}}}}}
	save := &ir.Endpoint{Path: "/api/demo/own/save", Module: "demo", Controller: "own", Action: "save", Methods: []string{"POST"}, Kind: ir.KindItemSet, Source: ir.SourceBaseCall,
		Model: m.Class, ModelPath: "tpl", Creates: true, IDField: "uuid", Needs: []string{"name"}, Replaces: "name", Computed: []string{"file"}, Answer: &controller.Answer{Key: "name", Error: "error"}}
	issue := &ir.Endpoint{Path: "/api/demo/other/addOne", Module: "demo", Controller: "own", Action: "add", Methods: []string{"POST"}, Kind: ir.KindItemAdd, Source: ir.SourceBaseCall,
		Model: m.Class, ModelPath: "tpl", Params: []controller.Param{{Name: "who"}}, Takes: []string{"name"}, Returns: []string{"file"}, Once: []string{"secret"},
		Answer: &controller.Answer{Key: "result", Saved: "ok", Failed: "failed"}}
	doc, _ := Render(&ir.Release{Version: "0.0.1", Models: []*model.Model{m}, Endpoints: []*ir.Endpoint{save, issue}})
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	body := dig(t, out, "paths", "/api/demo/own/save", "post", "requestBody", "content", "application/json", "schema").(map[string]any)
	if props := body["properties"].(map[string]any); len(props) != 2 || props["uuid"] == nil || props["name"] == nil {
		t.Errorf("body %v", props)
	}
	if p := dig(t, out, "paths", "/api/demo/own/save", "post", "responses", "200", "content", "application/json", "schema", "properties").(map[string]any); p["error"] == nil || len(dig(t, p, "error", "type").([]any)) != 2 {
		t.Errorf("answer %v", p)
	}
	op := dig(t, out, "paths", "/api/demo/other/addOne/{who}", "post").(map[string]any)
	if op["requestBody"] != nil || op["operationId"] != "demo_other_addOne_by_who" {
		t.Errorf("issued: %v %v", op["requestBody"], op["operationId"])
	}
	if p := dig(t, op, "responses", "200", "content", "application/json", "schema", "properties").(map[string]any); len(p) != 3 || dig(t, p, "secret", "format") != "password" {
		t.Errorf("issued answer %v", p)
	}
}

// TestStagedExtension: writes to a list whose writes wait for the apply
// carry x-opnsense-staged with the fields stored at once (unknown for an
// unreviewed form); its reads, other lists and other models do not.
func TestStagedExtension(t *testing.T) {
	const cls = `OPNsense\Interfaces\NetworkInterface`
	r := &renderer{models: map[string]*model.Model{
		cls:     {Class: cls, Staged: &model.Staged{Items: "interface", AddStores: []string{"descr", "if"}, SetStores: []string{"descr", "lock"}}},
		"Other": {Class: "Other", Staged: &model.Staged{Items: "x", Unreviewed: "Other::serializeToConfig 1"}},
	}}
	for _, c := range []struct {
		e    *ir.Endpoint
		want M
	}{
		{&ir.Endpoint{Kind: ir.KindItemAdd, Model: cls, ModelPath: "interface"}, M{"add_stores": []string{"descr", "if"}, "set_stores": []string{"descr", "lock"}}},
		{&ir.Endpoint{Kind: ir.KindItemDel, Model: cls, ModelPath: "interface"}, M{"add_stores": []string{"descr", "if"}, "set_stores": []string{"descr", "lock"}}},
		{&ir.Endpoint{Kind: ir.KindItemGet, Model: cls, ModelPath: "interface"}, nil},
		{&ir.Endpoint{Kind: ir.KindItemAdd, Model: cls, ModelPath: "other"}, nil},
		{&ir.Endpoint{Kind: ir.KindItemSet, Model: "Other", ModelPath: "x"}, M{"add_stores": []string{}, "set_stores": []string{}, "unknown": true}},
		{&ir.Endpoint{Kind: ir.KindItemAdd, Model: "Unknown", ModelPath: "x"}, nil},
	} {
		if got := r.staged(c.e); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %s: %v, want %v", c.e.Kind, c.e.ModelPath, got, c.want)
		}
	}
}
