// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// rowsInstance behaves like os-nginx's SNI map: one entry "map" whose "data"
// is a list of {name, target}; target names an entry of the list "targets".
type rowsInstance struct {
	data      []map[string]string // nil: no entry
	left      bool                // replaced rows stay and hold their target
	leftFree  bool                // replaced rows stay and hold nothing (os-nginx's IP ACL)
	held      bool                // a target is held by a row that stayed
	elsewhere bool                // the target is held by something else
	sorted    bool                // rows are stored sorted by name
	lenient   bool                // a row without a name is taken
	drops     bool                // the get leaves out target
	targets   int
	descr     string
	items     int  // objects stored, as the model's get shows them
	noGet     bool // the model has no get of its own
}

func (f *rowsInstance) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(code int, v any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	var in map[string]map[string]any
	_ = json.NewDecoder(r.Body).Decode(&in)
	op := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/x/settings/"), "/")[0]
	switch op {
	case "get":
		if f.noGet {
			http.NotFound(w, r)
			return
		}
		items := map[string]any{}
		for i := range f.items {
			items[fmt.Sprint("i", i)] = map[string]any{}
		}
		reply(200, map[string]any{"x": map[string]any{"map_item": items}})
	case "getTarget":
		reply(200, map[string]any{"target": map[string]any{"description": ""}})
	case "addTarget":
		f.targets++
		reply(200, map[string]any{"result": "saved", "uuid": "t1"})
	case "delTarget":
		if f.held || f.elsewhere {
			where := "X.map_item.r1"
			if f.elsewhere {
				where = "X.other.r1"
			}
			reply(500, map[string]any{"errorMessage": "X - {" + where + "}", "errorTitle": "in use by:"})
			return
		}
		f.targets--
		reply(200, map[string]any{"result": "deleted"})
	case "getMap":
		rows := []any{}
		for _, m := range f.data {
			row := map[string]any{"name": m["name"], "target": m["target"]}
			if f.drops {
				delete(row, "target")
			}
			rows = append(rows, row)
		}
		reply(200, map[string]any{"map": map[string]any{"description": f.descr, "data": rows}})
	case "addMap", "setMap":
		if d, ok := in["map"]["description"].(string); ok {
			f.descr = d
		}
		v, sent := in["map"]["data"]
		if !sent && op == "setMap" {
			reply(200, map[string]any{"result": "saved"})
			return
		}
		list, isList := v.([]any)
		if !isList {
			reply(400, map[string]any{"message": "data is no list"})
			return
		}
		if len(list) == 0 {
			reply(200, map[string]any{"result": "failed", "validations": map[string]any{"map.data": "A value is required."}})
			return
		}
		var rows []map[string]string
		for _, o := range list {
			name, _ := asMap(o)["name"].(string)
			target, _ := asMap(o)["target"].(string)
			if name == "" && !f.lenient || target != "t1" {
				reply(500, map[string]any{"errorMessage": "Unexpected error, check log for details"})
				return
			}
			rows = append(rows, map[string]string{"name": name, "target": target})
		}
		if f.sorted {
			slices.SortFunc(rows, func(a, b map[string]string) int { return strings.Compare(a["name"], b["name"]) })
		}
		f.held = f.held || f.left && op == "setMap"
		if f.items += len(rows); op == "setMap" && !f.left && !f.leftFree {
			f.items -= len(f.data)
		}
		f.data = rows
		reply(200, map[string]any{"result": "saved", "uuid": "m1"})
	case "delMap":
		f.items -= len(f.data)
		f.data = nil
		reply(200, map[string]any{"result": "deleted"})
	default:
		http.NotFound(w, r)
	}
}

func mapEntry() *model.Node {
	return &model.Node{Kind: model.KindArray, Children: []*model.Node{
		{Name: "data", Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeRows, Required: true,
			Rows: &model.Rows{Items: "map_item", Fields: []*model.Node{
				{Name: "name", Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString, Required: true},
				{Name: "target", Kind: model.KindField, Type: "ModelRelationField", BaseType: "BaseListField", Shape: model.ShapeSelect, Required: true,
					Relations: []model.Relation{{Source: "X", Items: "target"}}}}}},
		{Name: "description", Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString},
	}}
}

func rowsCycle(t *testing.T, f *rowsInstance, setGaps ...gap.Gap) (cycle, probe *Result) {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	c, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	fam := func(name, key string, entry *model.Node) *family {
		ep := func(op string, kind ir.Kind) *ir.Endpoint {
			return &ir.Endpoint{Path: "/api/x/settings/" + op + name, Module: "x", Controller: "settings", Model: "X", Kind: kind, Wrapper: key, ModelPath: key}
		}
		return &family{get: ep("get", ir.KindItemGet), add: ep("add", ir.KindItemAdd), set: ep("set", ir.KindItemSet), del: ep("del", ir.KindItemDel), entry: entry}
	}
	m := fam("Map", "map", mapEntry())
	m.set.Gaps = setGaps
	w := &writer{c: c, byList: map[string]*family{listKey("X", "target"): fam("Target", "target", &model.Node{Kind: model.KindArray})}}
	w.modelGets = map[string]*ir.Endpoint{"X": {Path: "/api/x/settings/get", Kind: ir.KindModelGet, Model: "X", Wrapper: "x"}}
	cycle = w.cycle(m)
	if len(w.probes) != 1 {
		t.Fatalf("%d probe results", len(w.probes))
	}
	return cycle, w.probes[0]
}

// TestRowsCycle: a field that holds objects is written as a list, with an
// entry for a member that refers to another list, read back in order, and
// every claim about a member is tried in an otherwise valid object.
func TestRowsCycle(t *testing.T) {
	f := &rowsInstance{}
	r, p := rowsCycle(t, f)
	if r.Status != StatusOK || p.Status != StatusOK || f.targets != 0 {
		t.Fatalf("cycle %s %v, probes %s %v, %d targets left", r.Status, r.Findings, p.Status, p.Findings, f.targets)
	}
	if !slices.Contains(r.Steps, "read-back") || !slices.Contains(r.Generated, "data") {
		t.Errorf("steps %v, generated %v", r.Steps, r.Generated)
	}
	if !strings.Contains(strings.Join(r.Notes, "\n"), "a set of data replaced its objects; none of map_item left stored") || f.items != 0 {
		t.Errorf("notes %v, %d objects left: want a set that replaces the objects, nothing left", r.Notes, f.items)
	}
	rows, _ := r.Sample["data"].([]map[string]string)
	if len(rows) != 2 || rows[0]["name"] <= rows[1]["name"] || rows[0]["target"] != "t1" {
		t.Errorf("sample %v: want two objects in falling order", r.Sample)
	}
	got := map[string]bool{}
	for _, x := range p.Probes {
		if x.Field == "data" {
			field, _ := x.Subject()
			got[fmt.Sprintf("%s %s %v %s", field, x.Claim, x.Accept, x.Outcome)] = true
		}
	}
	for _, want := range []string{"data required false agreed", "data order true agreed", "data member false agreed",
		"data[].name required false agreed", "data[].name plain true agreed", "data[].target required false agreed"} {
		if !got[want] {
			t.Errorf("no probe %q in %v", want, got)
		}
	}
	if !slices.Contains(ConfirmedFields(p.Probes), "data") {
		t.Error("data is not confirmed")
	}
}

// Each fault of the firewall, or of the data, is seen.
func TestRowsFaults(t *testing.T) {
	if r, p := rowsCycle(t, &rowsInstance{sorted: true}); r.Status != StatusMismatch || p.Status == StatusOK && len(p.Findings) == 0 {
		t.Errorf("rows stored in another order: cycle %s, probes %s", r.Status, p.Status)
	}
	if r, _ := rowsCycle(t, &rowsInstance{drops: true}); r.Status != StatusMismatch {
		t.Errorf("a member missing on read: %s", r.Status)
	}
	if _, p := rowsCycle(t, &rowsInstance{lenient: true}); p.Status != StatusMismatch {
		t.Errorf("an object without a member taken: %s", p.Status)
	}
	// rows a set replaced stay and hold the entry they refer to: expected
	// only where the data says so, and only for those rows
	// (without a get of the model, so that only the refused cleanup tells)
	says := gap.New(gap.RowsLeft, "x")
	if r, _ := rowsCycle(t, &rowsInstance{left: true}, says); r.Status != StatusOK || !strings.Contains(strings.Join(r.Notes, "\n"), "left over, as rows-left says") {
		t.Errorf("rows left, as the data says: %s %v %v", r.Status, r.Findings, r.Notes)
	}
	if r, _ := rowsCycle(t, &rowsInstance{left: true, noGet: true}); r.Status != StatusMismatch {
		t.Errorf("rows left, and the data does not say so: %s", r.Status)
	}
	if r, _ := rowsCycle(t, &rowsInstance{elsewhere: true, noGet: true}, says); r.Status != StatusMismatch {
		t.Errorf("a target held by another list: %s", r.Status)
	}
}

// The read checks compare the list of objects with the data.
func TestRowsShape(t *testing.T) {
	n := &model.Node{Kind: model.KindContainer, Children: mapEntry().Children[:1]}
	for val, want := range map[string]string{
		`[]`:                          "",
		`[{"name":"a","target":"b"}]`: "",
		`"u1,u2"`:                     "expected list of objects, got string",
		`["u1"]`:                      "expected object, got string",
		`[{"name":"a"}]`:              "[0].target: missing in response",
		`[{"name":"a","target":{"b":{"value":"B","selected":1}}}]`: "[0].target: expected string",
		`[{"name":"a","target":"b","more":"c"}]`:                   "[0].more: not in model",
	} {
		var v any
		if err := json.Unmarshal([]byte(`{"data":`+val+`}`), &v); err != nil {
			t.Fatal(err)
		}
		var ds []shapeDiff
		compareNode(n, v, "map", false, &ds)
		f, _ := messages(ds)
		if got := strings.Join(f, "; "); want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", val, got, want)
		}
	}
	var ds []shapeDiff
	compareNode(n, map[string]any{"data": []any{map[string]any{"name": "a", "target": "b"}}}, "map", true, &ds)
	if len(ds) != 1 || ds[0].kind != diffValue {
		t.Errorf("a new entry with an object: %v", ds)
	}
}

// TestRowsLeftCounted: the stored objects are counted before and after a set
// of the list. Replaced objects that stay are seen also where they hold no
// other entry (os-nginx's IP ACL), and the gap rows-left is held against the
// count in both directions.
func TestRowsLeftCounted(t *testing.T) {
	says := gap.New(gap.RowsLeft, "x")
	notes := func(r *Result) string { return strings.Join(r.Notes, "\n") }
	if r, _ := rowsCycle(t, &rowsInstance{leftFree: true}, says); r.Status != StatusOK ||
		!strings.Contains(notes(r), "rows-left confirmed: a set of data left 2 replaced objects of map_item stored") {
		t.Errorf("left, as the data says: %s %v %v %v", r.Status, r.Steps, r.Findings, r.Notes)
	}
	if r, _ := rowsCycle(t, &rowsInstance{leftFree: true}); r.Status != StatusMismatch ||
		!strings.Contains(strings.Join(r.Findings, "\n"), "a set of data leaves 2 replaced objects of map_item stored; the data does not say rows-left") {
		t.Errorf("left, and the data does not say so: %s %v", r.Status, r.Findings)
	}
	if r, _ := rowsCycle(t, &rowsInstance{}, says); r.Status != StatusMismatch ||
		!strings.Contains(strings.Join(r.Findings, "\n"), "the data says rows-left, but a set of data left no object of map_item stored") {
		t.Errorf("the data says rows-left, nothing left: %s %v", r.Status, r.Findings)
	}
	if r, _ := rowsCycle(t, &rowsInstance{left: true, noGet: true}, says); r.Status != StatusOK ||
		!strings.Contains(notes(r), "not counted for data: the model's get does not show map_item") || strings.Contains(notes(r), "confirmed") {
		t.Errorf("no model get: %s %v %v", r.Status, r.Findings, r.Notes)
	}
}
