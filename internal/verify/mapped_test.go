// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// mappedInstance behaves like the properties of the rulesets (values) and
// the export presets of the OpenVPN servers (entries).
type mappedInstance struct {
	values  bool
	stored  map[string]map[string]string
	fault   string
	sent    []map[string]any
	refused int
}

func (f *mappedInstance) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	op, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/demo/export/"), "/")
	var in map[string]map[string]any
	if op == "set" {
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.sent = append(f.sent, map[string]any{"key": key, "body": in})
	}
	bad := func(name, v string) bool { return name == "on" && v != "0" && v != "1" || strings.Contains(v, "|") }
	switch {
	case op == "list" && f.values:
		out := map[string]any{}
		for k, e := range f.stored {
			out[k] = e["text"]
			if f.fault == "number" {
				out[k] = 1
			}
		}
		reply(map[string]any{"props": out})
	case op == "list":
		out := map[string]any{}
		for k, e := range f.stored {
			o := map[string]any{"id": k, "about": "x", "on": nil, "text": nil}
			if e["on"] == "1" {
				o["on"] = "1"
			}
			if e["text"] != "" {
				o["text"] = e["text"]
			} else if f.fault == "elsewhere" {
				o["text"] = "from the server"
			}
			if f.fault == "more" {
				o["more"] = "x"
			}
			out[k] = o
		}
		if f.fault == "list" {
			reply([]any{out})
			return
		}
		reply(out)
	case op == "set" && f.values:
		for k, v := range in["props"] {
			s, _ := v.(string)
			if bad("text", s) {
				f.refused++
				reply(map[string]any{"result": "failed", "validations": map[string]any{"tags.tag.0000-1.text": "no"}})
				return
			}
			if f.fault == "ignores" {
				continue
			}
			if f.stored[k] != nil {
				f.stored[k]["text"] = s
			} else if f.fault == "any key" {
				f.stored[k] = map[string]string{"text": s}
			}
		}
		reply(map[string]any{"result": "saved"})
	case op == "set":
		for k, v := range in["preset"] {
			s, _ := v.(string)
			if bad(k, s) {
				f.refused++
				reply(map[string]any{"result": "failed", "validations": map[string]any{"preset." + k: "no"}})
				return
			}
			if f.fault != "ignores" && f.stored[key] != nil {
				f.stored[key][k] = s
			}
		}
		reply(map[string]any{"result": "ok"})
	default:
		http.NotFound(w, r)
	}
}

func mappedRun(t *testing.T, f *mappedInstance) map[Check]*Result {
	t.Helper()
	f.stored = map[string]map[string]string{"a.b/c": {"on": "0", "text": ""}, "d": {"on": "0", "text": ""}}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	c, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	ep := func(action string, kind ir.Kind) *ir.Endpoint {
		return &ir.Endpoint{Path: "/api/demo/export/" + action, Package: "p", Module: "demo", Controller: "export", Kind: kind, Model: "M",
			ModelPath: "tags.tag", Key: "id", Methods: []string{"GET"}}
	}
	list, set := ep("list", ir.KindItemSearch), ep("set", ir.KindItemSet)
	list.Map = true
	if f.values {
		list.Wrapper, list.MapField = "props", "text"
		set.Wrapper, set.MapField, set.Map = "props", "text", true
	} else {
		list.Adds = []string{"about"}
		list.Gaps = []gap.Gap{gap.New(gap.EmptyNotShown, "x")}
		set.Wrapper, set.Answer = "preset", &controller.Answer{Key: "result", Saved: "ok", Failed: "failed"}
	}
	entry := &model.Node{Name: "tag", Kind: model.KindArray, Children: []*model.Node{
		{Name: "id", Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString, Required: true},
		{Name: "on", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField", Shape: model.ShapeString, Required: true},
		{Name: "text", Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString}}}
	mdl := &model.Model{Class: "M", Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{{Name: "tags", Kind: model.KindContainer, Children: []*model.Node{entry}}}}}
	out := map[Check]*Result{CheckShape: checkMapped(c, list, entry)}
	for _, r := range writeCycles(c, &ir.Release{Endpoints: []*ir.Endpoint{list, set}}, map[string]*model.Model{"M": mdl}, map[string]bool{"p": true}) {
		out[r.Check] = r
	}
	return out
}

// TestMappedCycle: an entry of a list read as one object is changed, read
// back and restored at its key; what the firewall does not show as stored
// is no difference, anything else is.
func TestMappedCycle(t *testing.T) {
	for _, values := range []bool{true, false} {
		f := &mappedInstance{values: values}
		rs := mappedRun(t, f)
		for _, c := range []Check{CheckShape, CheckWriteCycle, CheckFieldProbe} {
			if rs[c] == nil || rs[c].Status != StatusOK {
				t.Fatalf("values=%v %s: %+v", values, c, rs[c])
			}
		}
		if w := rs[CheckWriteCycle]; !slices.Equal(w.Steps, []string{"set", "read-back", "restore", "read-back-restore"}) || len(w.Sample) != 1 {
			t.Errorf("values=%v: %+v", values, w)
		}
		if e := f.stored["a.b/c"]; e["on"] != "0" || e["text"] != "" {
			t.Errorf("values=%v: not restored: %v", values, f.stored)
		}
		for _, in := range f.sent {
			b, _ := json.Marshal(in["body"])
			if strings.Contains(string(b), `"id"`) || values && in["key"] != "" || !values && in["key"] != "a.b/c" {
				t.Errorf("values=%v: sent %v", values, in)
			}
		}
	}
	for name, c := range map[string]struct {
		values bool
		fault  string
		check  Check
		want   Status
	}{
		"a set of values that stores nothing":   {true, "ignores", CheckWriteCycle, StatusMismatch},
		"a set of an entry that stores nothing": {false, "ignores", CheckWriteCycle, StatusMismatch},
		"a key the firewall does not give":      {true, "any key", CheckWriteCycle, StatusMismatch},
		"a value that is no text":               {true, "number", CheckShape, StatusMismatch},
		"a list instead of an object":           {false, "list", CheckShape, StatusMismatch},
		"a key the data does not name":          {false, "more", CheckShape, StatusMismatch},
		"an empty value read from elsewhere":    {false, "elsewhere", CheckWriteCycle, StatusOK},
	} {
		if r := mappedRun(t, &mappedInstance{values: c.values, fault: c.fault})[c.check]; r == nil || r.Status != c.want {
			t.Errorf("%s: %+v, want %s", name, r, c.want)
		}
	}
}
