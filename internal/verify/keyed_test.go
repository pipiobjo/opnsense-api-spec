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

// keyedInstance behaves like the rulesets of the intrusion detection: two
// entries the firewall knows by name, the object is the whole body.
type keyedInstance struct {
	on       map[string]string
	wrapped  bool // the set only reads an object under a key
	takesAny bool // a set of an unknown key answers saved
	noKey    bool // rows without the key
	other    bool // a get answers with another entry
	more     bool // a get shows a key the data does not name
	without  bool // a get lacks the field
	sent     []map[string]any
}

func (f *keyedInstance) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	op, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/ids/settings/"), "/")
	row := func(k string) map[string]any {
		o := map[string]any{"name": k, "on": f.on[k], "about": "x"}
		if f.more {
			o["more"] = "x"
		}
		if f.without {
			delete(o, "on")
		}
		return o
	}
	switch op {
	case "list":
		rows := []any{row("a b.rules"), row("b c.rules")}
		if f.noKey {
			rows = []any{map[string]any{"on": "0"}}
		}
		reply(map[string]any{"rows": rows, "total": len(rows), "rowCount": len(rows), "current": 1})
	case "get":
		if _, ok := f.on[key]; !ok {
			reply([]any{})
			return
		}
		if f.other {
			key = "b c.rules"
		}
		reply(row(key))
	case "set":
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.sent = append(f.sent, in)
		if _, ok := f.on[key]; !ok {
			reply(map[string]any{"result": map[bool]string{true: "saved", false: "failed"}[f.takesAny]})
			return
		}
		if v, sent := in["on"].(string); sent && !f.wrapped {
			if v != "0" && v != "1" {
				reply(map[string]any{"result": "failed", "validations": map[string]any{"on": "no boolean"}})
				return
			}
			f.on[key] = v
		}
		reply(map[string]any{"result": "saved"})
	default:
		http.NotFound(w, r)
	}
}

func keyedRun(t *testing.T, f *keyedInstance) map[Check]*Result {
	t.Helper()
	f.on = map[string]string{"a b.rules": "0", "b c.rules": "0"}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	c, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	ep := func(action string, kind ir.Kind) *ir.Endpoint {
		return &ir.Endpoint{Path: "/api/ids/settings/" + action, Package: "p", Module: "ids", Controller: "settings", Kind: kind, Model: "IDS",
			ModelPath: "files.file", Key: "name", Methods: []string{"GET"}, Gaps: []gap.Gap{gap.New(gap.CustomLogic, "own code")}}
	}
	get := ep("get", ir.KindItemGet)
	get.Params, get.Adds = []controller.Param{{Name: "id"}}, []string{"about"}
	rel := &ir.Release{Endpoints: []*ir.Endpoint{get, ep("set", ir.KindItemSet), ep("list", ir.KindItemSearch)}}
	mdl := &model.Model{Class: "IDS", Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{{Name: "files", Kind: model.KindContainer,
		Children: []*model.Node{{Name: "file", Kind: model.KindArray, Children: []*model.Node{
			{Name: "name", Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString, Required: true},
			{Name: "on", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField", Shape: model.ShapeString, Required: true}}}}}}}}
	out := map[Check]*Result{}
	for _, r := range keyedCycles(c, rel, map[string]*model.Model{"IDS": mdl}, map[string]bool{"p": true}) {
		out[r.Check] = r
	}
	return out
}

// TestKeyedCycle: an entry with a fixed key is changed, read back and
// restored at its key, and the key itself is never sent.
func TestKeyedCycle(t *testing.T) {
	f := &keyedInstance{}
	rs := keyedRun(t, f)
	for _, c := range []Check{CheckShape, CheckWriteCycle, CheckFieldProbe} {
		if rs[c] == nil || rs[c].Status != StatusOK {
			t.Fatalf("%s: %+v", c, rs[c])
		}
	}
	if w := rs[CheckWriteCycle]; w.Path != "/api/ids/settings/set" || !slices.Equal(w.Steps, []string{"set", "read-back", "restore", "read-back-restore"}) || w.Sample["on"] != "1" {
		t.Errorf("cycle %+v", w)
	}
	if f.on["a b.rules"] != "0" || f.on["b c.rules"] != "0" {
		t.Errorf("not restored: %v", f.on)
	}
	for _, in := range f.sent {
		if _, sent := in["name"]; sent {
			t.Errorf("the key was sent: %v", in)
		}
	}
	for name, c := range map[string]struct {
		f     *keyedInstance
		check Check
		want  Status
	}{
		"a set that ignores the object":         {&keyedInstance{wrapped: true}, CheckWriteCycle, StatusMismatch},
		"a set that takes an unknown key":       {&keyedInstance{takesAny: true}, CheckWriteCycle, StatusMismatch},
		"search rows without the key":           {&keyedInstance{noKey: true}, CheckShape, StatusMismatch},
		"a get that answers with another entry": {&keyedInstance{other: true}, CheckShape, StatusMismatch},
		"a get without a field":                 {&keyedInstance{without: true}, CheckShape, StatusMismatch},
		"a get with a key more":                 {&keyedInstance{more: true}, CheckShape, StatusKnownGap},
	} {
		if r := keyedRun(t, c.f)[c.check]; r == nil || r.Status != c.want {
			t.Errorf("%s: %+v, want %s", name, r, c.want)
		}
	}
}
