// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// ownInstance behaves like the templates of the captive portal
// (/api/demo/tpl) and the API keys of users (/api/demo/key).
type ownInstance struct {
	fault string
	rows  map[string]map[string]string
	n     int
}

func (f *ownInstance) add(row map[string]string) string {
	f.n++
	id := fmt.Sprintf("id-%d", f.n)
	f.rows[id] = row
	return id
}

func (f *ownInstance) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	op, arg, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/demo/"), "/")
	in := map[string]any{}
	_ = json.NewDecoder(r.Body).Decode(&in)
	str := func(k string) string { s, _ := in[k].(string); return s }
	row := f.rows[arg]
	switch op {
	case "search":
		var rows []any
		for id, e := range f.rows {
			o := map[string]any{"uuid": id}
			for k, v := range e {
				o[k] = v
			}
			rows = append(rows, o)
		}
		reply(map[string]any{"rows": rows})
	case "del":
		delete(f.rows, arg)
		reply(map[string]any{"result": "deleted"})
	case "save":
		name, content := str("name"), str("content")
		if in["name"] == nil {
			if f.fault == "needs nothing" {
				reply(map[string]any{"name": ""})
				return
			}
			reply(nil)
			return
		}
		var e map[string]string
		if id := str("uuid"); id != "" {
			if e = f.rows[id]; e == nil && f.fault != "unknown id" {
				reply(map[string]any{"error": "node not found"})
				return
			}
		} else if f.fault != "adds twice" {
			for _, o := range f.rows {
				if o["name"] == name {
					e = o
				}
			}
		}
		if !regexp.MustCompile(`^\w+$`).MatchString(name) {
			reply(map[string]any{"name": name, "error": "name not valid"})
			return
		}
		if content != "" && !strings.HasPrefix(content, "ZIP") && f.fault != "any content" {
			reply(map[string]any{"name": name, "error": "no archive"})
			return
		}
		if e == nil {
			e = map[string]string{"file": "f1"}
			f.add(e)
		}
		if f.fault != "ignores" || e["name"] == "" {
			e["name"] = name
		}
		if content != "" || f.fault == "clears content" {
			e["content"] = strings.TrimPrefix(content, "ZIP")
			if f.fault == "as sent" {
				e["content"] = content
			}
		}
		reply(map[string]any{"name": name})
	case "issue":
		if arg == "" || f.fault == "no user" {
			reply(map[string]any{"result": "failed"})
			return
		}
		e := map[string]string{"user": arg, "key": "K", "note": ""}
		f.add(e)
		ans := map[string]any{"result": "ok", "key": "K", "secret": "S"}
		switch f.fault {
		case "no secret":
			delete(ans, "secret")
		case "other key":
			ans["key"] = "L"
		}
		reply(ans)
	case "get":
		if arg == "" {
			row = map[string]string{"user": "", "key": "", "note": ""}
		}
		reply(map[string]any{"k": row})
	case "set":
		o, _ := in["k"].(map[string]any)
		for k, v := range o {
			if k == "note" && f.fault != "ignores" || f.fault == "renames" {
				row[k], _ = v.(string)
			}
		}
		reply(map[string]any{"result": "saved"})
	default:
		http.NotFound(w, r)
	}
}

func ownRun(t *testing.T, fault string, issued bool) (map[Check]*Result, *ownInstance) {
	t.Helper()
	f := &ownInstance{fault: fault, rows: map[string]map[string]string{}}
	f.add(map[string]string{"name": "before", "user": "before", "file": "f0", "content": "x"})
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	c, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	list, uuid := map[bool]string{true: "key", false: "tpl"}[issued], []controller.Param{{Name: "uuid"}}
	ep := func(action string, kind ir.Kind) *ir.Endpoint {
		return &ir.Endpoint{Path: "/api/demo/" + action, Package: "p", Module: "demo", Controller: "own", Action: action, Kind: kind, Source: ir.SourceBaseCall,
			Model: "M", ModelPath: list, Methods: []string{map[bool]string{true: "GET", false: "POST"}[kind == ir.KindItemSearch || kind == ir.KindItemGet]}}
	}
	text := func(n string) *model.Node {
		return &model.Node{Name: n, Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString}
	}
	search, del := ep("search", ir.KindItemSearch), ep("del", ir.KindItemDel)
	del.Params = uuid
	eps := []*ir.Endpoint{search, del}
	entry := &model.Node{Name: list, Kind: model.KindArray}
	sid := "demo/own#" + list
	if issued {
		get, set, add := ep("get", ir.KindItemGet), ep("set", ir.KindItemSet), ep("issue", ir.KindItemAdd)
		get.Wrapper, set.Wrapper, get.Params, set.Params = "k", "k", uuid, uuid
		set.Computed, add.Computed = []string{"user", "key"}, []string{"key", "note"}
		add.Takes, add.Returns, add.Once = []string{"user"}, []string{"key"}, []string{"secret"}
		add.Answer, add.Gaps = &controller.Answer{Key: "result", Saved: "ok", Failed: "failed"}, []gap.Gap{gap.New(gap.IDNotReturned, "x")}
		eps = append(eps, get, set, add)
		entry.Children = []*model.Node{text("user"), text("key"), text("note")}
		samples[sid] = &sample{Values: map[string]string{"user": "someone"}}
	} else {
		save := ep("save", ir.KindItemSet)
		save.Creates, save.IDField, save.Needs, save.Replaces = true, "uuid", []string{"name"}, "name"
		save.Transformed, save.Computed = []string{"content"}, []string{"file"}
		save.Answer = &controller.Answer{Key: "name", Error: "error"}
		eps = append(eps, save)
		name := text("name")
		name.Required = true
		entry.Children = []*model.Node{name, text("content"), text("file")}
		samples[sid] = &sample{Values: map[string]string{"name": "first", "content": "ZIPabc"}}
	}
	defer delete(samples, sid)
	mdl := &model.Model{Class: "M", Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{entry}}}
	out := map[Check]*Result{}
	for _, r := range writeCycles(c, &ir.Release{Endpoints: eps}, map[string]*model.Model{"M": mdl}, map[string]bool{"p": true}) {
		out[r.Check] = r
	}
	return out, f
}

// TestBodyIDCycle: an entry is added, found, updated by the id in the body
// and deleted; every claim of the data about such an action can fail.
func TestBodyIDCycle(t *testing.T) {
	rs, f := ownRun(t, "", false)
	w, p := rs[CheckWriteCycle], rs[CheckFieldProbe]
	if w == nil || w.Status != StatusOK || !slices.Equal(w.Steps, []string{"add", "read-back", "set", "read-back-set", "del"}) || p == nil || p.Status != StatusOK {
		t.Fatalf("%+v\n%+v", w, p)
	}
	if got := ConfirmedFields(p.Probes); !slices.Equal(got, []string{"name"}) || w.Sample["content"] != nil {
		t.Errorf("confirmed %v, sample %v", got, w.Sample)
	}
	for fault, says := range map[string]string{
		"ignores": "read-back after set", "adds twice": "the search shows 2 new entries", "unknown id": "an unknown id is not refused",
		"any content": "it cannot convert is not refused", "clears content": "changed content", "as sent": "reads back as sent", "needs nothing": "answers that it stored",
	} {
		rs, f = ownRun(t, fault, false)
		if w := rs[CheckWriteCycle]; w == nil || w.Status != StatusMismatch || !strings.Contains(strings.Join(w.Findings, "\n"), says) {
			t.Errorf("%s: %+v", fault, w)
		}
		if len(f.rows) != 1 && fault != "unknown id" {
			t.Errorf("%s: left %v", fault, f.rows)
		}
	}
}

// TestIssuedCycle: an entry the firewall issues: the path says for whom, the
// answer is the entry's and holds the secret; what the add cannot be told is
// updated, what the set ignores stays.
func TestIssuedCycle(t *testing.T) {
	rs, f := ownRun(t, "", true)
	w := rs[CheckWriteCycle]
	if w == nil || w.Status != StatusOK || !slices.Equal(w.Steps, []string{"add", "read-back", "set", "read-back-set", "del"}) || len(f.rows) != 1 {
		t.Fatalf("%+v %v", w, f.rows)
	}
	if b, _ := json.Marshal(rs); strings.Contains(string(b), `"secret"`) {
		t.Errorf("the report holds the secret: %s", b)
	}
	for fault, says := range map[string]string{"no secret": "secret is not shown", "other key": "the answer's key is not the entry's",
		"renames": "a set changes user", "ignores": "read-back after set", "no user": "add failed"} {
		rs, _ := ownRun(t, fault, true)
		if w := rs[CheckWriteCycle]; w == nil || w.Status == StatusOK || !strings.Contains(strings.Join(w.Findings, "\n"), says) {
			t.Errorf("%s: %+v, want %q", fault, w, says)
		}
	}
}
