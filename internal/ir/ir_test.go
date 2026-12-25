// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// The decision table of classify, one row per rule: how an action becomes
// an endpoint kind, source and gaps. The golden hashes check the result on
// real releases; this names each rule.
func TestClassify(t *testing.T) {
	entry := &model.Node{Name: "host", Kind: model.KindArray}
	m := &model.Model{Class: `OPNsense\Demo\Demo`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "hosts", Kind: model.KindContainer, Children: []*model.Node{entry}},
		{Name: "general", Kind: model.KindContainer},
	}}}
	call := func(fn, path string, direct bool) controller.BaseCall {
		return controller.BaseCall{Func: fn, Key: "host", Path: path, Direct: direct}
	}
	const own = `OPNsense\Demo\Api\SettingsController`
	for _, c := range []struct {
		name   string
		action controller.Action
		kind   Kind
		source Source
		gaps   []gap.Code
	}{
		{"generic model get", controller.Action{Name: "get", DeclaredIn: baseModelCtl}, KindModelGet, SourceBase, nil},
		{"generic model set", controller.Action{Name: "set", DeclaredIn: baseModelCtl}, KindModelSet, SourceBase, nil},
		{"model get overridden without the parent", controller.Action{Name: "get", DeclaredIn: own, Overrides: baseModelCtl},
			KindModelGet, SourceSignature, []gap.Code{gap.OverrideNotDerived}},
		{"model get overridden, calls the parent", controller.Action{Name: "get", DeclaredIn: own, Overrides: baseModelCtl, CallsParent: true},
			KindModelGet, SourceBase, []gap.Code{gap.OverrideCallsParent}},
		// os-tor: its own setAction stores a generated password for an
		// empty one: the values stored may differ from the request
		{"model set overridden without the parent", controller.Action{Name: "set", DeclaredIn: own, Overrides: baseModelCtl},
			KindModelSet, SourceSignature, []gap.Code{gap.OverrideNotDerived, gap.CustomSave}},
		{"model set overridden, calls the parent", controller.Action{Name: "set", DeclaredIn: own, Overrides: baseModelCtl, CallsParent: true},
			KindModelSet, SourceBase, []gap.Code{gap.OverrideCallsParent}},
		{"service status", controller.Action{Name: "status", DeclaredIn: baseServiceCtl}, KindServiceStatus, SourceBase, nil},
		{"thin add wrapper", controller.Action{Name: "addHost", DeclaredIn: own, Lines: 3,
			Calls: []controller.BaseCall{call("addBase", "hosts.host", true)}}, KindItemAdd, SourceBaseCall, nil},
		{"add with custom logic", controller.Action{Name: "addHost", DeclaredIn: own, Lines: 20,
			Calls: []controller.BaseCall{call("addBase", "hosts.host", true)}}, KindItemAdd, SourceBaseCall, []gap.Code{gap.CustomLogic}},
		// auth/user, trust/ca: the action is named as the helper alone
		{"plain add with custom logic", controller.Action{Name: "add", DeclaredIn: own, Lines: 20,
			Calls: []controller.BaseCall{call("addBase", "hosts.host", false)}}, KindItemAdd, SourceBaseCall, []gap.Code{gap.CustomLogic}},
		{"plain del with custom logic", controller.Action{Name: "del", DeclaredIn: own, Lines: 20,
			Calls: []controller.BaseCall{call("delBase", "hosts.host", false)}}, KindItemDel, SourceBaseCall, []gap.Code{gap.CustomLogic}},
		{"another action that uses a helper", controller.Action{Name: "rawDump", DeclaredIn: own, Lines: 20,
			Calls: []controller.BaseCall{call("getBase", "hosts.host", false)}}, KindCustom, SourceSignature, []gap.Code{gap.HelperUsedInternally}},
		{"delete without return", controller.Action{Name: "delHost", DeclaredIn: own, Lines: 3,
			Calls: []controller.BaseCall{{Func: "delBase", Path: "hosts.host", NoReturn: true}}}, KindItemDel, SourceBaseCall, []gap.Code{gap.ResultNotReturned}},
		{"get whose result is wrapped", controller.Action{Name: "getHost", DeclaredIn: own, Lines: 3,
			Calls: []controller.BaseCall{call("getBase", "hosts.host", false)}}, KindItemGet, SourceBaseCall, []gap.Code{gap.PostProcessed}},
		{"add whose result is wrapped", controller.Action{Name: "addHost", DeclaredIn: own, Lines: 3,
			Calls: []controller.BaseCall{call("addBase", "hosts.host", false)}}, KindItemAdd, SourceBaseCall, []gap.Code{gap.PostProcessed}},
		{"helper on a path the model lacks", controller.Action{Name: "addHost", DeclaredIn: own, Lines: 3,
			Calls: []controller.BaseCall{call("addBase", "nothing.here", true)}}, KindItemAdd, SourceBaseCall, []gap.Code{gap.ModelPathMissing}},
		{"custom action", controller.Action{Name: "doSomething", DeclaredIn: own, Lines: 10}, KindCustom, SourceSignature, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := c.action
			ctl := &controller.Controller{Class: own, Module: "demo", Name: "settings", ModelName: "demo",
				ModelClass: m.Class, Actions: []*controller.Action{&a}}
			eps := Build([]*model.Model{m}, []*controller.Controller{ctl}, nil)
			if len(eps) != 1 {
				t.Fatalf("endpoints: %d", len(eps))
			}
			e := eps[0]
			if e.Kind != c.kind || e.Source != c.source {
				t.Errorf("kind %s source %s, want %s %s", e.Kind, e.Source, c.kind, c.source)
			}
			got := map[gap.Code]bool{}
			for _, g := range e.Gaps {
				got[g.Code] = true
			}
			for _, w := range c.gaps {
				if !got[w] {
					t.Errorf("gaps %v lack %s", e.Gaps, w)
				}
			}
			if got[gap.CustomSave] && !slices.Contains(c.gaps, gap.CustomSave) {
				t.Errorf("unexpected gap %s", gap.CustomSave)
			}
			if len(c.gaps) == 0 {
				for _, g := range e.Gaps {
					if g.Code != gap.NoApplyEndpoint && g.Code != gap.CustomAction && g.Code != gap.MethodUnknown {
						t.Errorf("unexpected gap %s", g.Code)
					}
				}
			}
		})
	}
}

// Claim: an own settings get/set action (no parent call) carries the key
// its code shows, never the generic $internalModelName guess; without such
// a key, or for an action taking parameters, the wrapper stays empty.
func TestOwnActionWrapper(t *testing.T) {
	m := &model.Model{Class: `OPNsense\Freeradius\Client`, Root: &model.Node{Kind: model.KindContainer}}
	const own = `OPNsense\Freeradius\Api\ClientController`
	for _, c := range []struct {
		name   string
		action controller.Action
		want   string
	}{
		{"get with its own key", controller.Action{Name: "get", RespKey: "client"}, "client"},
		{"get with static::$internalModelName", controller.Action{Name: "get", RespKey: controller.ModelNameRef}, "Client"},
		{"get whose key is not shown", controller.Action{Name: "get"}, ""},
		{"get taking a uuid", controller.Action{Name: "get", RespKey: "network", Params: []controller.Param{{Name: "uuid", Optional: true}}}, ""},
		{"set on new Client()", controller.Action{Name: "set", ReqKey: "client", ReqNew: "Client"}, "client"},
		{"set on getModel()", controller.Action{Name: "set", ReqKey: "client"}, "client"},
		{"set on another model", controller.Action{Name: "set", ReqKey: "client", ReqNew: `\OPNsense\Other\Thing`}, ""},
		{"set whose key is not shown", controller.Action{Name: "set"}, ""},
		{"generic get calling the parent keeps the generic key", controller.Action{Name: "get", CallsParent: true, RespKey: "x"}, "Client"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := c.action
			a.DeclaredIn, a.Overrides = own, baseModelCtl
			ctl := &controller.Controller{Class: own, Module: "freeradius", Name: "client", ModelName: "Client",
				ModelClass: m.Class, Actions: []*controller.Action{&a}}
			e := Build([]*model.Model{m}, []*controller.Controller{ctl}, nil)[0]
			if e.Wrapper != c.want {
				t.Errorf("wrapper %q, want %q", e.Wrapper, c.want)
			}
			if !c.action.CallsParent && !gap.Has(e.Gaps, gap.OverrideNotDerived) {
				t.Errorf("gaps %v lack %s", e.Gaps, gap.OverrideNotDerived)
			}
		})
	}
}

// Claim: a controller that overrides save (os-stunnel computes
// general.enabled from its services there) marks every write it serves
// custom-save; its reads are not marked. Found by the settings write
// check, which changes a value (generator 0.10.0).
func TestControllerSaveIsCustomSave(t *testing.T) {
	m := &model.Model{Class: `OPNsense\Demo\Demo`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "general", Kind: model.KindContainer},
	}}}
	for _, hooks := range [][]string{{"save"}, nil} {
		get := controller.Action{Name: "get", DeclaredIn: baseModelCtl}
		set := controller.Action{Name: "set", DeclaredIn: baseModelCtl}
		ctl := &controller.Controller{Class: `OPNsense\Demo\Api\ServicesController`, Module: "demo", Name: "services", ModelName: "demo",
			ModelClass: m.Class, Hooks: hooks, Actions: []*controller.Action{&get, &set}}
		for _, e := range Build([]*model.Model{m}, []*controller.Controller{ctl}, nil) {
			want := e.Kind == KindModelSet && hooks != nil
			if got := gap.Has(e.Gaps, gap.CustomSave); got != want {
				t.Errorf("hooks %v, %s: custom-save %v, want %v", hooks, e.Kind, got, want)
			}
		}
	}
}

// A thin add or set whose controller overrides setBaseHook runs own code all
// the same (trust/cert issues a certificate there); a del does not.
func TestSetBaseHookIsCustomLogic(t *testing.T) {
	m := &model.Model{Class: `OPNsense\Demo\Demo`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{{Name: "host", Kind: model.KindArray}}}}
	for hook, want := range map[string]bool{"setBaseHook": true, "getModelNodes": false} {
		var acts []*controller.Action
		for _, n := range []string{"add", "set", "del"} {
			acts = append(acts, &controller.Action{Name: n, DeclaredIn: `OPNsense\Demo\Api\HostController`, Lines: 3,
				Calls: []controller.BaseCall{{Func: n + "Base", Key: "host", Path: "host", Direct: true}}})
		}
		eps := Build([]*model.Model{m}, []*controller.Controller{{Class: `OPNsense\Demo\Api\HostController`, Module: "demo", Name: "host",
			ModelClass: m.Class, Hooks: []string{hook}, Actions: acts}}, nil)

		for _, e := range eps {
			if got := gap.Has(e.Gaps, gap.CustomLogic); got != (want && e.Action != "del") {
				t.Errorf("%s %s: custom-logic %v", hook, e.Action, got)
			}
		}
	}
}

// fields the controller's setBaseHook assigns are computed on its add and
// set endpoints, not on others
func TestHookSetsAreComputed(t *testing.T) {
	entry := &model.Node{Name: "rule", Kind: model.KindArray}
	m := &model.Model{Class: `OPNsense\Demo\Demo`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "rules", Kind: model.KindContainer, Children: []*model.Node{entry}},
	}}}
	const own = `OPNsense\Demo\Api\RuleController`
	act := func(name, fn string) *controller.Action {
		return &controller.Action{Name: name, DeclaredIn: own, Lines: 3,
			Calls: []controller.BaseCall{{Func: fn, Key: "rule", Path: "rules.rule", Direct: true}}}
	}
	ctl := &controller.Controller{Class: own, Module: "demo", Name: "rule", ModelClass: m.Class,
		HookSets: []string{"updated.time"}, Actions: []*controller.Action{act("addRule", "addBase"), act("setRule", "setBase"), act("getRule", "getBase")}}
	for _, e := range Build([]*model.Model{m}, []*controller.Controller{ctl}, nil) {
		want := e.Kind == KindItemAdd || e.Kind == KindItemSet
		if got := slices.Contains(e.Computed, "updated.time"); got != want {
			t.Errorf("%s (%s): computed %v, want %v", e.Path, e.Kind, e.Computed, want)
		}
	}
}

// TestAddsAreNotFields: of the keys a get action writes into its answer,
// only those that are not fields of the entry are adds; a field it
// overwrites (a copy's sequence) stays a field.
func TestAddsAreNotFields(t *testing.T) {
	entry := &model.Node{Name: "rule", Kind: model.KindArray, Children: []*model.Node{{Name: "sequence", Kind: model.KindField}}}
	m := &model.Model{Class: `OPNsense\Demo\Demo`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "rules", Kind: model.KindContainer, Children: []*model.Node{entry}},
	}}}
	const own = `OPNsense\Demo\Api\RuleController`
	ctl := &controller.Controller{Class: own, Module: "demo", Name: "rule", ModelClass: m.Class,
		Actions: []*controller.Action{{Name: "getRule", DeclaredIn: own, Lines: 3, Adds: []string{"sequence", "uuid"},
			Calls: []controller.BaseCall{{Func: "getBase", Key: "rule", Path: "rules.rule", Direct: true}}}}}
	eps := Build([]*model.Model{m}, []*controller.Controller{ctl}, nil)
	if len(eps) != 1 || !slices.Equal(eps[0].Adds, []string{"uuid"}) {
		t.Fatalf("adds: %+v", eps)
	}
	if got := notFields(nil, "rules.rule", []string{"sequence"}); !slices.Equal(got, []string{"sequence"}) {
		t.Errorf("without a model every key is kept: %v", got)
	}
}

// TestApplyFromServiceClass: a model's changes are activated by the
// reconfigure of the service controller whose $internalServiceClass is the
// model (maltrail: serverservice for Server, service for Sensor), not by
// the module's service controller; further service actions named after
// the model or its path's first segment come in ApplyMore, others
// (a status display) do not.
func TestApplyFromServiceClass(t *testing.T) {
	list := func(name, item string) *model.Node {
		return &model.Node{Kind: model.KindContainer, Children: []*model.Node{
			{Name: "general", Kind: model.KindContainer, Children: []*model.Node{{Name: "enabled", Kind: model.KindField, Type: "BooleanField"}}},
			{Name: name, Kind: model.KindContainer, Children: []*model.Node{{Name: item, Kind: model.KindArray,
				Children: []*model.Node{{Name: "name", Kind: model.KindField, Type: "TextField"}}}}}}}
	}
	server := &model.Model{Class: `OPNsense\Demo\Server`, Root: list("servers", "server")}
	sensor := &model.Model{Class: `OPNsense\Demo\Sensor`, Root: list("dnsbl", "blocklist")}
	act := func(own, name, fn, key, path string) *controller.Action {
		a := &controller.Action{Name: name, DeclaredIn: own, Lines: 3}
		if fn != "" {
			a.Calls = []controller.BaseCall{{Func: fn, Key: key, Path: path, Direct: true}}
		}
		return a
	}
	const srvCtl, senCtl = `OPNsense\Demo\Api\ServerController`, `OPNsense\Demo\Api\SensorController`
	ctls := []*controller.Controller{
		{Class: srvCtl, Module: "demo", Name: "server", ModelClass: server.Class,
			Actions: []*controller.Action{act(srvCtl, "addServer", "addBase", "server", "servers.server"), act(srvCtl, "getServer", "getBase", "server", "servers.server")}},
		{Class: senCtl, Module: "demo", Name: "sensor", ModelClass: sensor.Class,
			Actions: []*controller.Action{act(senCtl, "addBlocklist", "addBase", "blocklist", "dnsbl.blocklist"), act(senCtl, "getBlocklist", "getBase", "blocklist", "dnsbl.blocklist")}},
		{Class: `OPNsense\Demo\Api\ServiceController`, Module: "demo", Name: "service", ServiceClass: sensor.Class,
			Actions: []*controller.Action{act("x", "reconfigure", "", "", ""), act("x", "dnsbl", "", "", ""), act("x", "show", "", "", ""), act("x", "reconfigureGeneral", "", "", "")}},
		{Class: `OPNsense\Demo\Api\ServerserviceController`, Module: "demo", Name: "serverservice", ServiceClass: server.Class,
			Actions: []*controller.Action{act("y", "reconfigure", "", "", ""), act("y", "status", "", "", "")}},
	}
	got := map[string]string{}
	for _, e := range Build([]*model.Model{server, sensor}, ctls, nil) {
		if e.Kind == KindItemAdd {
			got[e.Path] = e.Apply + " " + strings.Join(e.ApplyMore, " ")
		}
	}
	want := map[string]string{
		"/api/demo/server/addServer":    "/api/demo/serverservice/reconfigure ",
		"/api/demo/sensor/addBlocklist": "/api/demo/service/reconfigure /api/demo/service/dnsbl",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("apply: %v, want %v", got, want)
	}
	if m := applyMore([]serviceAction{{"/api/demo/service/reconfigureGeneral", "reconfigureGeneral"}, {"/api/demo/service/dnsbl", "dnsbl"}, {"/api/demo/service/show", "show"}},
		sensor.Class, "", sensor); !slices.Equal(m, []string{"/api/demo/service/dnsbl", "/api/demo/service/reconfigureGeneral"}) {
		t.Errorf("settings of the whole model: %v", m)
	}
	if m := applyMore([]serviceAction{{"/api/bind/service/dnsbl", "dnsbl"}}, `OPNsense\Bind\Dnsbl`, "", nil); !slices.Equal(m, []string{"/api/bind/service/dnsbl"}) {
		t.Errorf("named after the model: %v", m)
	}
}

// A set that adds without its uuid serves as its list's add, unless the
// list has one; the fields its action fills are marked on the model, and
// what an overridden save() assigns is computed for the settings set only.
func TestSetThatAdds(t *testing.T) {
	m := &model.Model{Class: `OPNsense\Demo\Demo`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "hosts", Kind: model.KindContainer, Children: []*model.Node{{Name: "host", Kind: model.KindArray, Children: []*model.Node{
			{Name: "key", Kind: model.KindField, Type: "TextField", Required: true}, {Name: "name", Kind: model.KindField, Type: "TextField"}}}}}}}}
	const ctl = `OPNsense\Demo\Api\SettingsController`
	set := &controller.Action{Name: "setHost", DeclaredIn: ctl, Lines: 9, Params: []controller.Param{{Name: "uuid", Optional: true}},
		Calls: []controller.BaseCall{{Func: "setBase", Key: "host", Path: "hosts.host", Legacy: true, Creates: true, Fills: []string{"key"}}}}
	eps := Build([]*model.Model{m}, []*controller.Controller{{Class: ctl, Module: "demo", Name: "settings", ModelClass: m.Class, ModelName: "demo",
		Hooks: []string{"save"}, SaveSets: []string{"general.enabled"},
		Actions: []*controller.Action{set, {Name: "set", DeclaredIn: baseModelCtl}}}}, nil)

	for _, e := range eps {
		if want := map[Kind][]string{KindModelSet: {"general.enabled"}}[e.Kind]; !slices.Equal(e.Computed, want) {
			t.Errorf("%s computed %v, want %v", e.Path, e.Computed, want)
		}
	}
	if n := m.Find("hosts.host"); !n.Children[0].EmptyFilled || n.Children[1].EmptyFilled {
		t.Error("only the filled field is marked")
	}
	all := WithAdds(eps)
	if len(all) != len(eps)+1 {
		t.Fatalf("%d endpoints, want one more than %d", len(all), len(eps))
	}
	if add := all[len(all)-1]; add.Kind != KindItemAdd || add.Path != "/api/demo/settings/setHost" || len(add.Params) != 0 || add.Action != "addHost" {
		t.Errorf("add: %+v", add)
	}
	if again := WithAdds(all); len(again) != len(all) {
		t.Error("a list with an add gets no second one")
	}
}
