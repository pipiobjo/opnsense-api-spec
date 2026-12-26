// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package model

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// backendIndex: a type index of an app dir with the given backend files
// (paths below BackendDir).
func backendIndex(t *testing.T, files map[string]string) *TypeIndex {
	t.Helper()
	app := t.TempDir()
	if err := os.MkdirAll(filepath.Join(app, "models"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		p := filepath.Join(app, BackendDir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	idx, err := BuildTypeIndex(filepath.Join(app, "models"))
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

const demoActions = `[list.things]
command:/usr/local/opnsense/scripts/demo/things.py
parameters:%s
type:script_output
message:list things

[list]
command:/bin/echo {}
type:script_output
`

// TestConfigdKey: a configd command resolves to the longest section its
// words name, the rest are parameters, as configd runs it.
func TestConfigdKey(t *testing.T) {
	idx := backendIndex(t, map[string]string{"opnsense/service/conf/actions.d/actions_demo.conf": demoActions})
	for cmd, want := range map[string]string{
		"demo list things -l": "demo list.things [-l]",
		"demo list things":    "demo list.things []",
		"demo list other":     "demo list [other]",
	} {
		key, params, ok := idx.configdKey(cmd)
		if got := key + " " + strings.Join(strings.Fields("["+strings.Join(params, " ")+"]"), " "); !ok || got != want {
			t.Errorf("%s: %q %v, want %q", cmd, got, ok, want)
		}
	}
	if _, _, ok := idx.configdKey("demo"); ok {
		t.Error("a type alone is no action")
	}
	if _, _, ok := idx.configdKey("other list things"); ok {
		t.Error("an action of a type without actions file")
	}
}

// TestActionForm: an action's form is its settings and the script it runs,
// without what changes nothing about the result (message, comments, a
// licence docstring); the script changing is another form.
func TestActionForm(t *testing.T) {
	script := "#!/usr/local/bin/python3\n\"\"\"\n    Copyright (c) 2025 someone\n\"\"\"\nimport json\n# a comment\nprint(json.dumps({}))\n"
	files := map[string]string{"opnsense/service/conf/actions.d/actions_demo.conf": demoActions, "opnsense/scripts/demo/things.py": script}
	form := func(files map[string]string) string {
		return backendIndex(t, files).form(configdNS+"demo list.things", &checker{})
	}
	base := form(files)
	same := map[string]string{
		"opnsense/service/conf/actions.d/actions_demo.conf": strings.Replace(demoActions, "message:list things", "message:other text", 1),
		"opnsense/scripts/demo/things.py":                   strings.NewReplacer("2025", "2026", "# a comment", "# another").Replace(script),
	}
	if f := form(same); f != base {
		t.Errorf("message, licence and comments changed the form: %s, %s", base, f)
	}
	other := map[string]string{
		"opnsense/service/conf/actions.d/actions_demo.conf": demoActions,
		"opnsense/scripts/demo/things.py":                   strings.Replace(script, "{}", "{'a': 1}", 1),
	}
	if f := form(other); f == base {
		t.Error("a changed script must be another form")
	}
	if idx := backendIndex(t, files); !strings.Contains(idx.code[configdNS+"demo list.things"], "print(json.dumps({}))") ||
		strings.Contains(idx.code[configdNS+"demo list.things"], "Copyright") {
		t.Errorf("code of the action: %q", idx.code[configdNS+"demo list.things"])
	}
}

// TestConfigdRelations: a reviewed action names what its description says;
// an unreviewed form keeps it, marked; one that names nothing is an error
// then (nothing to confirm); an action nobody described is an error.
func TestConfigdRelations(t *testing.T) {
	idx := backendIndex(t, map[string]string{"opnsense/service/conf/actions.d/actions_demo.conf": demoActions})
	rel := Relation{Source: "OPNsense.Demo.Demo", Items: "things.thing", Key: "name"}
	f := idx.form(configdNS+"demo list.things", &checker{})
	ref := &backendRef{forms: forms(f, "test"), apply: func(_ *TypeIndex, params []string, _ keepDevice) ([]Relation, error) {
		return []Relation{rel}, nil
	}}
	configdRefs["demo list.things"] = ref
	defer delete(configdRefs, "demo list.things")
	if got, err := idx.configdRelations("demo list things", allDevices); err != nil || !reflect.DeepEqual(got, []Relation{rel}) {
		t.Errorf("reviewed: %+v %v", got, err)
	}
	ref.forms = forms()
	if got, err := idx.configdRelations("demo list things", allDevices); err != nil || len(got) != 1 || got[0].Unreviewed != "configd demo list.things "+f {
		t.Errorf("unreviewed: %+v %v", got, err)
	}
	ref.apply = noEntries
	if got, err := idx.configdRelations("demo list things", allDevices); err == nil || got != nil {
		t.Errorf("an unreviewed form naming nothing: %+v %v", got, err)
	}
	ref.forms = forms(f, "test")
	if got, err := idx.configdRelations("demo list things", allDevices); err != nil || got != nil {
		t.Errorf("a reviewed form naming nothing: %+v %v", got, err)
	}
	if _, err := idx.configdRelations("demo list", allDevices); err == nil {
		t.Error("an action nobody described")
	}
}

// TestDevices: the device relations are what the reviewed hooks register,
// those of the kinds a class takes; an unreviewed form is marked, a hook
// nobody described is an error.
func TestDevices(t *testing.T) {
	inc := "<?php\nfunction demo_devices()\n{\n    return demo_helper();\n}\nfunction demo_helper()\n{\n    return [];\n}\n"
	idx := backendIndex(t, map[string]string{"etc/inc/plugins.inc.d/demo.inc": inc})
	if !reflect.DeepEqual(idx.hooks, []string{"demo_devices"}) || !strings.Contains(idx.code[hookNS+"demo_devices"], "demo_helper {") {
		t.Fatalf("hooks %v, code %q: the hook with the functions of its file it calls", idx.hooks, idx.code[hookNS+"demo_devices"])
	}
	if _, err := idx.devices(allDevices); err == nil {
		t.Error("a hook nobody described")
	}
	f := idx.form(hookNS+"demo_devices", &checker{})
	one := Relation{Source: "OPNsense.Demo.Demo", Items: "tunnels.tunnel", Key: "number", Prefix: "demo"}
	two := Relation{Source: "OPNsense.Demo.Demo", Items: "bridges.bridge", Key: "dev"}
	hookRefs["demo_devices"] = &hookRef{forms: forms(f, "test"), apply: func() []device { return []device{{"tunnel", one}, {"bridge", two}} }}
	defer delete(hookRefs, "demo_devices")
	if got, err := idx.devices(allDevices); err != nil || !reflect.DeepEqual(got, []Relation{one, two}) {
		t.Errorf("reviewed: %+v %v", got, err)
	}
	noTunnels := func(kind string, r *Relation) bool {
		r.Filters = append(r.Filters, NewFilter("mode", "/^tap$/"))
		return kind != "tunnel"
	}
	if got, err := idx.devices(noTunnels); err != nil || len(got) != 1 || got[0].Items != "bridges.bridge" || len(got[0].Filters) != 1 {
		t.Errorf("the kinds a class takes, narrowed: %+v %v", got, err)
	}
	hookRefs["demo_devices"].forms = forms()
	if got, err := idx.devices(allDevices); err != nil || len(got) != 2 || got[0].Unreviewed != "hook demo_devices "+f {
		t.Errorf("unreviewed: %+v %v", got, err)
	}
}

// TestVlanParents: a VLAN's parent is no tunnel, link or loopback, and an
// OpenVPN device only in tap mode (measured on 26.7.11).
func TestVlanParents(t *testing.T) {
	for kind, want := range map[string]bool{"gif": false, "gre": false, "ppp": false, "ipsec": false, "loopback": false, "vlan": false,
		"lagg": true, "bridge": true, "wireguard": true, "vxlan": true, "tap": true, "wlan": true} {
		if got := vlanParents(kind, &Relation{}); got != want {
			t.Errorf("%s: %v, want %v", kind, got, want)
		}
	}
	inst, legacy := Relation{Items: "Instances.Instance"}, Relation{Config: "openvpn.openvpn-server"}
	if !vlanParents("openvpn", &inst) || !vlanParents("openvpn", &legacy) ||
		!reflect.DeepEqual(inst.Filters, []Filter{NewFilter("dev_type", "/^tap$/")}) || !reflect.DeepEqual(legacy.Filters, []Filter{NewFilter("dev_mode", "/^tap$/")}) {
		t.Errorf("OpenVPN in tap mode: %+v %+v", inst.Filters, legacy.Filters)
	}
}

// TestGatewayNames: gateways.php names the gateways, with -l not the
// disabled ones, with -g also the groups; an option nobody reviewed is an
// error.
func TestGatewayNames(t *testing.T) {
	groups := Relation{Source: gatewayGroups, Items: "gateway_group", Key: "name"}
	apply := gatewayNames(groups)
	gw := Relation{Source: gateways, Items: "gateway_item", Key: "name"}
	enabled := gw
	enabled.Filters = []Filter{NewFilter("disabled", notEmpty)}
	for params, want := range map[string][]Relation{"": {gw}, "-l": {enabled}, "-g": {gw, groups}, "-gl": {enabled, groups}} {
		if got, err := apply(nil, strings.Fields(params), allDevices); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %+v %v", params, got, err)
		}
	}
	if _, err := apply(nil, []string{"-x"}, allDevices); err == nil {
		t.Error("an option nobody reviewed")
	}
}

// TestLiveBackendRelations: before 26.7 the gateway groups are legacy
// entries without a model; a firewall rule's gateway names them there (the
// golden release 26.1.10).
func TestLiveBackendRelations(t *testing.T) {
	const app = "../../.cache/src/26.1.10/core+plugins"
	if _, err := os.Stat(app); err != nil {
		if os.Getenv("GOLDEN_REQUIRED") == "1" {
			t.Fatalf("%s not extracted", app)
		}
		t.Skip("no fetched release in .cache")
	}
	ms, _, err := LoadAll(app)
	if err != nil {
		t.Fatal(err)
	}
	want := []Relation{{Source: gateways, Items: "gateway_item", Key: "name", Cache: 20}, {Config: "gateways.gateway_group", Key: "name", Cache: 20}}
	for _, m := range ms {
		if m.Class == `OPNsense\Firewall\Filter` {
			if n := m.Find("rules.rule.gateway"); n == nil || !reflect.DeepEqual(n.Relations, want) {
				t.Errorf("a rule's gateway on 26.1.10: %+v, want %+v", n, want)
			}
			return
		}
	}
	t.Error("no firewall filter model")
}

// TestActionCache: an action that keeps its answer (cache_ttl) gives its
// relations Cache: a new entry is offered up to that many seconds later
// (measured on 26.7.11p3: a new gateway after up to 20 s, a new loopback for
// an assignment after up to 60 s). The setting is no part of the form.
func TestActionCache(t *testing.T) {
	cached := strings.Replace(demoActions, "message:list things\n", "message:list things\ncache_ttl: 60\n", 1)
	idx := backendIndex(t, map[string]string{"opnsense/service/conf/actions.d/actions_demo.conf": cached})
	plain := backendIndex(t, map[string]string{"opnsense/service/conf/actions.d/actions_demo.conf": demoActions})
	f := idx.form(configdNS+"demo list.things", &checker{})
	if f != plain.form(configdNS+"demo list.things", &checker{}) {
		t.Error("cache_ttl changes the form")
	}
	rel := Relation{Source: "OPNsense.Demo.Demo", Items: "things.thing", Key: "name"}
	configdRefs["demo list.things"] = &backendRef{forms: forms(f, "test"), apply: func(*TypeIndex, []string, keepDevice) ([]Relation, error) {
		return []Relation{rel}, nil
	}}
	defer delete(configdRefs, "demo list.things")
	if got, err := idx.configdRelations("demo list things", allDevices); err != nil || len(got) != 1 || got[0].Cache != 60 {
		t.Errorf("cached: %+v %v", got, err)
	}
	if got, err := plain.configdRelations("demo list things", allDevices); err != nil || len(got) != 1 || got[0].Cache != 0 {
		t.Errorf("not cached: %+v %v", got, err)
	}
}
