// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// What an operation needs first is prepared only when the data says so: a
// condition the data lacks makes the cycle fail, one the firewall does not have is
// refuted, and settings are put back.
func TestConditions(t *testing.T) {
	enabled := ir.Condition{Resource: "x/service", Field: "enabled", Value: "1"}
	lock := ir.Condition{Field: "lock", Value: "0"}
	picked := ir.Condition{Resource: "x/service", Field: "ifaces", Holds: "iface"}
	for name, tc := range map[string]struct {
		op    string
		says  *ir.Condition
		needs func(*fakeInstance)
		want  Status
		text  string // of a finding, or a note
	}{
		"a delete needs a service, and the data says so":     {"del", &enabled, func(f *fakeInstance) { f.needEnabled = true }, StatusOK, "refused until x/service enabled = 1"},
		"a delete needs a service, and the data does not":    {"del", nil, func(f *fakeInstance) { f.needEnabled = true }, StatusMismatch, "service_not_enabled"},
		"the data names a service that is not needed":        {"del", &enabled, func(*fakeInstance) {}, StatusMismatch, "deleted although"},
		"a locked entry, and the data says so":               {"del", &lock, func(f *fakeInstance) { f.lockable = true }, StatusOK, "refused until lock = 0"},
		"a locked entry, and the data does not":              {"del", nil, func(f *fakeInstance) { f.lockable = true }, StatusMismatch, "locked"},
		"an interface to be named first, as the data says":   {"add", &picked, func(f *fakeInstance) { f.needPick = true }, StatusOK, "refused until x/service ifaces holds the value of iface"},
		"an interface to be named first, and no word of it":  {"add", nil, func(f *fakeInstance) { f.needPick = true }, StatusSkipped, "no accepted value for: iface"},
		"the data names an interface that need not be named": {"add", &picked, func(*fakeInstance) {}, StatusMismatch, "added although"},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"},
				general: map[string]string{"enabled": "0", "ifaces": "opt1"}}
			tc.needs(f)
			if tc.says != nil {
				f.requires = map[string][]ir.Condition{tc.op: {*tc.says}}
			}
			const id = "x/settings#hosts.host"
			samples[id] = &sample{Values: map[string]string{"iface": "lan"}}
			defer delete(samples, id)
			r := hostCycle(t, f)
			if r.Status != tc.want || !strings.Contains(strings.Join(append(slices.Clone(r.Findings), r.Notes...), "\n"), tc.text) {
				t.Errorf("status %s, findings %v, notes %v", r.Status, r.Findings, r.Notes)
			}
			if !reflect.DeepEqual(f.general, map[string]string{"enabled": "0", "ifaces": "opt1"}) {
				t.Errorf("the settings were left as %v", f.general)
			}
		})
	}
}

// TestSamplesAreValues: a test value says which value is tried, never how a
// request is made. A key for a preparation would hide from the test what is
// missing in the data (a new key here needs ADR 0033 changed first).
func TestSamplesAreValues(t *testing.T) {
	var got []string
	for i := range reflect.TypeFor[sample]().NumField() {
		got = append(got, reflect.TypeFor[sample]().Field(i).Tag.Get("json"))
	}
	if want := []string{"resource", "values", "needs", "with", "lacks", "why"}; !slices.Equal(got, want) {
		t.Errorf("a sample has %v, allowed are %v", got, want)
	}
	var f struct {
		Samples []map[string]json.RawMessage `json:"samples"`
	}
	if err := json.Unmarshal(samplesJSON, &f); err != nil {
		t.Fatal(err)
	}
	for _, s := range f.Samples {
		for k := range s {
			if !slices.Contains(got, k) {
				t.Errorf("%s has %q", s["resource"], k)
			}
		}
		var needs []need
		_ = json.Unmarshal(s["needs"], &needs)
		for _, n := range needs {
			if n.Field == "" {
				t.Errorf("%s: an entry that only has to exist is a condition, not a value", s["resource"])
			}
		}
	}
}

// TestFirstRequired: what keeps the first request from being empty is a field that
// takes a value, not one the firewall fills (the id of an os-haproxy CPU rule).
func TestFirstRequired(t *testing.T) {
	field := func(name, typ string) *model.Node {
		return &model.Node{Name: name, Kind: model.KindField, Type: typ, BaseType: typ, Required: true}
	}
	entry := &model.Node{Children: []*model.Node{field("id", "UniqueIdField"), field("made", "TextField"), field("name", "TextField"), field("other", "TextField")}}
	if name, v := firstRequired(entry, &ir.Endpoint{Computed: []string{"made"}}, nil); name != "name" || v == "" {
		t.Errorf("%q = %q", name, v)
	}
	entry.Children = entry.Children[:2]
	if name, _ := firstRequired(entry, &ir.Endpoint{Computed: []string{"made"}}, nil); name != "" {
		t.Errorf("%q takes no value", name)
	}
	// a required interface field (a DHCP relay's) never gets the
	// connection, the first interface offered (withoutConnection)
	ifs := field("interface", "InterfaceField")
	ifs.Relations = []model.Relation{{Source: "OPNsense.Interfaces.NetworkInterface", Items: "interface"}}
	offered := map[string]any{"interface": map[string]any{"lan": map[string]any{"value": "LAN", "selected": 0}, "opt2": map[string]any{"value": "OPT2", "selected": 0}}}
	if name, v := firstRequired(&model.Node{Children: []*model.Node{ifs}}, &ir.Endpoint{}, offered); name != "interface" || v != "opt2" {
		t.Errorf("interface: %q = %q", name, v)
	}
}

// TestMeetForSetTakesTheSpare: a set's condition about an interface the entry
// does not name yet is tried with the interface the probes take first
// (withoutConnection): the spare, never the connection and never the next
// key in sort order (the loopback), where a valid value is refused for
// reasons the condition does not name.
func TestMeetForSetTakesTheSpare(t *testing.T) {
	picked := ir.Condition{Resource: "x/service", Field: "ifaces", Holds: "iface"}
	for name, tc := range map[string]struct {
		offered []string
		want    string
	}{
		"the spare is offered":           {[]string{"lan", "lo0", "opt1", "opt2"}, "opt1"},
		"no spare, never the connection": {[]string{"lan", "opt2"}, "opt2"},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{},
				general: map[string]string{"enabled": "0", "ifaces": "opt9"}, ifaceAssign: true}
			srv := httptest.NewTLSServer(f)
			defer srv.Close()
			w, hosts := hostWriter(t, srv, f)
			hosts.set.Requires = []ir.Condition{picked}
			opts := map[string]any{}
			for _, k := range tc.offered {
				opts[k] = map[string]any{"value": strings.ToUpper(k), "selected": 0}
			}
			var sent []map[string]string
			tg := target{
				read:  func() (map[string]any, error) { return map[string]any{"iface": opts}, nil },
				write: func(vals map[string]string) answer { sent = append(sent, vals); return answer{} },
			}
			cleanups, findings, notes := w.meetForSet(hosts, "u1", tg)
			for _, c := range cleanups {
				c()
			}
			if len(sent) != 1 || sent[0]["iface"] != tc.want {
				t.Errorf("sent %v, want iface=%s first; findings %v, notes %v", sent, tc.want, findings, notes)
			}
			if f.general["ifaces"] != "opt9" {
				t.Errorf("the settings were left as %v", f.general)
			}
		})
	}
}
