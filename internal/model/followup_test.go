// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package model

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/php"
)

// pluginFile reads plugin code into idx as readBackend does.
func pluginFile(idx *TypeIndex, src string) {
	fns := functions(php.StripComments(src))
	consumerCode(fns, idx.hookCode)
	idx.feeds = append(idx.feeds, readFeeds(fns)...)
}

const keaInc = `<?php
function kea_run() { return ['static_mapping' => 'kea_staticmap']; }
function kea_staticmap() {
    $m = new \OPNsense\Kea\KeaDhcpv4();
    if (empty((string)$m->general->enabled)) { return []; }
    foreach ($m->reservations->reservation->iterateItems() as $r) {
        $s = $m->getNodeByReference("subnets.subnet4.{$r->subnet}");
    }
    return kea_helper();
}
function kea_helper() { return []; }
function kea_firewall($fw) { $m = new \OPNsense\Kea\KeaDhcpv4(); foreach ($m->general->interfaces->getValues() as $i) {} }
`

const unboundInc = `<?php
function unbound_configure_do() { unbound_generate(); }
function unbound_generate() { unbound_add_host_entries(); }
function unbound_add_host_entries() {
    if (!empty($general['regdhcpstatic'])) { foreach (plugins_run('static_mapping', [null, true]) as $map) {} }
}
`

func keaModel() *Model {
	root := &Node{Kind: KindContainer}
	for _, n := range []string{"general", "ha", "reservations", "subnets", "ha_peers"} {
		root.Children = append(root.Children, &Node{Name: n, Kind: KindContainer})
	}
	return &Model{Class: `OPNsense\Kea\KeaDhcpv4`, Root: root}
}

// TestFollowUps: a model a measured producer reads gets the activation of
// each consumer that collects it, for the sections the producer reads, with
// the consumer's conditions; a consumer whose code is not as described (it
// no longer collects the hook, or no longer under its setting) adds none,
// and a producer no measurement confirmed is a candidate only.
func TestFollowUps(t *testing.T) {
	idx := &TypeIndex{hookCode: map[string]string{}}
	pluginFile(idx, keaInc)
	pluginFile(idx, unboundInc)
	pluginFile(idx, `<?php function foo_run() { return ['static_mapping' => 'foo_map']; } function foo_map() { $m = new \OPNsense\Foo\Foo(); $m->hosts->x; }`)

	fu := idx.followUpsFor(keaModel())
	var applies []string
	for _, f := range fu {
		applies = append(applies, f.Apply)
	}
	if !slices.Equal(applies, []string{"/api/firewall/filter/apply", "/api/unbound/service/reconfigure"}) {
		t.Fatalf("activations %v, want the filter and Unbound (dnsmasq's code is not in this release)", applies)
	}
	if f := fu[1]; !slices.Equal(f.Sections, []string{"general", "reservations", "subnets"}) || len(f.When) != 2 ||
		f.When[1] != (Cond{unbound, "general.regdhcpstatic", "1"}) || !strings.Contains(f.Because, "kea_staticmap (static_mapping)") {
		t.Errorf("Unbound: %+v, want the sections kea_staticmap reads and Unbound's conditions", f)
	}
	if f := fu[0]; !slices.Equal(f.Sections, []string{"general"}) || len(f.When) != 0 {
		t.Errorf("filter: %+v, want general, unconditional", f)
	}
	if fu := idx.followUpsFor(&Model{Class: `OPNsense\Foo\Foo`, Root: &Node{Children: []*Node{{Name: "hosts"}}}}); fu != nil {
		t.Errorf("a producer nobody measured: %+v, want none", fu)
	}
	forms := strings.Join(idx.FollowUpForms(), "\n")
	if !strings.Contains(forms, "followup foo_map -> unbound [present] NOT MEASURED (candidate)") {
		t.Errorf("the candidate is not listed:\n%s", forms)
	}

	// Unbound stops collecting the static mappings under its setting
	idx = &TypeIndex{hookCode: map[string]string{}}
	pluginFile(idx, keaInc)
	pluginFile(idx, strings.ReplaceAll(unboundInc, "regdhcpstatic", "other"))
	for _, f := range idx.followUpsFor(keaModel()) {
		if f.Apply == "/api/unbound/service/reconfigure" {
			t.Errorf("Unbound not as described still in the data: %+v", f)
		}
	}
	if !strings.Contains(strings.Join(idx.FollowUpForms(), "\n"), "kea_staticmap -> unbound [NOT AS DESCRIBED (unbound_configure_do)]") {
		t.Errorf("forms: %v", idx.FollowUpForms())
	}
}

// TestLiveFollowUps: on the golden release (26.7.7) Kea's DHCPv4 and
// DHCPv6 models activate Unbound, dnsmasq and the filter after a write, the
// DHCP relay the filter; no other model gets one.
func TestLiveFollowUps(t *testing.T) {
	if _, err := os.Stat(liveApp); err != nil {
		if os.Getenv("GOLDEN_REQUIRED") == "1" {
			t.Fatalf("%s not extracted", liveApp)
		}
		t.Skip("no fetched release in .cache")
	}
	models, _, err := LoadAll(liveApp)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		`OPNsense\Kea\KeaDhcpv4`:     {"/api/dnsmasq/service/reconfigure", "/api/firewall/filter/apply", "/api/unbound/service/reconfigure"},
		`OPNsense\Kea\KeaDhcpv6`:     {"/api/dnsmasq/service/reconfigure", "/api/firewall/filter/apply", "/api/unbound/service/reconfigure"},
		`OPNsense\DHCRelay\DHCRelay`: {"/api/firewall/filter/apply"},
	}
	for _, m := range models {
		var got []string
		for _, f := range m.FollowUps {
			got = append(got, f.Apply)
		}
		if !slices.Equal(got, want[m.Class]) {
			t.Errorf("%s: %v, want %v", m.Class, got, want[m.Class])
		}
	}
}
