// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package model

import (
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
)

// TestRelationsFromClass: a class that sets its options at run time names
// the entries its reviewed description says, of its own model where the
// description leaves the source out, with the model's <filters>; a form
// nobody reviewed keeps the description, marked; a reviewed form of its own
// has its own description; what the description cannot place is the gap
// references-unknown, as is a class without a description.
func TestRelationsFromClass(t *testing.T) {
	const cls = `opnsense\demo\fieldtypes\backendservicefield`
	service := func() *Node {
		t.Helper()
		ms, _, err := LoadAll("testdata")
		if err != nil {
			t.Fatal(err)
		}
		n := ms[0].Find("general.service")
		if n == nil {
			t.Fatal("no field general.service")
		}
		return n
	}
	if n := service(); n.Relations != nil || !gap.Has(n.Gaps, gap.ReferencesUnknown) {
		t.Errorf("a class without a description: %+v %+v", n.Relations, n.Gaps)
	}

	idx, err := BuildTypeIndex("testdata/models")
	if err != nil {
		t.Fatal(err)
	}
	r := &referent{methods: []string{"actionpostloadingevent"}, apply: func(s settings) ([]Relation, error) {
		return []Relation{{Items: "hosts.host", Key: "hostname", Filters: s.n.xmlFilters}}, nil
	}}
	form := idx.form(cls, r.checker())
	r.forms = forms(form, "test")
	referents[cls] = r
	defer delete(referents, cls)
	want := []Relation{{Source: "OPNsense.Demo.Demo", Items: "hosts.host", Key: "hostname", Filters: []Filter{NewFilter("enabled", "/^1$/")}}}
	if n := service(); !reflect.DeepEqual(n.Relations, want) || gap.Has(n.Gaps, gap.ReferencesUnknown) {
		t.Errorf("reviewed: %+v %+v, want %+v", n.Relations, n.Gaps, want)
	}

	r.forms = forms()
	if n := service(); len(n.Relations) != 1 || n.Relations[0].Unreviewed != "BackendServiceField "+form || n.Relations[0].Key != "hostname" {
		t.Errorf("unreviewed: %+v", n.Relations)
	}

	r.forms = forms(form, "test")
	r.alt = map[string]func(settings) ([]Relation, error){form: func(settings) ([]Relation, error) {
		return []Relation{{Config: "demo.entries", Key: "name"}}, errors.New("and more")
	}}
	n := service()
	if !reflect.DeepEqual(n.Relations, []Relation{{Config: "demo.entries", Key: "name"}}) || !gap.Has(n.Gaps, gap.ReferencesUnknown) {
		t.Errorf("a reviewed form of its own, with options it cannot place: %+v %+v", n.Relations, n.Gaps)
	}
}

// TestLiveRelations: the descriptions on the code of a real release: which
// list, by which key, with which filters each class names, and the classes
// whose options name nothing or come from the backend (configd actions,
// device hooks).
func TestLiveRelations(t *testing.T) {
	if _, err := os.Stat(liveApp); err != nil {
		if os.Getenv("GOLDEN_REQUIRED") == "1" {
			t.Fatalf("%s not extracted", liveApp)
		}
		t.Skip("no fetched release in .cache")
	}
	ms, _, err := LoadAll(liveApp)
	if err != nil {
		t.Fatal(err)
	}
	find := func(class, path string) *Node {
		t.Helper()
		for _, m := range ms {
			if m.Class == class {
				if n := m.Find(path); n != nil {
					return n
				}
			}
		}
		t.Fatalf("%s %s not found", class, path)
		return nil
	}
	rel := func(r ...Relation) []Relation { return r }
	for _, c := range []struct {
		class, path string
		want        []Relation
	}{
		// a gateway by name, of the field's protocol
		{`OPNsense\Interfaces\NetworkInterface`, "interface.gateway", rel(Relation{Source: "OPNsense.Routing.Gateways", Items: "gateway_item", Key: "name", Filters: []Filter{NewFilter("ipprotocol", "/^inet$/")}})},
		{`OPNsense\Interfaces\NetworkInterface`, "interface.gatewayv6", rel(Relation{Source: "OPNsense.Routing.Gateways", Items: "gateway_item", Key: "name", Filters: []Filter{NewFilter("ipprotocol", "/^inet6$/")}})},
		// a CARP address by its uuid (Key mvc)
		{`OPNsense\OpenVPN\OpenVPN`, "Instances.Instance.carp_depend_on", rel(Relation{Source: "OPNsense.Interfaces.Vip", Items: "vip", Filters: []Filter{NewFilter("mode", "/^(carp)$/")}})},
		// an authority by refid; a revocation list, which no model serves
		{`OPNsense\OpenVPN\OpenVPN`, "Instances.Instance.ca", rel(Relation{Source: "OPNsense.Trust.Ca", Items: "ca", Key: "refid", Filters: []Filter{NewFilter("x509_extensions", not("ocsp"))}})},
		{`OPNsense\OpenVPN\OpenVPN`, "Instances.Instance.crl", rel(Relation{Config: "crl", Key: "refid"})},
		// the model's own server instances and the legacy servers
		{`OPNsense\OpenVPN\OpenVPN`, "Overwrites.Overwrite.servers", rel(Relation{Source: "OPNsense.OpenVPN.OpenVPN", Items: "Instances.Instance", Filters: []Filter{NewFilter("role", "/^server$/")}}, Relation{Config: "openvpn.openvpn-server", Key: "vpnid"})},
		// an alias by name, an assignment's network by name and its address by name + "ip"
		{`OPNsense\Firewall\Filter`, "rules.rule.source_net", rel(Relation{Source: aliases, Items: "aliases.alias", Key: "name", Filters: []Filter{NewFilter("type", not("port"))}},
			Relation{Source: interfaces, Items: "interface"}, Relation{Source: interfaces, Items: "interface", Suffix: "ip"})},
		// port aliases where EnableAlias is Y
		{`OPNsense\Firewall\Filter`, "rules.rule.destination_port", rel(Relation{Source: aliases, Items: "aliases.alias", Key: "name", Filters: []Filter{NewFilter("type", "/^port$/")}})},
		// assignments that are no group (the firewall's own class)
		{`OPNsense\Firewall\Group`, "ifgroupentry.members", rel(Relation{Source: interfaces, Items: "interface", Filters: []Filter{NewFilter("type", not("group"))}})},
		// the model's <Filters>, dynamic ones too (AllowDynamic Y)
		{`OPNsense\Firewall\Filter`, "rules.rule.interface", rel(Relation{Source: interfaces, Items: "interface", Filters: []Filter{NewFilter("if", "/^(?!lo0$).*/")}})},
		// groups and users by name, prefixed
		{`Deciso\Proxy\ACL`, "policies.policy.applies_on", rel(Relation{Source: authGroups, Items: "group", Key: "name", Prefix: "g:"}, Relation{Source: authUsers, Items: "user", Key: "name", Prefix: "u:"})},
		// the model's own pools
		{`OPNsense\IPsec\Swanctl`, "Connections.Connection.pools", rel(Relation{Source: "OPNsense.IPsec.Swanctl", Items: "Pools.Pool"})},
		// a group by gid
		{`OPNsense\Auth\User`, "user.group_memberships", rel(Relation{Source: authGroups, Items: "group", Key: "gid"})},
		// a gateway by name from the backend (gateways.php): all of them;
		// with -g also the groups; with -l not the disabled ones
		{`OPNsense\Routes\Route`, "route.gateway", rel(Relation{Source: gateways, Items: "gateway_item", Key: "name", Cache: 20})},
		{`OPNsense\Firewall\Filter`, "rules.rule.gateway", rel(Relation{Source: gateways, Items: "gateway_item", Key: "name", Cache: 20}, Relation{Source: gatewayGroups, Items: "gateway_group", Key: "name", Cache: 20})},
		{`OPNsense\Routing\GatewayGroups`, "gateway_group.item", rel(Relation{Source: gateways, Items: "gateway_item", Key: "name", Filters: []Filter{NewFilter("disabled", notEmpty)}, Cache: 20})},
		// values of the system: no relation, no gap
		{`OPNsense\Auth\User`, "user.shell", nil},
		{`OPNsense\Kea\KeaDhcpv4`, "options.option.code", nil},
		{`OPNsense\Core\Hasync`, "syncitems", nil},
		{`OPNsense\Proxy\Proxy`, "forward.acl.remoteACLs.blacklists.blacklist.filter", nil},
	} {
		n := find(c.class, c.path)
		if !reflect.DeepEqual(n.Relations, c.want) || gap.Has(n.Gaps, gap.ReferencesUnknown) {
			t.Errorf("%s %s:\n got %+v %v\nwant %+v", c.class, c.path, n.Relations, n.Gaps, c.want)
		}
	}
	// an assignment by name with the model's filters, not a dynamic one
	if n := find(`OPNsense\DHCRelay\DHCRelay`, "relays.interface"); len(n.Relations) != 1 || n.Relations[0].Source != interfaces ||
		n.Relations[0].Filters[len(n.Relations[0].Filters)-1] != NewFilter("internal_dynamic", notEmpty) || gap.Has(n.Gaps, gap.ReferencesUnknown) {
		t.Errorf("DHCRelay interface: %+v %v", n.Relations, n.Gaps)
	}
	// a port without EnableAlias names no alias
	if n := find(`OPNsense\Dnsmasq\Dnsmasq`, "domainoverrides.port"); n.Relations != nil || gap.Has(n.Gaps, gap.ReferencesUnknown) {
		t.Errorf("a port without aliases: %+v %v", n.Relations, n.Gaps)
	}
	// devices from the backend: what the hooks register by name, among
	// them VLANs, LAGGs and loopbacks (lo<deviceId>); a VLAN's parent takes
	// LAGGs, not GIF tunnels, and OpenVPN only in tap mode
	has := func(rels []Relation, r Relation) bool {
		return slices.ContainsFunc(rels, func(x Relation) bool { return reflect.DeepEqual(x, r) })
	}
	lagg := Relation{Source: "OPNsense.Interfaces.Lagg", Items: "lagg", Key: "laggif"}
	gif := Relation{Source: "OPNsense.Interfaces.Gif", Items: "gif", Key: "gifif"}
	// assign-opts keeps its answer 60 s: a new device is offered up to then
	cached := func(r Relation) Relation { r.Cache = 60; return r }
	if n := find(`OPNsense\Interfaces\NetworkInterface`, "interface.if"); !has(n.Relations, cached(lagg)) || !has(n.Relations, cached(gif)) ||
		!has(n.Relations, Relation{Source: "OPNsense.Interfaces.Loopback", Items: "loopback", Key: "deviceId", Prefix: "lo", Cache: 60}) || gap.Has(n.Gaps, gap.ReferencesUnknown) {
		t.Errorf("device of an assignment: %+v %v", n.Relations, n.Gaps)
	}
	tapClient := Relation{Source: "OPNsense.OpenVPN.OpenVPN", Items: "Instances.Instance", Key: "vpnid", Prefix: "ovpnc", Filters: []Filter{NewFilter("role", "/^client$/"), NewFilter("dev_type", "/^tap$/")}}
	if n := find(`OPNsense\Interfaces\Vlan`, "vlan.if"); !has(n.Relations, lagg) || has(n.Relations, gif) || !has(n.Relations, tapClient) || gap.Has(n.Gaps, gap.ReferencesUnknown) {
		t.Errorf("parent of a VLAN: %+v %v", n.Relations, n.Gaps)
	}
	// countries name nothing: no relation, no gap
	for _, m := range ms {
		var walk func(n *Node)
		walk = func(n *Node) {
			if strings.HasSuffix(n.Type, "CountryField") && (n.Relations != nil || gap.Has(n.Gaps, gap.ReferencesUnknown)) {
				t.Errorf("%s %s: a country names no entry: %+v %v", m.Class, n.Name, n.Relations, n.Gaps)
			}
			for _, c := range n.Children {
				walk(c)
			}
		}
		walk(m.Root)
	}
}
