// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package controller

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestReferrers: the delete actions of OPNsense 26.7.11 that handle the
// entries referring to the deleted one before delBase: Unbound deletes a
// host's aliases, IPsec a connection's locals, remotes and children,
// WireGuard removes a client from the servers' peers. Kea's delete of a
// subnet leaves it to delBase, which refuses while a reservation refers to
// the subnet.
func TestReferrers(t *testing.T) {
	for _, c := range []struct {
		file, action string
		want         []Referrer
	}{
		{"UnboundSettingsController.php", "delhostoverride", []Referrer{{Items: "aliases.alias", Field: "host", Effect: ReferrerDeleted}}},
		{"IPsecConnectionsController.php", "delconnection", []Referrer{
			{Items: "children.child", Field: "connection", Effect: ReferrerDeleted},
			{Items: "locals.local", Field: "connection", Effect: ReferrerDeleted},
			{Items: "remotes.remote", Field: "connection", Effect: ReferrerDeleted},
		}},
		{"WireguardClientController.php", "delclient", []Referrer{{Model: `OPNsense\Wireguard\Server`, Items: "servers.server", Field: "peers", Effect: ReferrerCleared}}},
		{"KeaDhcpv4Controller.php", "delsubnet", nil},
		{"UnboundSettingsController.php", "delhostalias", nil},
	} {
		b, err := os.ReadFile("testdata/referrers/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		cls := ParseFile(string(b), c.file)
		if len(cls) == 0 || cls[0].Actions[c.action] == nil {
			t.Fatalf("%s: no action %s", c.file, c.action)
		}
		if got := cls[0].Actions[c.action].Referrers; !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %s: %+v, want %+v", c.file, c.action, got, c.want)
		}
	}
}

// TestReferrersNeedTheirShape: a loop that only reads, a delBase on another
// key, or a list of another class whose instance the code does not show
// says nothing.
func TestReferrersNeedTheirShape(t *testing.T) {
	q := func(s string) string { return `X\` + s }
	for name, code := range map[string]string{
		"reads only":  `{ foreach ($this->getModel()->a->b->iterateItems() as $k => $n) { if ($n->f == $uuid) { $x[] = $k; } } return $this->delBase('c.d', $uuid); }`,
		"other key":   `{ foreach ($this->getModel()->a->b->iterateItems() as $k => $n) { if ($n->f == $uuid) { $this->delBase('a.b', $other); } } }`,
		"no instance": `{ foreach ($mdl->s->t->iterateItems() as $k => $n) { $n->p = implode(',', array_diff($p, $u)); } }`,
	} {
		if got := referrers(code, q); len(got) > 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// TestDelRefuses: the base class's delBase (26.7.11) checks for entries in
// use only where the controller sets $internalModelUseSafeDelete = true:
// Kea's DHCPv4 controller does and refuses, Unbound's does not. A class in
// between with its own delBase without the check refuses nothing.
func TestDelRefuses(t *testing.T) {
	load := func(files ...string) map[string]*Class {
		classes := map[string]*Class{}
		for _, f := range files {
			b, err := os.ReadFile("testdata/referrers/" + f)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range ParseFile(string(b), f) {
				classes[strings.ToLower(c.Name)] = c
			}
		}
		return classes
	}
	refuses := func(classes map[string]*Class) map[string]bool {
		out := map[string]bool{}
		for _, c := range Resolve(classes) {
			out[c.Module] = c.DelRefuses
		}
		return out
	}
	base := "ApiMutableModelControllerBase.php"
	got := refuses(load(base, "KeaDhcpv4Controller.php", "UnboundSettingsController.php"))
	if !got["kea"] || got["unbound"] {
		t.Errorf("refuses: %v, want kea only", got)
	}
	if got := refuses(load("KeaDhcpv4Controller.php")); got["kea"] {
		t.Error("refuses without a base class that checks")
	}
	classes := load(base, "KeaDhcpv4Controller.php")
	for _, c := range ParseFile(`<?php
namespace OPNsense\Base;
abstract class ApiMutableModelControllerBase extends ApiControllerBase
{
    protected static $internalModelUseSafeDelete = false;
    public function delBase($path, $uuid)
    {
        return $this->getModel()->getNodeByReference($path)->del($uuid);
    }
}
`, "Quiet.php") {
		classes[strings.ToLower(c.Name)] = c
	}
	if got := refuses(classes); got["kea"] {
		t.Error("refuses although delBase does not check")
	}
}

// TestRefusesInUse: delete actions whose own code calls
// checkAndThrowValueInUse before delBase (OPNsense 26.7.11 unless named):
// Trust's certificate and authority; the 25.7.11 authority has no check and
// deletes. The firewall alias (whereUsed by name), category (isUsed) and
// virtual IPs (whereUsed by address) check by another key than the uuid
// relation fields name them by, a VLAN's and a cron job's throws are other
// checks; Unbound's delete of a host override refuses nothing itself.
func TestRefusesInUse(t *testing.T) {
	for _, c := range []struct {
		file, action string
		want         bool
	}{
		{"TrustCertController.php", "del", true},
		{"TrustCaController.php", "del", true},
		{"TrustCaController-25.7.php", "del", false},
		{"FirewallAliasController.php", "delitem", false},
		{"FirewallCategoryController.php", "delitem", false},
		{"InterfacesVipSettingsController.php", "delitem", false},
		{"InterfacesVlanSettingsController.php", "delitem", false},
		{"CronSettingsController.php", "deljob", false},
		{"UnboundSettingsController.php", "delhostoverride", false},
		{"KeaDhcpv4Controller.php", "delsubnet", false},
	} {
		b, err := os.ReadFile("testdata/referrers/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		cls := ParseFile(string(b), c.file)
		if len(cls) == 0 || cls[0].Actions[c.action] == nil {
			t.Fatalf("%s: no action %s", c.file, c.action)
		}
		if got := cls[0].Actions[c.action].RefusesInUse; got != c.want {
			t.Errorf("%s %s: refuses in use %v, want %v", c.file, c.action, got, c.want)
		}
	}
}

// TestRefusesInUseNeedsItsShape: a check after delBase, a check by name
// (whereUsed, isUsed) with or without a throw, a throw alone, or a check
// without delBase says nothing.
func TestRefusesInUseNeedsItsShape(t *testing.T) {
	for name, code := range map[string]string{
		"after delBase":  `{ $r = $this->delBase('a', $uuid); $this->checkAndThrowValueInUse($x); return $r; }`,
		"no throw":       `{ $uses = $this->getModel()->whereUsed($n); return $this->delBase('a', $uuid); }`,
		"by name":        `{ if (!empty($this->getModel()->whereUsed($n))) { throw new UserException('x'); } return $this->delBase('a', $uuid); }`,
		"throw only":     `{ if ($locked) { throw new UserException('locked'); } return $this->delBase('a', $uuid); }`,
		"no delBase":     `{ $this->checkAndThrowValueInUse($x); return []; }`,
		"used after del": `{ $r = $this->delBase('a', $uuid); if ($this->getModel()->isUsed($n)) { throw new UserException('x'); } }`,
	} {
		if refusesInUse(code) {
			t.Errorf("%s: refuses in use", name)
		}
	}
}
