// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package model

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// TestDeleteCheck: a delete action that only calls delBase is delBase's
// check, where delBase's form is reviewed; an action with code of its own
// is described only in a reviewed form of its code; the list literals a
// description reads (deleteRef.source) do not count for the form and are
// read into the rules.
func TestDeleteCheck(t *testing.T) {
	ctl := `opnsense\demo\api\democontroller`
	idx := &TypeIndex{code: map[string]string{}, methodCode: map[string]map[string]string{}}
	idx.methodCode[apiBase] = map[string]string{"delbase": "{ base }", "checkandthrowsafedelete": "{ s }", "checkandthrowvalueinuse": "{ v }"}
	idx.code[apiBase] = "x"
	idx.methodCode[ctl] = map[string]string{
		"delitemaction":  "{\n  return $this->delBase('items.item', $uuid);\n}",
		"delotheraction": "{ if ($x) { throw new UserException('no'); } return $this->delBase('items.item', $uuid); }",
	}
	if c, f, ok := idx.DeleteCheck(ctl, "delitemaction"); ok || c != nil || f == "" {
		t.Errorf("plain delete with an unreviewed delBase: %v %q %v", c, f, ok)
	}
	base := idx.form(apiBase, baseDelete)
	baseDelete.forms[base] = "test"
	defer delete(baseDelete.forms, base)
	if c, _, ok := idx.DeleteCheck(ctl, "delitemaction"); !ok || !c.Base || len(c.Rules) > 0 {
		t.Errorf("plain delete: %+v %v", c, ok)
	}
	if c, f, ok := idx.DeleteCheck(ctl, "delotheraction"); ok || c != nil || f == "" {
		t.Errorf("own code nobody described: %+v %q %v", c, f, ok)
	}
	if _, _, ok := idx.DeleteCheck(ctl, "missingaction"); ok {
		t.Error("an action without code is described")
	}

	// a description that reads the lists of its source
	src := ctl + "::sources"
	key := ctl + "::delotheraction"
	ref := &deleteRef{deps: []string{src}, source: src, forms: map[string]string{},
		check: DeleteCheck{Base: true, Rules: []Rule{{Effect: EffectRefused, Lists: []string{fromCode}, Fields: []string{"interface"}}}},
		more: func(code string) []Rule {
			return []Rule{{Effect: EffectRefused, Lists: []string{"more"}, Fields: []string{strings.Join(literalLists(code), "|")}}}
		}}
	deleteRefs[key] = ref
	defer delete(deleteRefs, key)
	idx.methodCode[ctl]["sources"] = "{ $sources = [ ['filter', 'rule'], ['nat', 'outbound', 'rule'], ]; $sources[] = ['OPNsense', 'Firewall', 'Filter', 'rules', 'rule']; return $sources; }"
	f := idx.deleteForm(ctl, "delotheraction", ref)
	ref.forms[f] = "test"
	c, got, ok := idx.DeleteCheck(ctl, "delotheraction")
	lists := []string{"filter.rule", "nat.outbound.rule", "OPNsense.Firewall.Filter.rules.rule"}
	if !ok || got != f || !slices.Equal(c.Rules[0].Lists, lists) || c.Rules[1].Fields[0] != strings.Join(lists, "|") {
		t.Fatalf("lists from the code: %+v %v", c, ok)
	}
	if !slices.Equal(ref.check.Rules[0].Lists, []string{fromCode}) {
		t.Error("the table's rules were changed")
	}
	// another list keeps the form; other code changes it
	idx.methodCode[ctl]["sources"] = "{ $sources = [ ['filter', 'rule'], ]; $sources[] = ['nat', 'rule']; $sources[] = ['a', 'b']; return $sources; }"
	if _, f2, ok := idx.DeleteCheck(ctl, "delotheraction"); !ok || f2 != f {
		t.Errorf("a list changed the form: %q, want %q", f2, f)
	}
	idx.methodCode[ctl]["sources"] = "{ $sources = [ ['filter', 'rule'], ]; return array_reverse($sources); }"
	if _, _, ok := idx.DeleteCheck(ctl, "delotheraction"); ok {
		t.Error("other code kept the form")
	}
	// a form with a description of its own
	idx.methodCode[ctl]["sources"] = "{ $sources = [ ['filter', 'rule'], ]; return $sources; }"
	ref.alt = map[string]DeleteCheck{f: {Note: "alt"}}
	if c, _, ok := idx.DeleteCheck(ctl, "delotheraction"); !ok || c.Note != "alt" || c.Base {
		t.Errorf("alt: %+v %v", c, ok)
	}
}

// TestConfigList: where other code finds a model's list: below its mount
// (//OPNsense/Firewall/Filter + rules.rule), for a model kept on a legacy
// list without the list's own name (/nat/rule+ + rule = nat.rule), the
// interface assignments under interfaces; nowhere for a model in memory.
func TestConfigList(t *testing.T) {
	for _, c := range []struct {
		class, mount, items, want string
		staged                    *Staged
	}{
		{`OPNsense\Firewall\Filter`, "//OPNsense/Firewall/Filter", "rules.rule", "OPNsense.Firewall.Filter.rules.rule", nil},
		{`OPNsense\Firewall\DNat`, "/nat/rule+", "rule", "nat.rule", nil},
		{`OPNsense\Auth\User`, "/system/user+", "user", "system.user", nil},
		{`OPNsense\Trust\Cert`, "/cert+", "cert", "cert", nil},
		{`OPNsense\Firewall\Group`, "/ifgroups", "ifgroupentry", "ifgroups.ifgroupentry", nil},
		{`OPNsense\Interfaces\NetworkInterface`, ":memory:", "interface", "interfaces", &Staged{Items: "interface", Config: "interfaces"}},
		{`OPNsense\Interfaces\NetworkInterface`, ":memory:", "other", "", &Staged{Items: "interface", Config: "interfaces"}},
		{`OPNsense\Auth\ApiKey`, ":memory:", "keys.key", "", nil},
		{`OPNsense\Firewall\Filter`, "//OPNsense/Firewall/Filter", "", "", nil},
	} {
		if got := ConfigList(&Model{Class: c.class, Mount: c.mount, Staged: c.staged}, c.items); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.mount, c.items, got, c.want)
		}
	}
}

// TestLiveDeleteChecks: the descriptions on the sources of 26.7.7 (the
// golden release): every delete action with code of its own is reviewed;
// the gateway refuses by the IPv4 gateway of an assignment, the items of a
// gateway group and static routes; the firewall alias by the fields its
// sources name, read from the code; the certificate by its refid
// anywhere but in certificates and users; the authority, before 26.7.11, by
// nothing; the interface group, from 26.7, also by the MVC rules' networks.
func TestLiveDeleteChecks(t *testing.T) {
	if _, err := os.Stat(liveApp); err != nil {
		if os.Getenv("GOLDEN_REQUIRED") == "1" {
			t.Fatalf("%s not extracted", liveApp)
		}
		t.Skip("no fetched release in .cache")
	}
	_, idx, err := LoadAll(liveApp)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range idx.deleteForms() {
		if strings.HasSuffix(f, "NOT REVIEWED") {
			t.Errorf("not reviewed: %s", f)
		}
	}
	check := func(ctl, action string) *DeleteCheck {
		t.Helper()
		c, f, ok := idx.DeleteCheck(ctlNS+ctl, action)
		if !ok {
			t.Fatalf("%s %s: form %s not described", ctl, action, f)
		}
		return c
	}
	has := func(c *DeleteCheck, list, field, key string, exact bool) bool {
		return slices.ContainsFunc(c.Rules, func(r Rule) bool {
			return r.Effect == EffectRefused && slices.Contains(r.Lists, list) && slices.Contains(r.Fields, field) && r.Key == key && r.Exact == exact
		})
	}
	gw := check(`routing\api\settingscontroller`, "delgatewayaction")
	if !gw.Base || !has(gw, "interfaces", "gateway", "name", true) || has(gw, "interfaces", "gatewayv6", "name", true) ||
		!has(gw, "gateways.gateway_group", "item3", "name", false) || !has(gw, "staticroutes.route", "gateway", "name", true) {
		t.Errorf("gateway: %+v", gw)
	}
	alias := check(`firewall\api\aliascontroller`, "delitemaction")
	if !has(alias, "nat.rule", "source.network", "name", false) || !has(alias, "OPNsense.Firewall.Filter.snatrules.rule", "target", "name", false) ||
		!has(alias, "OPNsense.Firewall.Alias.aliases.alias", "content", "name", false) || has(alias, "staticroutes.route", "network", "name", false) {
		t.Errorf("alias: %+v", alias)
	}
	cert := check(`trust\api\certcontroller`, "delaction")
	if len(cert.Rules) != 1 || !cert.Rules[0].Exact || cert.Rules[0].Key != "refid" || !slices.Equal(cert.Rules[0].Except, []string{"cert", "system.user"}) {
		t.Errorf("certificate: %+v", cert)
	}
	if ca := check(`trust\api\cacontroller`, "delaction"); len(ca.Rules) != 0 || !ca.Base {
		t.Errorf("authority: %+v", ca)
	}
	grp := check(`firewall\api\groupcontroller`, "delitemaction")
	if !has(grp, "OPNsense.Firewall.Filter.rules.rule", "source_net", "ifname", false) || !has(grp, "nat.rule", "target", "ifname", true) {
		t.Errorf("interface group: %+v", grp)
	}
	asg := check(`interfaces\api\assignmentcontroller`, "delitemaction")
	apply := asg.Rules[len(asg.Rules)-1]
	if !apply.Apply || apply.Effect != EffectDeleted || apply.Else != EffectCleared || !slices.Contains(apply.Lists, "OPNsense.Firewall.Filter.snatrules.rule") || !slices.Contains(apply.Lists, "nat.rule") {
		t.Errorf("assignment apply: %+v", apply)
	}
}
