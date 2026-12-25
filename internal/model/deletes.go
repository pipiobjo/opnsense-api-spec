// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// What a delete does with each field that names the deleted entry (ADR
// 0036). The base class's delBase refuses only where the class switches its
// check on, and that check looks for the uuid as text in fields directly in
// an entry of a model's list; a delete action's own code looks elsewhere: a
// gateway's delete for its name in the interface assignments, static routes
// and gateway groups, an alias's for its name in the fields of rules it
// lists, a certificate's for the refid as the whole text of any element.
// Some handle the referring entries (delete or clear them), the interface
// assignment's apply removes the rules on it. Each delete action with code
// of its own is a unit whose forms are reviewed, as the field classes
// (referents.go): the description of a reviewed form says, per check, which
// lists and fields it looks at and how it compares; a form nobody reviewed
// says nothing (gap in-use-unknown).

package model

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Effects of a delete on an entry whose field names the deleted one.
const (
	EffectRefused = "refused" // the firewall deletes nothing while the field names it
	EffectDeleted = "deleted" // the referring entry is deleted with it
	EffectCleared = "cleared" // the deleted entry is removed from the field
	EffectKept    = "kept"    // the field keeps naming an entry that is gone
)

// Rule: one check or handling of a delete's code. It applies to a field
// that names entries of the deleted list by Key (the relation's key: "" the
// entry's id, or the field of the entry such as "name" or "refid") and is
// found where the code looks: in an entry of one of Lists (configuration
// paths as the code names them, "nat.rule"; "*" any), in one of Fields
// (paths below the entry; none: any field) or a field named Leaf. Exact: the
// code compares the field's whole text, so a field holding several values
// matches only while the deleted entry is its only one; else it looks for
// the entry among the comma separated values (or, Contains, anywhere in the
// text). MVC: only a field directly in an entry of a model's list (what
// checkAndThrowValueInUse calls only_mvc). Except: lists left out.
type Rule struct {
	Effect   string
	Lists    []string
	Fields   []string
	Leaf     string
	Key      string
	Exact    bool
	Contains bool
	MVC      bool
	Except   []string
	// Else: the effect where the field holds other values too (the
	// assignment's apply removes the interface from a rule on several and
	// deletes a rule on it alone)
	Else string
	// Apply: the delete's apply does it, not the delete (the delete keeps
	// the reference until then)
	Apply bool
	// RefusesEmpty: a required field the clearing would leave empty makes
	// the delete refuse (os-relayd)
	RefusesEmpty bool
}

// DeleteCheck: what a delete action does. Base: it deletes through delBase,
// so the class's check applies (controller.DelRefuses); Rules: its own code,
// the first rule that applies to a field gives its effect; Referrers: the
// handling controller.referrers read from the code is part of it. Note:
// what the reader is told (a refusal not by field, such as a system user).
type DeleteCheck struct {
	Base      bool
	Rules     []Rule
	Referrers bool
	Note      string
}

// BaseRule: the check of delBase where the class switches it on
// (checkAndThrowSafeDelete -> checkAndThrowValueInUse($uuid, true, true)):
// the uuid anywhere in the text of a field directly in an entry of a model's
// list.
var BaseRule = Rule{Effect: EffectRefused, Lists: []string{"*"}, Contains: true, MVC: true}

// deleteRef: a delete action with code of its own. deps: code it relies on
// ("class::method", lower case) besides its own body; forms: reviewed forms
// (hash -> releases); check: what it does; alt: forms whose description
// differs.
type deleteRef struct {
	deps  []string
	forms map[string]string
	check DeleteCheck
	alt   map[string]DeleteCheck
	// source: the unit ("class::method") whose list literals the rules
	// read (a rule's Lists fromCode, more); they do not count for the
	// form, so a list upstream extends needs no review
	source string
	more   func(code string) []Rule
}

const (
	apiBase     = `opnsense\base\apimutablemodelcontrollerbase`
	ctlNS       = `opnsense\`
	plainDelete = `^\{ return \$this->delBase\(['"][\w.]+['"], \$\w+\); \}$`
)

var plainDeleteRe = regexp.MustCompile(plainDelete)

// the base class's delete: delBase and its check (BaseRule)
var baseDelete = &checker{methods: []string{"delbase", "checkandthrowsafedelete", "checkandthrowvalueinuse"}, forms: forms(
	"c3c4b536bcaa32ed", "25.7-26.1.2", "6e55102019ef0009", "26.1.3-26.1.10", "118636f312615ba1", "26.1.11-26.7.10", "24c58cf5df8e646f", "26.7.11")}

// fromCode: a rule's Lists are the lists the code of deleteRef.source names
const fromCode = "<code>"

// listLiteral: an array of quoted names (['nat', 'outbound', 'rule'])
const listLiteral = `\[\s*'[\w-]+'(?:\s*,\s*'[\w-]+')*\s*\]`

var listLiteralRe = regexp.MustCompile(listLiteral)

// listStatementRe: what literalLists reads, with the statement around it
// ($sources[] = [[..], [..]]; or a literal array of such arrays), left out
// of the form
var listStatementRe = regexp.MustCompile(`(?:\$\w+\[\]\s*=\s*)?(?:\[(?:\s*` + listLiteral + `\s*,?)+\s*\]|` + listLiteral + `)\s*;?`)

// literalLists: the arrays of quoted names in code, each joined by dots
func literalLists(code string) []string {
	var out []string
	for _, l := range listLiteralRe.FindAllString(code, -1) {
		var parts []string
		for _, p := range strings.Split(strings.Trim(l, "[] \t\n"), ",") {
			parts = append(parts, strings.Trim(strings.TrimSpace(p), "'"))
		}
		out = append(out, strings.Join(parts, "."))
	}
	return out
}

// in the interface assignments (interfaces.<name>.if) by device
func assignedDevice(key string) Rule {
	return Rule{Effect: EffectRefused, Lists: []string{"interfaces"}, Fields: []string{"if"}, Key: key, Exact: true}
}

// Alias::getAliasSource: pairs of a list and the field of its entries that
// names aliases ([['nat', 'rule'], ['source', 'network']]); whereUsed also
// looks at the content of the other aliases
func aliasSources(code string) []Rule {
	out := []Rule{{Effect: EffectRefused, Lists: []string{"OPNsense.Firewall.Alias.aliases.alias"}, Fields: []string{"content"}, Key: "name"}}
	ls := literalLists(code)
	for i := 0; i+1 < len(ls); i += 2 {
		out = append(out, Rule{Effect: EffectRefused, Lists: []string{ls[i]}, Fields: []string{ls[i+1]}, Key: "name"})
	}
	return out
}

// deleteRefs by "class::method" (lower case). The forms are the hashes of
// the code reviewed for the releases named; TestForms lists the forms of
// each release.
var deleteRefs = map[string]*deleteRef{
	// gateway: by name in interfaces.<name>.gateway (not gatewayv6), the
	// items of the gateway groups, static routes
	ctlNS + `routing\api\settingscontroller::delgatewayaction`: {forms: forms("2d99e4cbba6cc759", "25.7-26.1.11", "2b3d4514ff761375", "26.7-26.7.11"),
		deps: []string{`opnsense\routing\gatewaygroups::gatewaygroupsbygateway`, `opnsense\routing\gatewaygroups::gatewaysingroup`},
		check: DeleteCheck{Base: true, Rules: []Rule{
			{Effect: EffectRefused, Lists: []string{"interfaces"}, Fields: []string{"gateway"}, Key: "name", Exact: true},
			{Effect: EffectRefused, Lists: []string{"gateways.gateway_group"}, Fields: []string{"item", "item2", "item3", "item4", "item5"}, Key: "name"},
			{Effect: EffectRefused, Lists: []string{"staticroutes.route"}, Fields: []string{"gateway"}, Key: "name", Exact: true},
		}}},
	// gateway group: any element named gateway whose text is its name
	ctlNS + `routing\api\groupsettingscontroller::delaction`: {forms: forms("373a390a38d120aa", "26.7-26.7.11"),
		check: DeleteCheck{Base: true, Rules: []Rule{{Effect: EffectRefused, Lists: []string{"*"}, Leaf: "gateway", Key: "name", Exact: true}}}},
	// interface assignment: refused by groups, bridges, GRE and GIF tunnels
	// on it, and while locked; its apply (reconfigure, cleanRules) deletes
	// the rules on it alone and removes it from the others
	ctlNS + `interfaces\api\assignmentcontroller::delitemaction`: {forms: forms("2ff001baafcd7b5d", "26.7-26.7.4", "0dd58327c55566a3", "26.7.5", "ea1de45ee4f5f08e", "26.7.6-26.7.9", "e9e74302cfd76b42", "26.7.10-26.7.11"),
		deps:   []string{ctlNS + `interfaces\api\assignmentcontroller::cleanrules`, ctlNS + `interfaces\api\assignmentcontroller::reconfigureaction`},
		source: ctlNS + `interfaces\api\assignmentcontroller::cleanrules`,
		check: DeleteCheck{Base: true, Note: "refused while the assignment is locked", Rules: []Rule{
			{Effect: EffectRefused, Lists: []string{"ifgroups.ifgroupentry"}, Fields: []string{"members"}},
			{Effect: EffectRefused, Lists: []string{"bridges.bridged"}, Fields: []string{"members"}},
			{Effect: EffectRefused, Lists: []string{"gres.gre"}, Fields: []string{"if"}},
			{Effect: EffectRefused, Lists: []string{"gifs.gif"}, Fields: []string{"if"}},
			{Effect: EffectDeleted, Else: EffectCleared, Apply: true, Lists: []string{fromCode}, Fields: []string{"interface"}},
		}}},
	ctlNS + `interfaces\api\vlansettingscontroller::delitemaction`: {forms: forms("140f5e619bc058fb", "25.7-26.1.8", "43c65e0985d1fe8c", "26.1.9-26.7.11"),
		deps: []string{ctlNS + `interfaces\api\vlansettingscontroller::interfaceassigned`},
		check: DeleteCheck{Base: true, Rules: []Rule{
			{Effect: EffectRefused, Lists: []string{"vlans.vlan"}, Fields: []string{"if"}, Key: "vlanif", Exact: true},
			assignedDevice("vlanif"),
		}}},
	ctlNS + `interfaces\api\bridgesettingscontroller::delitemaction`:   {forms: forms("05e214d2fb899f9e", "25.7-26.1.6", "35bce5e6c3cd4f02", "26.1.7-26.7.9", "0b8d0ae454287ddb", "26.7.10", "66bfe90484918a77", "26.7.11"), check: DeleteCheck{Base: true, Rules: []Rule{assignedDevice("bridgeif")}}},
	ctlNS + `interfaces\api\gifsettingscontroller::delitemaction`:      {forms: forms("cff9109002c26e31", "25.7-26.1.6", "3d9058b4fa9b1102", "26.1.7-26.1.8", "b339ec5a805e8a3f", "26.1.9-26.7.2", "a492098f8f8f27ca", "26.7.3-26.7.9", "7f35118e261706ae", "26.7.10-26.7.11"), check: DeleteCheck{Base: true, Rules: []Rule{assignedDevice("gifif")}}},
	ctlNS + `interfaces\api\gresettingscontroller::delitemaction`:      {forms: forms("cad276555ec04d38", "25.7-26.1.6", "0618f425f0c2ae40", "26.1.7-26.1.8", "fc239c0ecea0a5eb", "26.1.9-26.7.2", "2977b019b2da8dbb", "26.7.3-26.7.9", "c5c804d23ec6b7ba", "26.7.10-26.7.11"), check: DeleteCheck{Base: true, Rules: []Rule{assignedDevice("greif")}}},
	ctlNS + `interfaces\api\wirelesssettingscontroller::delitemaction`: {forms: forms("9ba11a9a1d536da8", "26.7.4-26.7.11"), check: DeleteCheck{Base: true, Rules: []Rule{assignedDevice("cloneif")}}},
	ctlNS + `interfaces\api\laggsettingscontroller::delitemaction`: {forms: forms("52cc3b10a11a2d8f", "25.7-26.1.6", "833206f242eaeefd", "26.1.7-26.1.8", "56ed45bbdf9ee132", "26.1.9-26.7.9", "fe06e4080d680eaf", "26.7.10-26.7.11"),
		check: DeleteCheck{Base: true, Rules: []Rule{assignedDevice("laggif"),
			{Effect: EffectRefused, Lists: []string{"vlans.vlan"}, Fields: []string{"if"}, Key: "laggif", Exact: true}}}},
	// virtual IP: its address as the text of any element of the legacy
	// outbound NAT rules and the port forwards; a CARP VIP while an IP alias
	// has its VHID
	ctlNS + `interfaces\api\vipsettingscontroller::delitemaction`: {forms: forms("8f7dc1a082d0d321", "25.7-26.1.8", "45a96d2739e37148", "26.1.9-26.7.11"),
		deps: []string{`opnsense\interfaces\vip::whereused`},
		check: DeleteCheck{Base: true, Note: "a CARP address is refused while an IP alias uses its VHID group", Rules: []Rule{
			{Effect: EffectRefused, Lists: []string{"nat.outbound.rule", "nat.rule"}, Key: "subnet", Exact: true},
		}}},
	ctlNS + `firewall\api\aliascontroller::delitemaction`: {forms: forms("d3811ecca5d60d9f", "25.7-26.1.8", "197d290a7b7b6628", "26.1.9-26.7.9", "175a75044cd22d55", "26.7.10-26.7.11"),
		deps:   []string{`opnsense\firewall\alias::whereused`, `opnsense\firewall\alias::searchconfig`, `opnsense\firewall\alias::getaliassource`},
		source: `opnsense\firewall\alias::getaliassource`, more: aliasSources,
		check: DeleteCheck{Base: true}},
	// interface group: by name in the rules' interface, network fields and
	// NAT target
	ctlNS + `firewall\api\groupcontroller::delitemaction`: {forms: forms("aec5771166d0fcd9", "25.7-26.1.11", "e6eddeb4817430ee", "26.7-26.7.1", "ae137eb2e79feb23", "26.7.2-26.7.10", "efae1111ce2e0bd2", "26.7.11"),
		deps:   []string{`opnsense\firewall\group::whereused`, `opnsense\firewall\group::ruleiterator`},
		source: `opnsense\firewall\group::ruleiterator`,
		// up to 26.1 the interface field and the legacy network fields only
		alt: map[string]DeleteCheck{"aec5771166d0fcd9": {Base: true, Rules: []Rule{
			{Effect: EffectRefused, Lists: []string{fromCode}, Fields: []string{"interface"}, Key: "ifname"},
			{Effect: EffectRefused, Lists: []string{fromCode}, Fields: []string{"source.network", "destination.network"}, Key: "ifname", Exact: true},
		}}},
		check: DeleteCheck{Base: true, Rules: []Rule{
			{Effect: EffectRefused, Lists: []string{fromCode}, Fields: []string{"interface", "source_net", "destination_net"}, Key: "ifname"},
			{Effect: EffectRefused, Lists: []string{fromCode}, Fields: []string{"source.network", "destination.network", "target"}, Key: "ifname", Exact: true},
		}}},
	ctlNS + `firewall\api\categorycontroller::delitemaction`: {forms: forms("2c8999dde2f8d415", "25.7-26.7.1", "6283673ee30c8934", "26.7.2-26.7.11"),
		deps:   []string{`opnsense\firewall\category::isused`, `opnsense\firewall\category::ruleiterator`},
		source: `opnsense\firewall\category::ruleiterator`,
		check: DeleteCheck{Base: true, Rules: []Rule{
			{Effect: EffectRefused, Lists: []string{fromCode}, Fields: []string{"category"}, Key: "name"},
		}}},
	// certificate: its refid as the whole text of any element, not in the
	// certificates nor the users
	ctlNS + `trust\api\certcontroller::delaction`: {forms: forms("1d5d1c2edf34402a", "25.7-26.1.2", "85cb107da5b1642d", "26.1.3-26.1.10", "d975503bd9f8ac04", "26.1.11-26.7.10", "3ab58052f996971e", "26.7.11"),
		deps: []string{apiBase + "::checkandthrowvalueinuse"},
		check: DeleteCheck{Base: true, Rules: []Rule{
			{Effect: EffectRefused, Lists: []string{"*"}, Key: "refid", Exact: true, Except: []string{"cert", "system.user"}},
		}}},
	ctlNS + `trust\api\cacontroller::delaction`: {forms: forms("a7e0c4b64bb75b08", "25.7-26.1.2", "8798b98379165f7b", "26.1.3-26.1.10", "22ce8afa638ca7d5", "26.1.11-26.7.10", "40bdafe5fe616fbc", "26.7.11"),
		deps: []string{apiBase + "::checkandthrowvalueinuse"},
		// up to 26.7.10 the delete does not look for its refid
		alt: map[string]DeleteCheck{"a7e0c4b64bb75b08": {Base: true}, "8798b98379165f7b": {Base: true}, "22ce8afa638ca7d5": {Base: true}},
		check: DeleteCheck{Base: true, Rules: []Rule{
			{Effect: EffectRefused, Lists: []string{"*"}, Key: "refid", Exact: true},
		}}},
	// handled by the code reader (controller.referrers)
	ctlNS + `ipsec\api\connectionscontroller::delconnectionaction`:    {forms: forms("b0ec52090bad08c2", "25.7-26.7.11"), check: DeleteCheck{Base: true, Referrers: true}},
	ctlNS + `unbound\api\settingscontroller::delhostoverrideaction`:   {forms: forms("95782158510f7bc9", "25.7-25.7.8", "87518f24374e6b3b", "25.7.9-26.7.11"), check: DeleteCheck{Base: true, Referrers: true}},
	ctlNS + `wireguard\api\clientcontroller::delclientaction`:         {forms: forms("c04b9c1618665354", "25.7-26.7.10", "1ff32c72126128dd", "26.7.11"), check: DeleteCheck{Base: true, Referrers: true}},
	ctlNS + `acmeclient\api\certificatescontroller::delaction`:        {forms: forms("fb3254bd838344d2", "25.7-26.7.11"), check: DeleteCheck{Base: true}},
	ctlNS + `bind\api\recordcontroller::delrecordaction`:              {forms: forms("dfbced40926bfaaa", "25.7-26.7.11"), check: DeleteCheck{Base: true}},
	ctlNS + `ipsec\api\keypairscontroller::delitemaction`:             {forms: forms("54cd7f99a5b43da1", "25.7-26.7.1", "259b49715a7aaa7c", "26.7.2-26.7.11"), check: DeleteCheck{Base: true}},
	ctlNS + `nginx\api\banscontroller::delbanaction`:                  {forms: forms("de5abb0cd424d177", "25.7-26.7.11"), check: DeleteCheck{Base: true}},
	ctlNS + `routes\api\routescontroller::delrouteaction`:             {forms: forms("1776f48688bb95eb", "25.7-26.7.11"), check: DeleteCheck{Base: true}},
	ctlNS + `wol\api\wolcontroller::delhostaction`:                    {forms: forms("33951f21c905e5c7", "25.7-26.7.11"), check: DeleteCheck{Base: true}},
	ctlNS + `nginx\api\settingscontroller::delipaclaction`:            {forms: forms("48f1215021a0f10e", "25.7-26.7.11"), deps: []string{`opnsense\nginx\nginx::find_ip_acl_uuids`, `opnsense\nginx\nginx::find_x_uuids`}, check: DeleteCheck{Base: true, Note: "deletes the entries of ip_acl_item its field data names"}},
	ctlNS + `nginx\api\settingscontroller::delsnifwdaction`:           {forms: forms("a63183074b23c3fb", "25.7-26.7.11"), deps: []string{`opnsense\nginx\nginx::find_sni_hostname_upstream_map_entry_uuids`, `opnsense\nginx\nginx::find_x_uuids`}, check: DeleteCheck{Base: true, Note: "deletes the entries of sni_hostname_upstream_map_item its field data names"}},
	ctlNS + `auth\api\groupcontroller::delaction`:                     {forms: forms("58bcc9cc03e7dcf8", "25.7-26.1.8", "d1309f1e1ceca6b1", "26.1.9-26.7.2", "f0ac8899ee3b5154", "26.7.3-26.7.11"), check: DeleteCheck{Base: true, Note: "a group of scope system is refused"}},
	ctlNS + `auth\api\usercontroller::delaction`:                      {forms: forms("a96cd3e092b13da3", "25.7-26.7.2", "69d0279f0349e8a8", "26.7.3-26.7.10", "fcb976944abf5d67", "26.7.11"), check: DeleteCheck{Base: true, Note: "a user of scope system and the user logged in are refused"}},
	ctlNS + `cron\api\settingscontroller::deljobaction`:               {forms: forms("05c7d4f80599961f", "25.7-26.1.6", "d033b89ea0be71c6", "26.1.7-26.1.8", "ef2a4da479e32833", "26.1.9-26.7.2", "0ec38ff37028e185", "26.7.3-26.7.11"), check: DeleteCheck{Base: true, Note: "a job a service registered is refused"}},
	ctlNS + `quagga\api\bgpcontroller::delaspathaction`:               quaggaGroup,
	ctlNS + `quagga\api\bgpcontroller::delcommunitylistaction`:        quaggaGroup,
	ctlNS + `quagga\api\bgpcontroller::delprefixlistaction`:           quaggaGroup,
	ctlNS + `quagga\api\bgpcontroller::delroutemapaction`:             quaggaGroup,
	ctlNS + `quagga\api\ospf6settingscontroller::delprefixlistaction`: quaggaGroup,
	ctlNS + `quagga\api\ospf6settingscontroller::delroutemapaction`:   quaggaGroup,
	ctlNS + `quagga\api\ospfsettingscontroller::delprefixlistaction`:  quaggaGroup,
	ctlNS + `quagga\api\ospfsettingscontroller::delroutemapaction`:    quaggaGroup,
	// own del without any check
	ctlNS + `freeradius\api\clientcontroller::delclientaction`:         {forms: forms("dd7f14c75ad5c2dc", "25.7-26.7.8", "d8f90d5ae2e4b9e5", "26.7.9-26.7.11")},
	ctlNS + `freeradius\api\ldapgroupcontroller::delldapgroupaction`:   {forms: forms("54eb4d227ef6a88d", "25.7.8-26.7.8", "034c0dfb52619db9", "26.7.9-26.7.11")},
	ctlNS + `freeradius\api\proxycontroller::delhomeserveraction`:      {forms: forms("430d4d4add8088bd", "25.7-26.7.8", "2795ca6deb552b20", "26.7.9-26.7.11")},
	ctlNS + `freeradius\api\proxycontroller::delhomeserverpoolaction`:  {forms: forms("e0832d2b40182bd7", "25.7-26.7.8", "dc1d8f3729d4c5a1", "26.7.9-26.7.11")},
	ctlNS + `freeradius\api\proxycontroller::delrealmaction`:           {forms: forms("a6771ec0d97c2774", "25.7-26.7.8", "713aacb0ea83823a", "26.7.9-26.7.11")},
	ctlNS + `freeradius\api\usercontroller::deluseraction`:             {forms: forms("af9a6338c7f07a13", "25.7-26.7.8", "045fbcb03fdf5c59", "26.7.9-26.7.11")},
	ctlNS + `ftpproxy\api\settingscontroller::delproxyaction`:          {forms: forms("f2327fe32c243f01", "25.7-26.7.11")},
	ctlNS + `siproxd\api\domaincontroller::deldomainaction`:            {forms: forms("7517d0b5d0c06f49", "25.7-26.7.11")},
	ctlNS + `siproxd\api\usercontroller::deluseraction`:                {forms: forms("497b7b5930a9bf3c", "25.7-26.7.11")},
	ctlNS + `tinc\api\settingscontroller::delhostaction`:               {forms: forms("f69068beb0839fdd", "25.7-26.7.11")},
	ctlNS + `tinc\api\settingscontroller::delnetworkaction`:            {forms: forms("d9f34f0401675234", "25.7-26.7.11")},
	ctlNS + `udpbroadcastrelay\api\settingscontroller::delrelayaction`: {forms: forms("a511579f855bea38", "25.7-26.7.11")},
	ctlNS + `zerotier\api\networkcontroller::delaction`:                {forms: forms("14480506ffb08ecc", "25.7-26.7.11")},
	ctlNS + `captiveportal\api\servicecontroller::deltemplateaction`:   {forms: forms("395d049c8859ca33", "25.7-25.7.2", "64da5b61c0dbad76", "25.7.3-26.1.11")},
	ctlNS + `auth\api\usercontroller::delapikeyaction`:                 {forms: forms("136cfe1a7bde48b6", "25.7-26.7.11")},
	// os-relayd: removes the deleted entry from the fields that name it;
	// a required one left empty refuses
	ctlNS + `relayd\api\settingscontroller::delaction`: {forms: forms("cf15af08124c8e49", "25.7-25.7.11", "7e26e1a0d4237f88", "26.1-26.7.11"),
		deps: []string{ctlNS + `relayd\api\settingscontroller::deleterelations`},
		check: DeleteCheck{Rules: []Rule{{Effect: EffectCleared, RefusesEmpty: true, Lists: []string{"*"},
			Fields: []string{"hosts", "transport_tablecheck", "backuptransport_tablecheck", "transport_table", "backuptransport_table", "protocol"}}}}},
}

// os-frr: refused while any entry of the same name (the group) is named,
// by uuid as delBase's check
var quaggaGroup = &deleteRef{
	forms: forms("7465d9bdfe5581e6", "26.7.7-26.7.10", "47131d6b9ff5e19a", "26.7.11", "07cb917e9c3391f9", "26.7.7-26.7.10", "0126d5ef95d177ca", "26.7.11", "39b733d947eec73d", "26.7.7-26.7.10", "074e167060d716b8", "26.7.11", "19c2c26ce9664350", "26.7.7-26.7.10", "a489a29145bbd70a", "26.7.11", "e16abb259198b172", "26.7.7-26.7.10", "2e82333b78a54d6d", "26.7.11", "24a140224809b6ae", "26.7.7-26.7.10", "8d52e7b0c0235a91", "26.7.11", "54223bc76a6820ed", "26.7.7-26.7.10", "25f15559fa1e3012", "26.7.11", "246a8f7532f56745", "26.7.7-26.7.10", "9f6392bd11b71521", "26.7.11"),
	deps:  []string{ctlNS + `quagga\api\quaggacontrollerbase::throwgroupinuse`, apiBase + "::checkandthrowvalueinuse"},
	check: DeleteCheck{Base: true, Note: "refused while another entry of the same name is named as well", Rules: []Rule{BaseRule}},
}

// DeleteCheck: what the delete action method of class does (both lower
// case, the method with its "action" suffix); form: the form of its code
// (or of delBase's for a plain one); ok: false where it is not described:
// a form nobody reviewed, or delBase's own form is not known.
func (t *TypeIndex) DeleteCheck(class, method string) (c *DeleteCheck, form string, ok bool) {
	body := t.methodCode[class][method]
	if body == "" {
		return nil, "", false
	}
	if plainDeleteRe.MatchString(normalize(body)) {
		f := t.form(apiBase, baseDelete)
		if baseDelete.forms[f] == "" {
			return nil, f, false
		}
		return &DeleteCheck{Base: true}, f, true
	}
	r, known := deleteRefs[class+"::"+method]
	if !known {
		return nil, t.form(class, &checker{methods: []string{method}}), false
	}
	form = t.deleteForm(class, method, r)
	if r.forms[form] == "" {
		return nil, form, false
	}
	chk := r.check
	if a, ok := r.alt[form]; ok {
		chk = a
	}
	if r.source != "" {
		cls, m, _ := strings.Cut(r.source, "::")
		code := t.methodCode[cls][m]
		chk.Rules = slices.Clone(chk.Rules)
		for i, rl := range chk.Rules {
			if slices.Equal(rl.Lists, []string{fromCode}) {
				chk.Rules[i].Lists = literalLists(code)
			}
		}
		if r.more != nil {
			chk.Rules = append(chk.Rules, r.more(code)...)
		}
	}
	return &chk, form, true
}

// deleteForm: the form of a described delete action's code, the list
// literals of its source left out.
func (t *TypeIndex) deleteForm(class, method string, r *deleteRef) string {
	ck := &checker{methods: []string{method}, deps: r.deps}
	if r.source != "" {
		ck.ignoreIn = map[string]*regexp.Regexp{r.source: listStatementRe}
	}
	return t.form(class, ck)
}

// deleteForms lists the forms of delBase and of every delete action with
// code of its own (one nobody described is NOT REVIEWED as well): a method
// del...action of an API controller that deletes (delBase or a list's del).
func (t *TypeIndex) deleteForms() []string {
	var out []string
	if t.code[apiBase] != "" {
		f := t.form(apiBase, baseDelete)
		out = append(out, fmt.Sprintf("delBase(in use) %s %s", f, orNotReviewed(baseDelete.forms[f])))
	}
	for class, ms := range t.methodCode {
		if !strings.Contains(class, `\api\`) {
			continue
		}
		for m, body := range ms {
			if !strings.HasPrefix(m, "del") || !strings.HasSuffix(m, "action") || plainDeleteRe.MatchString(normalize(body)) {
				continue
			}
			if !strings.Contains(body, "delBase(") && !deleteCallRe.MatchString(body) {
				continue
			}
			_, f, _ := t.DeleteCheck(class, m)
			note := ""
			if r := deleteRefs[class+"::"+m]; r != nil {
				note = r.forms[f]
			}
			out = append(out, fmt.Sprintf("%s::%s(delete) %s %s", strings.TrimPrefix(class, ctlNS), m, f, orNotReviewed(note)))
		}
	}
	return out
}

var deleteCallRe = regexp.MustCompile(`->\s*del\s*\(`)

func orNotReviewed(note string) string {
	if note == "" {
		return "NOT REVIEWED"
	}
	return note
}

// memoryLists: lists of a model that is not mounted (":memory:") and the
// configuration path its own code keeps them at: the interface assignments
// (NetworkInterface::serializeToConfig) under interfaces.<name>.
var memoryLists = map[string]string{
	`opnsense\interfaces\networkinterface#interface`: "interfaces",
}

// ConfigList: the configuration path of list items of model m as the code
// of other classes names it ("nat.rule", "OPNsense.Firewall.Filter.rules.rule");
// "" where the model is not kept in the configuration.
func ConfigList(m *Model, items string) string {
	if items == "" {
		return ""
	}
	if p, ok := memoryLists[strings.ToLower(m.Class)+"#"+items]; ok {
		return p
	}
	mount := strings.TrimLeft(m.Mount, "/")
	if mount == "" || strings.HasPrefix(m.Mount, ":") {
		return ""
	}
	if strings.HasSuffix(mount, "+") {
		// the model's root is the list's entry: /nat/rule+ with items rule
		mount = strings.TrimSuffix(mount, "+")
		if i := strings.LastIndexByte(mount, '/'); i >= 0 {
			mount = mount[:i]
		} else {
			mount = ""
		}
	}
	p := strings.ReplaceAll(mount, "/", ".")
	if p == "" {
		return items
	}
	return p + "." + items
}
