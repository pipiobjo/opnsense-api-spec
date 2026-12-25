// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Which entries a field names, where its class builds the options at run
// time instead of the model XML naming a list (ModelRelationField). Such a
// class reads the configuration or another model and keys each option by
// something of the entry: an interface assignment by its name (opt1), a
// gateway by its name, a certificate by its refid, a virtual IP by its
// address or its uuid. The forms of their code are reviewed like the
// checks (validation.go): a form nobody reviewed keeps the description,
// marked unreviewed until the contract test confirms it (Relation.Unreviewed,
// ADR 0018). A class without a description leaves the gap
// references-unknown; options from the backend (configd actions, device
// hooks) are described in backend.go.

package model

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
)

// referent: a class that sets its options at run time, reviewed for which
// entries they are.
type referent struct {
	// the code a form is computed over, as checker
	methods []string
	deps    []string
	forms   map[string]string
	// apply: the lists whose entries the field offers with its settings;
	// an error: options the description cannot place (with what it could)
	apply func(s settings) ([]Relation, error)
	// alt: the description of a reviewed form that differs from apply
	alt map[string]func(s settings) ([]Relation, error)
}

func (r *referent) checker() *checker { return &checker{methods: r.methods, deps: r.deps} }

// Lists the classes name entries of. Source "" is the field's own model
// (getParentModel()), set by Parse.
const (
	interfaces  = "OPNsense.Interfaces.NetworkInterface" // keyed by the assignment's name: wan, lan, opt1
	aliases     = "OPNsense.Firewall.Alias"
	authGroups  = "OPNsense.Auth.Group"
	authUsers   = "OPNsense.Auth.User"
	notEmpty    = `/^0?$/` // PHP's empty() of a string: "" or "0"
	authFactory = `opnsense\auth\authenticationfactory`
)

// not: the value differs from v (a comparison $x != 'v' as a filter).
func not(v string) string { return "/^(?!" + regexp.QuoteMeta(v) + "$)/" }

// filter builds a Filter from a PHP pattern.
func filter(field, php string) Filter {
	p, _ := GoSearch(php)
	return Filter{Field: field, PHP: php, Pattern: p}
}

// names nothing: the options are fixed values, values of the system or of
// a backend that are no entries of a list
func nothing(settings) ([]Relation, error) { return nil, nil }

// referents by class; TestForms lists the forms of each release.
var referents = map[string]*referent{
	// every assignment of the configuration's interfaces, by its name;
	// <filters> match the assignment's elements (a missing one as "0"),
	// AllowDynamic Y adds the dynamic ones (internal_dynamic), S those
	// with an address
	baseNS + "interfacefield": {methods: []string{"actionpostloadingevent", "setfilters", "setaddparentdevices", "setallowdynamic", "getconfiglagginterfaces", "getconfigvlaninterfaces"},
		forms: forms("80ed005dd70b2ddf", "25.7-26.1.1", "ff0af391a95fab46", "26.1.2-26.1.3", "0b8e63658d72a504", "26.1.4-26.7 (setStaticOptions)"), apply: func(s settings) ([]Relation, error) {
			rel := Relation{Source: interfaces, Items: "interface", Filters: s.n.xmlFilters}
			var err error
			switch v, _ := s.xml("AllowDynamic"); strings.ToUpper(strings.TrimSpace(v)) {
			case "Y":
			case "S":
				err = errors.New("AllowDynamic S offers a dynamic assignment only with an address, a rule over two fields")
			default:
				rel.Filters = append(rel.Filters, filter("internal_dynamic", notEmpty))
			}
			if s.flag("AddParentDevices", "internalAddParentDevices", false) {
				err = errors.Join(err, errors.New("AddParentDevices also offers the parent devices of LAGGs and VLANs, which may be a LAGG's or VLAN's device"))
			}
			return []Relation{rel}, err
		}},
	// assignments that are not interface groups
	`opnsense\firewall\fieldtypes\interfacefield`: {methods: []string{"actionpostloadingevent"}, forms: forms("3822f46b6983d30e", "25.7-26.1.8", "8147cc19cc9441b4", "26.1.9-26.7 (sorted)"),
		apply: func(settings) ([]Relation, error) {
			return []Relation{{Source: interfaces, Items: "interface", Filters: []Filter{filter("type", not("group"))}}}, nil
		}},
	`opnsense\interfaces\fieldtypes\vipinterfacefield`: {methods: []string{"actionpostloadingevent"}, forms: forms("8d36958a8b60a53c", "25.7-26.7"),
		apply: func(settings) ([]Relation, error) {
			return []Relation{{Source: interfaces, Items: "interface", Filters: []Filter{filter("if", not("enc0")), filter("type", not("group"))}}}, nil
		}},
	`opnsense\interfaces\fieldtypes\bridgememberfield`: {methods: []string{"actionpostloadingevent"}, forms: forms("23f3b1a77f473b1a", "25.7-26.7.9 (str_starts_with with its arguments swapped, see alt)", "b3afb8a62643b635", "26.7.10-26.7"),
		apply: func(settings) ([]Relation, error) {
			return []Relation{{Source: interfaces, Items: "interface", Filters: []Filter{filter("if", `/^(?!gre|lo)/`), filter("virtual", notEmpty)}}}, nil
		},
		// str_starts_with('gre', $node->if): only a device that "gre" or
		// "lo" starts with is left out, GRE and loopback devices are offered
		alt: map[string]func(settings) ([]Relation, error){"23f3b1a77f473b1a": func(settings) ([]Relation, error) {
			return []Relation{{Source: interfaces, Items: "interface", Filters: []Filter{filter("if", `/^(?!(g|gr|gre|l|lo)$)/`), filter("virtual", notEmpty)}}}, nil
		}}},
	// assignments that are not virtual, and the legacy OpenVPN servers and
	// clients as ovpns<vpnid> / ovpnc<vpnid>
	`opnsense\unbound\fieldtypes\unboundinterfacefield`: {methods: []string{"actionpostloadingevent"}, forms: forms("03b16ae641a14696", "25.7-26.1.7", "cbcc44c30b441b65", "26.1.8-26.7 (no openvpn section)"),
		apply: func(settings) ([]Relation, error) {
			return []Relation{
				{Source: interfaces, Items: "interface", Filters: []Filter{filter("virtual", notEmpty)}},
				{Config: "openvpn.openvpn-client", Key: "vpnid", Prefix: "ovpnc"},
				{Config: "openvpn.openvpn-server", Key: "vpnid", Prefix: "ovpns"},
			}, nil
		}},
	// the gateways of the protocol (setProtocol, inet by default), by name
	`opnsense\interfaces\fieldtypes\gatewayfield`: {methods: []string{"actionpostloadingevent", "setprotocol"}, forms: forms("4524df0d0370ce31", "26.7.6-26.7"),
		apply: func(s settings) ([]Relation, error) {
			proto, ok := s.xml("Protocol")
			if !ok {
				proto, _ = s.t.prop(s.chain, "protocol")
			}
			return []Relation{{Source: "OPNsense.Routing.Gateways", Items: "gateway_item", Key: "name",
				Filters: []Filter{filter("ipprotocol", "/^"+regexp.QuoteMeta(proto)+"$/")}}}, nil
		}},
	`opnsense\firewall\fieldtypes\categoryfield`: {methods: []string{"actionpostloadingevent"}, forms: forms("0f839f688996ac9f", "26.1-26.7"),
		apply: func(settings) ([]Relation, error) {
			return []Relation{{Source: "OPNsense.Firewall.Category", Items: "categories.category", Key: "name"}}, nil
		}},
	// the legacy schedules with a name; no model
	`opnsense\firewall\fieldtypes\schedulefield`: {methods: []string{"actionpostloadingevent"}, forms: forms("9d230816d2e0e2f7", "25.7-26.7"),
		apply: func(settings) ([]Relation, error) {
			return []Relation{{Config: "schedules.schedule", Key: "name"}}, nil
		}},
	baseNS + "authgroupfield": {methods: []string{"actionpostloadingevent"}, forms: forms("4547c94210a64d1f", "25.7-26.1.4", "ee6be709e7bae29d", "26.1.5-26.7 (setStaticOptions)"),
		apply: func(settings) ([]Relation, error) {
			return []Relation{{Source: authGroups, Items: "group", Key: "gid"}}, nil
		}},
	`opnsense\auth\fieldtypes\groupmembershipfield`: {methods: []string{"actionpostloadingevent"}, forms: forms("9ff1574cf8af4ba9", "25.7-26.7"),
		apply: func(settings) ([]Relation, error) {
			return []Relation{{Source: authGroups, Items: "group", Key: "gid"}}, nil
		}},
	`opnsense\auth\fieldtypes\memberfield`: {methods: []string{"actionpostloadingevent"}, forms: forms("11561c1e8f79065a", "25.7-26.7.7", "e8b3c1523241f704", "26.7.8-26.7 (names of a shared uid joined)"),
		apply: func(settings) ([]Relation, error) {
			return []Relation{{Source: authUsers, Items: "user", Key: "uid"}}, nil
		}},
	// groups as g:<name>, users as u:<name>
	`deciso\proxy\fieldtypes\usergroupfield`: {methods: []string{"actionpostloadingevent", "optionsetid"}, forms: forms("8c4178df29f71c84", "25.7-26.7"),
		apply: func(settings) ([]Relation, error) {
			return []Relation{{Source: authGroups, Items: "group", Key: "name", Prefix: "g:"}, {Source: authUsers, Items: "user", Key: "name", Prefix: "u:"}}, nil
		}},
	// by refid: certificates, authorities without OCSP signing ones, or
	// revocation lists (no model); setType: trim(strtolower), cert else
	baseNS + "certificatefield": {methods: []string{"actionpostloadingevent", "settype"}, forms: forms("a7bf3be92108d38f", "25.7-25.7.1", "ef8225c380a84ab3", "25.7.2-26.1.3", "24e97c8d92beeb10", "26.1.4-26.7 (setStaticOptions)"),
		apply: func(s settings) ([]Relation, error) {
			v, _ := s.xml("Type")
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "ca":
				return []Relation{{Source: "OPNsense.Trust.Ca", Items: "ca", Key: "refid", Filters: []Filter{filter("x509_extensions", not("ocsp"))}}}, nil
			case "crl":
				return []Relation{{Config: "crl", Key: "refid"}}, nil
			}
			return []Relation{{Source: "OPNsense.Trust.Cert", Items: "cert", Key: "refid"}}, nil
		}},
	// the virtual IPs whose mode is in Type ("*": all), by address, or by
	// uuid with Key mvc (setKey: strtolower)
	baseNS + "virtualipfield": {methods: []string{"actionpostloadingevent", "settype", "setkey"}, forms: forms("3a13d0d9d916010e", "25.7-26.1.4", "4952c09bc5db1e2e", "26.1.5-26.7 (setStaticOptions)"),
		apply: func(s settings) ([]Relation, error) {
			rel := Relation{Source: "OPNsense.Interfaces.Vip", Items: "vip", Key: "subnet"}
			if k, _ := s.xml("Key"); strings.ToLower(k) == "mvc" {
				rel.Key = ""
			}
			if t, ok := s.xml("Type"); ok && t != "*" {
				var alts []string
				for _, m := range strings.Split(t, ",") {
					alts = append(alts, regexp.QuoteMeta(m))
				}
				rel.Filters = []Filter{filter("mode", "/^("+strings.Join(alts, "|")+")$/")}
			}
			return []Relation{rel}, nil
		}},
	// aliases other than port aliases, by name; the assignments' networks
	// (their name) and addresses (name + "ip", for those without the
	// element virtual: not a filter on the value, so it is left out);
	// besides any, (self), addresses and networks
	baseNS + "networkaliasfield": {methods: []string{"actionpostloadingevent"}, forms: forms("1ed0686f4bfa58e8", "25.7-25.7.10 (strpos port: only the type port contains it)", "cd2a111920c72f4d", "25.7.11-26.1.4", "2bddbe4f51d69abb", "26.1.5-26.7 (setStaticOptions)"),
		apply: func(settings) ([]Relation, error) {
			return []Relation{
				{Source: aliases, Items: "aliases.alias", Key: "name", Filters: []Filter{filter("type", not("port"))}},
				{Source: interfaces, Items: "interface"},
				{Source: interfaces, Items: "interface", Suffix: "ip"},
			}, nil
		}},
	// with EnableAlias the port aliases, by name; besides ports and service
	// names
	baseNS + "portfield": {methods: []string{"actionpostloadingevent", "setenablealias"}, forms: forms("4bc18c848f17f7ac", "25.7-25.7.10 (strpos port: only the type port contains it)", "82cf8374a7df9419", "25.7.11-26.1.2", "2bd91ab7828242ff", "26.1.3-26.7.5", "cf2b3c59a1256190", "26.7.6-26.7"),
		apply: func(s settings) ([]Relation, error) {
			if !s.flag("EnableAlias", "enableAlias", false) {
				return nil, nil
			}
			return []Relation{{Source: aliases, Items: "aliases.alias", Key: "name", Filters: []Filter{filter("type", "/^port$/")}}}, nil
		}},
	// legacy servers by vpnid, and the model's own server instances
	`opnsense\openvpn\fieldtypes\openvpnserverfield`: {methods: []string{"actionpostloadingevent"}, forms: forms("17441f7e626c7da3", "25.7-26.7"),
		apply: func(settings) ([]Relation, error) {
			return []Relation{{Items: "Instances.Instance", Filters: []Filter{filter("role", "/^server$/")}}, {Config: "openvpn.openvpn-server", Key: "vpnid"}}, nil
		}},
	// the model's own pools, and radius
	`opnsense\ipsec\fieldtypes\poolsfield`: {methods: []string{"actionpostloadingevent"}, forms: forms("c474158f06cb3389", "25.7-26.7"),
		apply: func(settings) ([]Relation, error) {
			return []Relation{{Items: "Pools.Pool"}}, nil
		}},
	// Local Database and the configured servers by name (<filters> on
	// their settings); with Service also that service's single sign-on
	// providers
	baseNS + "authenticationserverfield": {methods: []string{"actionpostloadingevent", "setfilters", "setservice"},
		deps: []string{authFactory + "::listservers"}, forms: forms("0854d2ec7b51513d", "25.7-26.1.4", "6cf5f142fdc8b4dd", "26.1.5-26.7 (setStaticOptions)"),
		apply: func(s settings) ([]Relation, error) {
			rels := []Relation{{Config: "system.authserver", Key: "name", Filters: s.n.xmlFilters}}
			if v, ok := s.xml("Service"); ok && v != "" {
				return rels, fmt.Errorf("Service %s also offers its single sign-on providers, which their own classes list", v)
			}
			return rels, nil
		}},
	// the model's own VLANs, not QinQ ones, by device; besides the devices
	// of the running system (configd interface list ifconfig) other than
	// VLANs, loopback, enc, pflog, pfsync and point-to-point ones: of the
	// devices entries create, no GIF, GRE, PPP or IPsec ones, and OpenVPN
	// only in tap mode (measured on 26.7.11: wg, vxlan, tap, bridge, lagg
	// offered)
	`opnsense\interfaces\fieldtypes\vlaninterfacefield`: {methods: []string{"actionpostloadingevent"}, forms: forms("38e3f56c017c639e", "25.7-26.7.2", "c9fe0c097d58a981", "26.7.3-26.7 (bridges among the devices)"),
		apply: func(s settings) ([]Relation, error) {
			rels, err := s.t.configdRelations("interface list ifconfig", vlanParents)
			return append([]Relation{{Items: "vlan", Key: "vlanif", Filters: []Filter{filter("vlanif", `/^(?!qinq)/`)}}}, rels...), err
		}},
	// the devices an assignment can take (configd interface list assign-opts)
	`opnsense\interfaces\fieldtypes\devicefield`: {methods: []string{"actionpostloadingevent"}, forms: forms("ca82ab848d1bd385", "26.7-26.7"),
		apply: func(s settings) ([]Relation, error) {
			return s.t.configdRelations("interface list assign-opts", allDevices)
		}},
	// the devices of the running system (configd interface list ifconfig)
	`opnsense\diagnostics\fieldtypes\interfacefield`: {methods: []string{"actionpostloadingevent"}, forms: forms("6a06759124b3cd83", "25.7-26.7"),
		apply: func(s settings) ([]Relation, error) {
			return s.t.configdRelations("interface list ifconfig", allDevices)
		}},
	baseNS + "jsonkeyvaluestorefield": {methods: []string{"actionpostloadingevent"}, forms: forms("25ee48bcd9cd21ac", "25.7-25.7.3", "9b2a54edfc24f4b8", "25.7.4-25.7.6", "799a2ccde0106bc8", "25.7.7-26.7"),
		apply: func(s settings) ([]Relation, error) {
			if a, ok := s.xml("ConfigdPopulateAct"); ok && strings.TrimSpace(a) != "" {
				return s.t.configdRelations(a, allDevices)
			}
			if f, ok := s.xml("SourceFile"); ok && strings.TrimSpace(f) != "" {
				return s.t.fileRelations(strings.TrimSpace(f))
			}
			return nil, errors.New("it names neither a configd action nor a source file")
		}},
	// fixed values or values of the system, no entries
	`opnsense\auth\fieldtypes\privfield`:                {methods: []string{"actionpostloadingevent"}, forms: forms("60c5636ded537359", "25.7-26.7"), apply: nothing},                                      // ACL privileges
	baseNS + "configdactionsfield":                      {methods: []string{"actionpostloadingevent"}, forms: forms("ddb4518fea73f6a0", "25.7-26.1.4", "97a123bc89a04379", "26.1.5-26.7"), apply: nothing}, // backend actions
	baseNS + "countryfield":                             {methods: []string{"actionpostloadingevent"}, forms: forms("e44095bd16fb1199", "25.7-26.7"), apply: nothing},
	baseNS + "protocolfield":                            {methods: []string{"actionpostloadingevent"}, forms: forms("0feeb8204171880f", "25.7-25.7.11", "840f9fd8c0ec2fce", "26.1-26.1.3", "337dfef346362031", "26.1.4-26.7"), apply: nothing}, // /etc/protocols
	`opnsense\firewall\fieldtypes\tosfield`:             {methods: []string{"actionpostloadingevent"}, forms: forms("9296aa736ba66466", "25.7-26.7"), apply: nothing},
	`opnsense\ipsec\fieldtypes\ipsecproposalfield`:      {methods: []string{"actionpostloadingevent"}, forms: forms("5b1bc7598a4698c1", "25.7-26.7.3", "e764b178672d17a3", "26.7.4-26.7"), apply: nothing},
	`opnsense\ipsec\fieldtypes\charonloglevelfield`:     {methods: []string{"actionpostloadingevent"}, forms: forms("69e7dd685b9df224", "25.7-26.7"), apply: nothing},
	`opnsense\interfaces\fieldtypes\mediatypesfield`:    {methods: []string{"actionpostloadingevent"}, forms: forms("b572c1d092912afd", "26.7.6-26.7"), apply: nothing},
	`opnsense\interfaces\fieldtypes\lagginterfacefield`: {methods: []string{"actionpostloadingevent"}, forms: forms("89f6b2de3e5b4b43", "25.7-25.7.2", "0f30fa041ae8e3be", "25.7.3-26.7"), apply: nothing}, // physical devices only (is_physical)
	`opnsense\dyndns\fieldtypes\servicefield`:           {methods: []string{"actionpostloadingevent"}, forms: forms("232dd81dc201463c", "25.7-26.7"), apply: nothing},                                      // DNS providers
	`opnsense\dyndns\fieldtypes\checkipfield`:           {methods: []string{"setoptionvalues"}, forms: forms("a298c7ea8c214c15", "25.7-26.7"), apply: nothing},                                             // the model's own option values
	`opnsense\ids\fieldtypes\policycontentfield`:        {methods: []string{"actionpostloadingevent"}, forms: forms("fe3953680da2d83d", "25.7-25.7.3", "fcaa1ce6210c6e67", "25.7.4-26.7"), apply: nothing}, // rule metadata
	`opnsense\tailscale\fieldtypes\exitnodefield`:       {methods: []string{"actionpostloadingevent"}, forms: forms("cbc875940a9ff901", "25.7-26.7"), apply: nothing},                                      // peers of the tailnet
}

// relations sets the relations of a field whose class builds its options
// at run time (none when the model XML names its lists), or the gap
// references-unknown.
func (t *TypeIndex) relations(chain []string, n *Node) {
	if len(n.Relations) > 0 {
		return
	}
	for _, c := range chain {
		if c == baseNS+"optionfield" || c == baseNS+"baselistfield" || c == baseNS+"modelrelationfield" {
			return
		}
		if !t.setsOptions[c] {
			continue
		}
		r, ok := referents[c]
		if !ok {
			n.Gaps = append(n.Gaps, gap.New(gap.ReferencesUnknown, "%s sets the options at run time; whether they name entries of a list is not reviewed", t.baseName(c)))
			return
		}
		var used []string
		f := t.form(c, r.checker())
		apply := r.apply
		if a, ok := r.alt[f]; ok {
			apply = a
		}
		rels, err := apply(settings{t, chain, n, c, &used})
		// a form nobody reviewed: the description is an assumption until
		// the contract test confirms it
		rels, err = t.reviewed(rels, err, r.forms[f] != "", t.baseName(c)+" "+f)
		n.Relations = rels
		if err != nil {
			n.Gaps = append(n.Gaps, gap.New(gap.ReferencesUnknown, "%s: %v", t.baseName(c), err))
		}
		return
	}
}

// ownSource sets the model class on relations to the field's own model
// (Source "").
func ownSource(n *Node, class string) {
	for i := range n.Relations {
		if n.Relations[i].Source == "" && n.Relations[i].Config == "" {
			n.Relations[i].Source = strings.ReplaceAll(class, `\`, ".")
		}
	}
	for _, c := range n.Children {
		ownSource(c, class)
	}
}
