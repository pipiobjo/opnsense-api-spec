// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package model

import "strings"

// A field the model marks volatile is not stored under its own name. That does
// not mean that a value sent for it is lost: own code can store it elsewhere or
// use it. The model XML does not tell the three apart, so the two other kinds
// are listed here, each read in the PHP code. The contract test writes every
// remaining volatile field and fails when that has an effect (verify/inert.go),
// so a field missing here is found.

// storedElsewhere: "<class>#<path>" -> where the value is kept. Such a field
// takes a value and reads it back like any other.
var storedElsewhere = map[string]string{
	`opnsense\firewall\filter#general.snat_mode`:       "the outbound NAT mode of the configuration (nat.outbound.mode)",
	`opnsense\auth\user#user.group_memberships`:        "member of auth/group#group",
	`opnsense\wireguard\client#clients.client.servers`: "peers of wireguard/server#servers.server",
	`opnsense\quagga\general#daemons`:                  "enabled of each routing daemon",
	`opnsense\unbound\unbound#hosts.host.aliases`:      "unbound/settings#aliases.alias",
	`opnsense\interfaces\gif#gif.local-addr`:           "if or ipaddr",
	`opnsense\interfaces\gre#gre.local-addr`:           "if or ipaddr",
}

// inputs: what own code uses while it stores the entry, such as the data a
// certificate is issued with. A get shows what the result says, or nothing.
var inputs = map[string][]string{
	`opnsense\auth\user#user.`: {"scrambled_password"},
	`opnsense\trust\ca#ca.`: {"action", "key_type", "digest", "lifetime", "ocsp_uri", "country", "state", "city", "organization",
		"organizationalunit", "email", "commonname", "crt_payload", "prv_payload"},
	`opnsense\trust\cert#cert.`: {"action", "key_type", "digest", "lifetime", "cert_type", "private_key_location", "ocsp_uri", "country", "state", "city",
		"organization", "organizationalunit", "email", "commonname", "altnames_dns", "altnames_ip", "altnames_uri", "altnames_email",
		"crt_payload", "csr_payload", "prv_payload"},
}

// inputUsedBy: inputs that only some releases use, and the class whose code shows
// it. Up to 26.1 a certificate is issued without the OCSP address it was sent.
var inputUsedBy = map[string]string{
	`opnsense\trust\cert#cert.ocsp_uri`: `opnsense\trust\fieldtypes\certificatecontainerfield`,
}

// made: fields the model writes like a setting, but own code always fills: from
// the date, from the key next to them, from the name of the entry. A value sent is
// ignored, so they are read only (ServerSet). The contract test fails for a field
// that never takes a value and is not listed here.
var made = map[string]bool{
	`opnsense\auth\group#group.gid`:                                 true,
	`opnsense\auth\user#user.uid`:                                   true,
	`opnsense\bind\domain#domains.domain.serial`:                    true,
	`opnsense\core\firmware#plugins`:                                true,
	`opnsense\firewall\dnat#rule.associated-rule-id`:                true, // its class stores "" for whatever is sent
	`opnsense\interfaces\networkinterface#interface.identifier`:     true,
	`opnsense\interfaces\networkinterface#interface.pending_action`: true,
	`opnsense\ipsec\ipsec#keypairs.keypair.keysize`:                 true,
	`opnsense\ipsec\ipsec#keypairs.keypair.keyfingerprint`:          true,
}

// reviewVolatile sorts the volatile fields of m into the three kinds.
func reviewVolatile(m *Model, types *TypeIndex) {
	in := map[string]bool{}
	for prefix, names := range inputs {
		for _, n := range names {
			in[prefix+n] = true
		}
	}
	var walk func(n *Node, path string)
	walk = func(n *Node, path string) {
		for _, c := range n.Children {
			p := c.Name
			if path != "" {
				p = path + "." + c.Name
			}
			key := ClassKey(m.Class) + "#" + p
			if c.Kind == KindField && made[strings.ToLower(key)] {
				c.Discards = true
			}
			if c.Kind == KindField && c.Volatile {
				if where := storedElsewhere[key]; where != "" {
					c.Volatile, c.StoredIn = false, where
				} else {
					c.Input = in[key]
					if class := inputUsedBy[key]; class != "" && (types == nil || !strings.Contains(types.code[class], c.Name)) {
						c.Input = false
					}
				}
			}
			walk(c, p)
		}
	}
	if m.Root != nil && strings.Contains(m.Class, `\`) {
		walk(m.Root, "")
	}
}
