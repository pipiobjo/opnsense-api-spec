// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// classValues: for field classes whose checks the data does not describe
// (validation-unknown) a value those checks accept, read from the class. It
// confirms that the field stores and shows what it is sent; what else the
// class takes stays unknown.
var classValues = map[string]string{
	"AliasContentField":            "192.0.2.10", // of a new alias, whose type is host
	"AliasNameField":               "ct_name",
	"CustomPolicyField":            "ct-1",
	"DUIDField":                    "00:03:00:01:02:00:00:00:00:01",
	"Dhcp4RequestOptionsField":     "domain-name-servers\nntp-servers",
	"Dhcp4SendOptionsField":        "host-name \"ct1\"",
	"Dhcp6RequestOptionsField":     "domain-name-servers\nntp-servers",
	"Dhcp6SendOptionsField":        "ia-pd 0\nrapid-commit",
	"EmailField":                   "ct@example.com",
	"ExpiresField":                 "12/31/2030",
	"GroupNameField":               "ct_name",
	"HostnameField":                "ct-1", // a label: dnsmasq's class takes it as a host and as a domain
	"IKEAddressField":              "192.0.2.10",
	"JsonField":                    "e30=", // {} in Base64
	"KeaClasslessStaticRouteField": "198.51.100.0/24 - 192.0.2.1",
	"KeaOptionDataField":           "c0a80001", // hexadecimal, and a text
	"KeaPoolsField":                "192.0.2.100-192.0.2.110",
	"KeaStaticRoutesField":         "198.51.100.10,192.0.2.1",
	"LinkAddressField":             "192.0.2.11",
	"NetworkAliasField":            "192.0.2.0/24",
	"NetworkMappedField":           "192.0.2.0/24",
	"OriginField":                  "https://ct1.example.com",
	"PortListField":                "9999,443",
	"RemoteHostField":              "ct-1.example.com:1194",
	"ServiceTypeField":             "_ipp._tcp,_http._tcp",
	"StoreB64Field":                "contract test",
	"StrictTextField":              "ct-1", // a mask Go cannot run
	"TextField":                    "ct-1",
	"VPNIdField":                   "77",
	"UsernameField":                "ct-name",
}

// classValue: classValues for n, "" where its checks are
// described. Where its class converts what it stores, the value is in the form it
// is stored in, so that it reads back as sent.
func classValue(n *model.Node) string {
	if !gap.Has(n.Gaps, gap.ValidationUnknown) && !gap.Has(n.Gaps, gap.CustomWrite) {
		return ""
	}
	return classValues[strings.TrimPrefix(n.Type, ".\\")]
}
