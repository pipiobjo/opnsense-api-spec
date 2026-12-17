// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// Condition: what must be true before the operation is called; without it the
// firewall refuses. It is about the settings Resource, or without Resource about
// the entry itself: Field has Value, or Field is a list that holds the value the
// entry has in its field Holds. When Resource is a list of entries ("#"), one of them
// has that value in Field, and in Match the same as the entry.
type Condition struct {
	Resource string `json:"resource,omitempty"`
	Field    string `json:"field"`
	Value    string `json:"value,omitempty"`
	Holds    string `json:"holds,omitempty"`
	Match    string `json:"match,omitempty"`
}

// conditions: endpoint -> its conditions, read in the PHP code. The contract test
// prepares nothing else before an operation (verify/conditions.go): one that is
// missing here makes the operation fail there, and one that is not true is found
// because the operation works without it.
var conditions = map[string][]Condition{
	// delAction: isEnabled($mdlZerotier), else "service_not_enabled"
	"/api/zerotier/network/del": {{Resource: "zerotier/settings", Field: "enabled", Value: "1"}},
	// "Interface locked, unset lock first before removal"; a new one is locked
	"/api/interfaces/assignment/delItem": {{Field: "lock", Value: "0"}},
	// performValidation: "Interface is not selected in the general settings."
	// VipLinkLocalField: "does not exist as a virtual IP on the selected interface"
	"/api/radvd/settings/addEntry": {{Resource: "interfaces/vip_settings#vip", Field: "subnet", Holds: "AdvRASrcAddress", Match: "interface"}},
	"/api/radvd/settings/setEntry": {{Resource: "interfaces/vip_settings#vip", Field: "subnet", Holds: "AdvRASrcAddress", Match: "interface"}},
	"/api/kea/dhcpv4/addSubnet":    {{Resource: "kea/dhcpv4", Field: "general.interfaces", Holds: "interface"}},
	"/api/kea/dhcpv4/setSubnet":    {{Resource: "kea/dhcpv4", Field: "general.interfaces", Holds: "interface"}},
	"/api/kea/dhcpv6/addSubnet":    {{Resource: "kea/dhcpv6", Field: "general.interfaces", Holds: "interface"}},
	"/api/kea/dhcpv6/setSubnet":    {{Resource: "kea/dhcpv6", Field: "general.interfaces", Holds: "interface"}},
}

// addConditions names them where the release has what they are about (a DHCPv4
// subnet has an interface from 26.7 on).
func addConditions(eps []*Endpoint, models map[string]*model.Model) {
	for _, e := range eps {
		var entry *model.Node
		if m := models[strings.ToLower(e.Model)]; m != nil {
			entry = m.Find(e.ModelPath)
		}
		for _, c := range conditions[e.Path] {
			own := c.Holds
			if c.Resource == "" {
				own = c.Field
			}
			if own != "" && (entry == nil || !slices.ContainsFunc(entry.Children, func(n *model.Node) bool { return n.Name == own })) {
				continue
			}
			e.Requires = append(e.Requires, c)
		}
	}
}
