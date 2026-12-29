// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Activations of other services. A service can collect another model's
// data through a plugin hook when it writes its own configuration: Unbound
// and dnsmasq register the host names of Kea's reservations
// (static_mapping), the firewall adds the pass rules Kea and the DHCP
// relay ask for (<name>_firewall, dhcrelay_interfaces). They collect it
// only when they rebuild, and the apply endpoint of the model that changed
// does not make them: a new reservation's name does not resolve, a
// deleted one's still does, until Unbound is reconfigured. The producer
// side is read from the hooks (which function a plugin registers for a
// hook, which models and sections it reads); the consumers are few and in
// the core, so they are listed here with the activation that rebuilds them,
// the settings without which they collect nothing, and the producers whose
// effect was measured on a test VM. A producer the hooks show but no
// measurement confirmed is a candidate (FollowUpForms), not data.

package model

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// FollowUp: after the apply endpoint of a write to Sections of the model,
// Apply activates the changes in another service, when every condition
// holds (none: always). Because names the hook that ties them.
type FollowUp struct {
	Sections []string `json:"sections"`
	Apply    string   `json:"apply"`
	When     []Cond   `json:"when,omitempty"`
	Because  string   `json:"because"`
}

// Cond: Field of the settings of model Class has Value.
type Cond struct {
	Class string `json:"class"`
	Field string `json:"field"`
	Value string `json:"value"`
}

// hookFeed: function fn serves hook (from <plugin>_run(), or the plugin's
// <plugin>_firewall($fw)); code is its body with the functions of the same
// file it calls.
type hookFeed struct {
	hook, fn, code string
}

// consumer: a service that collects what Hooks serve when it rebuilds,
// and the activation (Apply) that rebuilds it. Needs: what its code (the
// function Code, when it is a plugin hook) must contain for the
// description to hold; When: its settings without which it collects
// nothing. Measured: the producers whose effect a VM confirmed, with the
// evidence.
type consumer struct {
	name     string
	hooks    []string
	code     string
	needs    []string
	apply    string
	when     []Cond
	measured map[string]string
}

var (
	unbound = `OPNsense\Unbound\Unbound`
	dnsmasq = `OPNsense\Dnsmasq\Dnsmasq`
)

var consumers = []consumer{
	// unbound_configure_do writes host_entries.conf, with the static
	// mappings when general.regdhcpstatic is on; unbound/service/reconfigure
	// runs it (configd unbound restart: pluginctl -c unbound_start), Kea's
	// reconfigure only restarts Kea
	{name: "unbound", hooks: []string{"static_mapping"}, code: "unbound_configure_do",
		needs: []string{`plugins_run('static_mapping'`, `regdhcpstatic`},
		apply: "/api/unbound/service/reconfigure",
		when:  []Cond{{unbound, "general.enabled", "1"}, {unbound, "general.regdhcpstatic", "1"}},
		measured: map[string]string{
			"kea_staticmap": "26.7.11p3, 26.1.11_10 (2026-12-29): a reservation added, renamed, deleted shows in unbound/diagnostics/listlocaldata only after unbound/service/reconfigure, not 21 s after kea/service/reconfigure",
		}},
	// dnsmasq_configure_do the same for dnsmasq (enable, regdhcpstatic); its
	// service restart runs it
	{name: "dnsmasq", hooks: []string{"static_mapping"}, code: "dnsmasq_configure_do",
		needs: []string{`plugins_run('static_mapping'`, `regdhcpstatic`},
		apply: "/api/dnsmasq/service/reconfigure",
		when:  []Cond{{dnsmasq, "enable", "1"}, {dnsmasq, "regdhcpstatic", "1"}},
		measured: map[string]string{
			"kea_staticmap": "26.7.11p3, 26.1.11_10 (2026-12-29): the name of a reservation added or deleted resolves (PTR) only after dnsmasq/service/reconfigure; with regdhcpstatic off not at all",
		}},
	// the rule set (filter.lib.inc, not a plugin hook) collects the rules of
	// every <plugin>_firewall and the DHCPv6 rules of the relays
	// (dhcrelay_interfaces); firewall/filter/apply reloads it
	{name: "filter", hooks: []string{"firewall", "dhcrelay_interfaces"},
		apply: "/api/firewall/filter/apply",
		measured: map[string]string{
			"kea_firewall":              "26.7.11p3, 26.1.11_10 (2026-12-29): Kea's DHCP pass rules follow a change of its interfaces only after firewall/filter/apply, not 20 s after kea/service/reconfigure",
			"dhcrelay_bound_interfaces": "26.7.11p3 (2026-12-29): an IPv6 relay's DHCPv6 pass rules appear and go only after firewall/filter/apply; on 26.1 the legacy DHCPv6 server makes the same rules on LAN",
		}},
}

var (
	runPairRe     = regexp.MustCompile(`'(\w+)'\s*=>\s*'(\w+)'`)
	newModelRe    = regexp.MustCompile(`new\s+\\?(OPNsense\\\w+\\\w+)\s*\(`)
	readSectionRe = regexp.MustCompile(`->(\w+)->|getNodeByReference\(\s*["'](\w+)\.`)
)

// readFeeds: the hook functions of one plugin file (its functions by
// lower-case name).
func readFeeds(fns map[string]string) []hookFeed {
	var out []hookFeed
	for name, body := range fns {
		switch {
		case strings.HasSuffix(name, "_run"):
			for _, m := range runPairRe.FindAllStringSubmatch(body, -1) {
				if fn := strings.ToLower(m[2]); fns[fn] != "" {
					out = append(out, hookFeed{hook: m[1], fn: fn, code: withCalled(fns, fn)})
				}
			}
		case strings.HasSuffix(name, "_firewall"):
			out = append(out, hookFeed{hook: "firewall", fn: name, code: withCalled(fns, name)})
		}
	}
	return out
}

// reads: the models a hook function instantiates and the top-level sections
// of them it reads (as $mdl->section-> or by a reference "section.").
func (f hookFeed) reads() (classes, sections []string) {
	for _, m := range newModelRe.FindAllStringSubmatch(f.code, -1) {
		if !slices.Contains(classes, strings.ToLower(m[1])) {
			classes = append(classes, strings.ToLower(m[1]))
		}
	}
	for _, m := range readSectionRe.FindAllStringSubmatch(f.code, -1) {
		s := m[1] + m[2]
		if !slices.Contains(sections, s) {
			sections = append(sections, s)
		}
	}
	return classes, sections
}

// holds: the consumer's code is as described (or it is not a plugin hook).
func (t *TypeIndex) holds(c consumer) bool {
	if c.code == "" {
		return true
	}
	code := t.hookCode[c.code]
	if code == "" {
		return false
	}
	for _, n := range c.needs {
		if !strings.Contains(code, n) {
			return false
		}
	}
	return true
}

// followUpsFor: the activations of other services a write to model m needs,
// from the measured producers of consumers that are present and as
// described; sorted by activation.
func (t *TypeIndex) followUpsFor(m *Model) []FollowUp {
	if m.Root == nil {
		return nil
	}
	var top []string
	for _, ch := range m.Root.Children {
		top = append(top, ch.Name)
	}
	var out []FollowUp
	for _, c := range consumers {
		if !t.holds(c) {
			continue
		}
		for _, f := range t.feeds {
			if !slices.Contains(c.hooks, f.hook) || c.measured[f.fn] == "" {
				continue
			}
			classes, sections := f.reads()
			if !slices.Contains(classes, strings.ToLower(m.Class)) {
				continue
			}
			var secs []string
			for _, s := range sections {
				if slices.Contains(top, s) {
					secs = append(secs, s)
				}
			}
			if len(secs) == 0 {
				continue
			}
			sort.Strings(secs)
			because := f.fn + " (" + f.hook + ")"
			if i := slices.IndexFunc(out, func(u FollowUp) bool { return u.Apply == c.apply }); i >= 0 {
				for _, s := range secs {
					if !slices.Contains(out[i].Sections, s) {
						out[i].Sections = append(out[i].Sections, s)
					}
				}
				sort.Strings(out[i].Sections)
				out[i].Because += ", " + because
				continue
			}
			out = append(out, FollowUp{Sections: secs, Apply: c.apply, When: slices.Clone(c.when), Because: because})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Apply < out[j].Apply })
	return out
}

// FollowUpForms lists every producer the hooks show for a consumer, and
// whether a measurement confirmed it (TestForms prints them): a candidate
// is not in the data until a VM shows the effect.
func (t *TypeIndex) FollowUpForms() []string {
	var out []string
	for _, c := range consumers {
		state := "present"
		if !t.holds(c) {
			state = "NOT AS DESCRIBED (" + c.code + ")"
		}
		for _, f := range t.feeds {
			if !slices.Contains(c.hooks, f.hook) {
				continue
			}
			note := c.measured[f.fn]
			if note == "" {
				note = "NOT MEASURED (candidate)"
			}
			out = append(out, fmt.Sprintf("followup %s -> %s [%s] %s", f.fn, c.name, state, note))
		}
	}
	sort.Strings(out)
	return out
}

// withCalled: the body of function name with the functions of the same file
// it calls, directly or through others, in name order (unbound_configure_do
// writes the static mappings two calls down, in unbound_add_host_entries).
func withCalled(fns map[string]string, name string) string {
	seen := map[string]bool{name: true}
	for queue := []string{name}; len(queue) > 0; queue = queue[1:] {
		for other := range fns {
			if !seen[other] && regexp.MustCompile(`\b`+regexp.QuoteMeta(other)+`\s*\(`).MatchString(fns[queue[0]]) {
				seen[other] = true
				queue = append(queue, other)
			}
		}
	}
	body := fns[name]
	for _, c := range slices.Sorted(maps.Keys(seen)) {
		if c != name {
			body += "\n" + c + " " + fns[c]
		}
	}
	return body
}

// consumerCode: the code of the consumers' functions found in a plugin file.
func consumerCode(fns map[string]string, into map[string]string) {
	for _, c := range consumers {
		if c.code != "" && fns[c.code] != "" {
			into[c.code] = withCalled(fns, c.code)
		}
	}
}
