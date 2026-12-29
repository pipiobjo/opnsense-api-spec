// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// The backend a field class takes its options from: a configd action
// (JsonKeyValueStoreField's ConfigdPopulateAct, the device lists of
// DeviceField and VlanInterfaceField) runs a script, and the device lists
// gather what the plugin hooks <name>_devices() register. Which entries
// such options name is read like the classes (referents.go): each action
// (its definition and the script it runs) and each hook is a code unit
// whose forms are reviewed; a form nobody reviewed keeps the description,
// marked unreviewed until the contract test confirms it (ADR 0035).

package model

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/php"
)

// BackendDir: where the pipeline puts the backend sources below the app
// dir, as below /usr/local: the configd actions
// (opnsense/service/conf/actions.d), the scripts they run
// (opnsense/scripts) and the plugin hooks
// (etc/inc/plugins.inc.d).
const BackendDir = "backend"

// code units of the backend in TypeIndex.code
const (
	configdNS = "configd:" // + "<type> <section>", e.g. "interface gateways.list"
	hookNS    = "hook:"    // + function name, e.g. "core_devices"
	fileNS    = "file:"    // + SourceFile: the code of the script writing it
)

var (
	sectionRe  = regexp.MustCompile(`^\[([^\]]+)\]$`)
	functionRe = regexp.MustCompile(`function\s+(\w+)\s*\([^)]*\)\s*\{`)
)

// readBackend reads the configd actions and the device hooks below dir.
// A release without them (fixtures) has none.
func (t *TypeIndex) readBackend(dir string) error {
	t.actions, t.actionCache = map[string]bool{}, map[string]int{}
	confs, err := filepath.Glob(filepath.Join(dir, "opnsense", "service", "conf", "actions.d", "actions_*.conf"))
	if err != nil {
		return err
	}
	for _, f := range confs {
		src, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		typ := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "actions_"), ".conf")
		for sec, def := range actionSections(string(src)) {
			key := typ + " " + sec
			code := strings.Join(def.lines, "\n")
			if s := scriptOf(def.command); s != "" {
				if b, err := os.ReadFile(filepath.Join(dir, s)); err == nil {
					code += "\n" + scriptCode(s, b)
				} else if !os.IsNotExist(err) {
					return err
				}
			}
			t.actions[key] = true
			if def.cache > 0 {
				t.actionCache[key] = def.cache
			}
			t.code[configdNS+key] = code
		}
	}
	incs, err := filepath.Glob(filepath.Join(dir, "etc", "inc", "plugins.inc.d", "*.inc"))
	if err != nil {
		return err
	}
	t.hooks = nil
	t.feeds, t.hookCode = nil, map[string]string{}
	for _, f := range incs {
		src, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		fns := functions(php.StripComments(string(src)))
		consumerCode(fns, t.hookCode)
		t.feeds = append(t.feeds, readFeeds(fns)...)
		for name, body := range fns {
			if !strings.HasSuffix(name, "_devices") {
				continue
			}
			// with the functions of the same file it calls (openvpn_legacy,
			// ipsec_get_configured_vtis), in name order
			var called []string
			for other := range fns {
				if other != name && regexp.MustCompile(`\b`+regexp.QuoteMeta(other)+`\s*\(`).MatchString(body) {
					called = append(called, other)
				}
			}
			sort.Strings(called)
			for _, c := range called {
				body += "\n" + c + " " + fns[c]
			}
			t.code[hookNS+name] = body
			t.hooks = append(t.hooks, name)
		}
	}
	sort.Strings(t.hooks)
	for path, r := range fileRefs {
		b, err := os.ReadFile(filepath.Join(dir, r.script))
		if os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		t.code[fileNS+path] = scriptCode(r.script, b)
	}
	return nil
}

// actionDef: what an action runs; lines are its settings without the
// ones that change nothing about the result (message, description,
// cache_ttl), the code its form is computed over.
type actionDef struct {
	// cache: seconds configd keeps the answer (cache_ttl); no part of the
	// form, it changes no result, only when a new entry shows
	cache   int
	command string
	lines   []string
}

// actionSections parses a configd actions file: [section] followed by
// key:value lines.
func actionSections(src string) map[string]actionDef {
	out := map[string]actionDef{}
	sec := ""
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		if m := sectionRe.FindStringSubmatch(line); m != nil {
			sec = strings.TrimSpace(m[1])
			out[sec] = actionDef{}
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if sec == "" || !ok || strings.HasPrefix(line, "#") {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "cache_ttl":
			d := out[sec]
			d.cache, _ = strconv.Atoi(v)
			out[sec] = d
			continue
		case "message", "description":
			continue
		}
		d := out[sec]
		if k == "command" {
			d.command = v
		}
		d.lines = append(d.lines, k+":"+v)
		out[sec] = d
	}
	return out
}

// scriptOf is the file below BackendDir an action's command runs, or "".
// pluginctl is none: a dispatcher whose modes (-D devices of the running
// system, -x the sections plugins synchronise) the action names; a change
// elsewhere in it changes no options.
func scriptOf(command string) string {
	f := strings.Fields(command)
	if len(f) == 0 {
		return ""
	}
	switch {
	case strings.HasPrefix(f[0], "/usr/local/"):
		return strings.TrimPrefix(f[0], "/usr/local/")
	}
	return ""
}

// scriptCode is a script without its comments: a changed copyright
// header is no other form.
func scriptCode(name string, b []byte) string {
	s := string(b)
	if strings.HasSuffix(name, ".php") || strings.HasSuffix(name, ".inc") || strings.HasPrefix(s, "#!/usr/local/bin/php") || strings.HasPrefix(s, "<?php") {
		return php.StripComments(s)
	}
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			out = append(out, l)
		}
	}
	// a module docstring (Python's licence header) is a comment too
	rest := strings.TrimLeft(strings.Join(out, "\n"), " \t\n")
	if strings.HasPrefix(rest, `"""`) {
		if i := strings.Index(rest[3:], `"""`); i >= 0 {
			return rest[3+i+3:]
		}
	}
	return rest
}

// configdKey resolves a configd command ("interface gateways list -l") to
// its action ("interface gateways.list") and parameters (["-l"]), as
// configd does: the longest run of words that names a section.
func (t *TypeIndex) configdKey(cmd string) (string, []string, bool) {
	w := strings.Fields(cmd)
	if len(w) < 2 {
		return "", nil, false
	}
	for n := len(w); n >= 2; n-- {
		key := w[0] + " " + strings.Join(w[1:n], ".")
		if t.actions[key] {
			return key, w[n:], true
		}
	}
	return "", nil, false
}

// device: a relation of a device list and the kind of device, for the
// classes that take only some kinds (VlanInterfaceField).
type device struct {
	kind string
	rel  Relation
}

// keepDevice decides whether a class offers devices of a kind; it may
// narrow the relation (add a filter).
type keepDevice func(kind string, r *Relation) bool

func allDevices(string, *Relation) bool { return true }

// backendRef: a configd action, reviewed for what its options name.
type backendRef struct {
	deps  []string
	forms map[string]string
	apply backendApply
	// alt: the description of a reviewed form that differs from apply
	alt map[string]backendApply
}

type backendApply func(t *TypeIndex, params []string, keep keepDevice) ([]Relation, error)

// hookRef: a device hook, reviewed for the devices it registers by name.
type hookRef struct {
	deps  []string
	forms map[string]string
	apply func() []device
	alt   map[string]func() []device
}

// configdRelations: what the options of a configd command name. A form
// nobody reviewed keeps the description, marked unreviewed; one that
// names nothing is an error then, as nothing can confirm it.
func (t *TypeIndex) configdRelations(cmd string, keep keepDevice) ([]Relation, error) {
	key, params, ok := t.configdKey(cmd)
	if !ok {
		return nil, fmt.Errorf("its options come from the backend (configd %s), an action this release does not define", cmd)
	}
	r, ok := configdRefs[key]
	if !ok {
		return nil, fmt.Errorf("its options come from the backend (configd %s), an action nobody reviewed", cmd)
	}
	f := t.form(configdNS+key, &checker{deps: r.deps})
	apply := r.apply
	if a, ok := r.alt[f]; ok {
		apply = a
	}
	rels, err := apply(t, params, keep)
	for i := range rels {
		rels[i].Cache = t.actionCache[key]
	}
	return t.reviewed(rels, err, r.forms[f] != "", "configd "+key+" "+f)
}

// reviewed marks relations of an unreviewed form; such a form that names
// nothing is an error (nothing the contract test could confirm).
func (t *TypeIndex) reviewed(rels []Relation, err error, ok bool, form string) ([]Relation, error) {
	if ok {
		return rels, err
	}
	if len(rels) == 0 {
		return nil, errors.Join(err, fmt.Errorf("form %s is not reviewed; the reviewed forms name no entries", form))
	}
	for i := range rels {
		if rels[i].Unreviewed == "" {
			rels[i].Unreviewed = form
		}
	}
	return rels, err
}

// devices: the devices the hooks register by name that keep accepts. A
// hook nobody reviewed is an error: what it registers is not described.
func (t *TypeIndex) devices(keep keepDevice) ([]Relation, error) {
	var out []Relation
	var errs []error
	for _, h := range t.hooks {
		r, ok := hookRefs[h]
		if !ok {
			errs = append(errs, fmt.Errorf("the plugin hook %s() registers devices nobody reviewed", h))
			continue
		}
		f := t.form(hookNS+h, &checker{deps: r.deps})
		apply := r.apply
		if a, ok := r.alt[f]; ok {
			apply = a
		}
		var rels []Relation
		for _, d := range apply() {
			if keep(d.kind, &d.rel) {
				rels = append(rels, d.rel)
			}
		}
		if r.forms[f] == "" && len(rels) == 0 && len(apply()) > 0 {
			// the kinds the class takes are none of this hook's: nothing
			// to confirm, nothing to miss
			continue
		}
		rels, err := t.reviewed(rels, nil, r.forms[f] != "", "hook "+h+" "+f)
		out = append(out, rels...)
		if err != nil {
			errs = append(errs, err)
		}
	}
	return out, errors.Join(errs...)
}

// devicesOf: the device relations of a configd action listing devices.
func devicesOf(t *TypeIndex, _ []string, keep keepDevice) ([]Relation, error) {
	return t.devices(keep)
}

// noEntries: the options of an action are values of the system (locales,
// ciphers, DHCP option codes, hardware), no entries of a list.
func noEntries(*TypeIndex, []string, keepDevice) ([]Relation, error) { return nil, nil }

const (
	gateways      = "OPNsense.Routing.Gateways"
	gatewayGroups = "OPNsense.Routing.GatewayGroups"
	filled        = `/^(?!0?$)/` // PHP's !empty() of a string
)

// configdRefs by action; TestForms lists the forms of each release.
var configdRefs = map[string]*backendRef{
	// gateways by name (scripts/routes/gateways.php): all of them, with -l
	// not the disabled ones (nor the loopback ones and those whose
	// interface has no device, which no filter expresses), with -g also
	// the gateway groups. Besides: Null4, Null6 and the dynamic gateways of
	// interfaces with a dynamic address (<DESCR>_DHCP, ...) not stored.
	"interface gateways.list": {
		deps:  []string{`opnsense\routing\gateways::gatewaysindexedbyname`, `opnsense\routing\gateways::getgateways`, `opnsense\routing\gateways::getgroupnames`, `opnsense\routing\gatewaygroups::getgroupnames`},
		forms: forms("d4056f598bea3847", "25.7-25.7.7 (groups in the legacy configuration, see alt)", "44f342204fc1ada6", "25.7.8-25.7.9", "9c8040d6f7abadd2", "25.7.10-26.1.7", "5e899dfb37564b7f", "26.1.8", "494d3dfe969e5e40", "26.1.9-26.1", "57e5c37858383278", "26.7-26.7.3 (-l, GatewayGroups model)", "638e60bfdd2c25a2", "26.7.4-26.7"),
		apply: gatewayNames(Relation{Source: gatewayGroups, Items: "gateway_group", Key: "name"}),
		// before 26.7 the groups are legacy entries beside the gateways
		alt: map[string]backendApply{
			"d4056f598bea3847": legacyGroups, "44f342204fc1ada6": legacyGroups, "9c8040d6f7abadd2": legacyGroups,
			"5e899dfb37564b7f": legacyGroups, "494d3dfe969e5e40": legacyGroups,
		},
	},
	// the devices of the running system (legacy_interfaces_details): the
	// hardware and every device configured entries create, once applied
	"interface list.ifconfig": {forms: forms("d59cfa4a2845aae5", "25.7-26.7"), apply: devicesOf},
	// hardware and the devices the hooks register, configured or not yet
	// applied; LAGG members left out (hardware)
	"interface list.assign-opts": {forms: forms("07a4146bcf76867a", "26.7-26.7.6", "646670b973cad681", "26.7.7-26.7.10 (group labels)", "37b53fe3bf2bfcc7", "26.7.11-26.7 (link state icon)"), apply: devicesOf},
	// values of the system or of plugins, no entries
	"interface list.wlan-adapters": {forms: forms("672a973372b111a9", "26.7.4-26.7"), apply: noEntries},                                                                                                                            // sysctl net.wlan.devices
	"interface wlan.regdomain":     {forms: forms("e6170406de915e52", "26.7.4-26.7"), apply: noEntries},                                                                                                                            // /etc/regdomain.xml
	"dnsmasq list.dhcp_options":    {forms: forms("09f4babb44c07bcf", "25.7-25.7.6", "a8aafa1b211fed6e", "25.7.7 (grouped: Common, Assigned, Unassigned)", "7df8cad0fa4f693d", "25.7.8-26.7 (scripts/dnsmasq)"), apply: noEntries}, // dnsmasq --help dhcp
	"dnsmasq list.dhcp_options6":   {forms: forms("dcb53088b392d4c0", "25.7-25.7.6", "c6ec6629158b499b", "25.7.7 (grouped)", "8afd7c9297f4165c", "25.7.8-26.7 (scripts/dnsmasq)"), apply: noEntries},
	"kea list.dhcp_options":        {forms: forms("ab3f807e87f3b278", "26.1.5-26.7"), apply: noEntries}, // the package's option tables
	"kea list.dhcp_options6":       {forms: forms("806b1357dbc40a9c", "26.1.5-26.7"), apply: noEntries},
	"filter list.diverts":          {forms: forms("844d784a6254b764", "26.1-26.7"), apply: noEntries}, // a fixed list
	"stunnel ssl.ciphers":          {forms: forms("f4e844853be4ab27", "25.7-26.7"), apply: noEntries}, // openssl ciphers
	"system ssl.ciphers-keyval":    {forms: forms("0de447127ea64cd2", "25.7-26.7"), apply: noEntries},
	"system tls.groups":            {forms: forms("dc4fa2bcf41a17d7", "25.7-26.7"), apply: noEntries},
	"tinc list.ciphers":            {forms: forms("b14e2b5492f653cb", "25.7-26.7"), apply: noEntries},
	"syslog list.applications":     {forms: forms("729042be71adf47e", "25.7-26.1.9", "739fa7d8e66871f4", "26.1.10-26.7"), apply: noEntries}, // facilities plugins register
	"system ha.options":            {forms: forms("e870d558199af908", "25.7-26.7"), apply: noEntries},                                       // sections plugins synchronise
	"system list.locales":          {forms: forms("38cd05b06c02b05e", "25.7-26.7"), apply: noEntries},
	"system list.shells":           {forms: forms("289ea3fa886e07de", "25.7-26.7"), apply: noEntries}, // /etc/shells
	"system list.timezones":        {forms: forms("25691ea6f985e2a1", "25.7-26.7"), apply: noEntries}, // zoneinfo
}

// fileRef: a file a JsonKeyValueStoreField reads without an action (its
// SourceFile), reviewed by the script that writes it.
type fileRef struct {
	script string // below BackendDir
	forms  map[string]string
	apply  func() []Relation
}

// fileRefs by SourceFile; TestForms lists the forms of each release.
var fileRefs = map[string]*fileRef{
	// the categories of a downloaded blacklist (directories of its archive)
	"/usr/local/etc/squid/acl/%s.index": {script: "opnsense/scripts/proxy/fetchACLs.py", forms: forms("656e1285eb83278d", "25.7-26.7"), apply: func() []Relation { return nil }},
}

// fileRelations: what the entries of a source file name.
func (t *TypeIndex) fileRelations(path string) ([]Relation, error) {
	r, ok := fileRefs[path]
	if !ok {
		return nil, fmt.Errorf("its options come from the file %s, which nobody reviewed", path)
	}
	f := t.form(fileNS+path, &checker{})
	return t.reviewed(r.apply(), nil, r.forms[f] != "", "file "+path+" "+f)
}

// hookRefs by hook; TestForms lists the forms of each release.
var hookRefs = map[string]*hookRef{
	// the legacy device lists by device name; PPP links have no model.
	// Since 26.7.4 also the implied wireless clones: assignments whose
	// device is one (_wlan) without a clone entry; before, assignments with
	// wireless settings, which no filter expresses (left out)
	// the legacy device lists by device name; PPP links have no model
	"core_devices": {forms: forms("b218994fd7b62e99", "25.7-25.7.7 (implied clones of assignments with wireless settings, see alt)", "24505b540ab91a00", "25.7.8-26.1.2", "037115dae8feff0d", "26.1.3-26.7.2", "7e50226607610bee", "26.7.3", "da6bd5c5acd07a29", "26.7.4-26.7.6 (implied clones by _wlan)", "8a043d35e6dbfca3", "26.7.7-26.7 (type labels)"), apply: func() []device {
		return append(legacyDevices(), device{"wlan", Relation{Source: interfaces, Items: "interface", Key: "if", Filters: []Filter{NewFilter("if", "/_wlan/")}}})
	},
		alt: map[string]func() []device{
			"b218994fd7b62e99": legacyDevices, "24505b540ab91a00": legacyDevices, "037115dae8feff0d": legacyDevices, "7e50226607610bee": legacyDevices,
		}},
	// route-based VTIs: legacy phase 2 entries and the Swanctl VTIs, as
	// ipsec<reqid>
	"ipsec_devices": {deps: []string{`opnsense\ipsec\swanctl::getvtidevices`}, forms: forms("3e6de4e6bffa672c", "25.7-26.7.6", "c6aafd505e1fe70a", "26.7.7-26.7"), apply: func() []device {
		return []device{
			{"ipsec", Relation{Config: "ipsec.phase2", Key: "reqid", Prefix: "ipsec", Filters: []Filter{NewFilter("mode", "/^route-based$/"), NewFilter("disabled", notEmpty)}}},
			{"ipsec", Relation{Source: "OPNsense.IPsec.Swanctl", Items: "VTIs.VTI", Key: "reqid", Prefix: "ipsec", Filters: []Filter{NewFilter("origin", not("legacy")), NewFilter("enabled", "/^1$/")}}},
		}
	}},
	"loopback_devices": {forms: forms("16993b7c06e479c7", "25.7-26.7.6", "d681b0530ce6f6ea", "26.7.7-26.7"), apply: func() []device {
		return []device{{"loopback", Relation{Source: "OPNsense.Interfaces.Loopback", Items: "loopback", Key: "deviceId", Prefix: "lo"}}}
	}},
	// legacy servers and clients, and the instances, as ovpns<vpnid> /
	// ovpnc<vpnid>
	"openvpn_devices": {forms: forms("5a953ec242d2c919", "25.7-26.7.6", "3ad657fa8a4465dd", "26.7.7-26.7"), apply: func() []device {
		return []device{
			{"openvpn", Relation{Config: "openvpn.openvpn-server", Key: "vpnid", Prefix: "ovpns"}},
			{"openvpn", Relation{Config: "openvpn.openvpn-client", Key: "vpnid", Prefix: "ovpnc"}},
			{"openvpn", Relation{Source: "OPNsense.OpenVPN.OpenVPN", Items: "Instances.Instance", Key: "vpnid", Prefix: "ovpns", Filters: []Filter{NewFilter("role", "/^server$/")}}},
			{"openvpn", Relation{Source: "OPNsense.OpenVPN.OpenVPN", Items: "Instances.Instance", Key: "vpnid", Prefix: "ovpnc", Filters: []Filter{NewFilter("role", "/^client$/")}}},
		}
	}},
	"tap_devices": {forms: forms("59863dffac2d22fd", "26.7.9-26.7"), apply: func() []device {
		return []device{{"tap", Relation{Source: "OPNsense.Interfaces.Tap", Items: "tap", Key: "deviceName"}}}
	}},
	"vxlan_devices": {forms: forms("50aa4b22da443570", "25.7-26.7.6", "79c81b20efaea2e0", "26.7.7-26.7"), apply: func() []device {
		return []device{{"vxlan", Relation{Source: "OPNsense.Interfaces.VxLan", Items: "vxlan", Key: "deviceId", Prefix: "vxlan"}}}
	}},
	// the enabled instances by device (wg<instance>)
	"wireguard_devices": {forms: forms("a7cbee154a5b9307", "25.7-26.7.6", "27d54fd8aab61c62", "26.7.7-26.7"), apply: func() []device {
		return []device{{"wireguard", Relation{Source: "OPNsense.Wireguard.Server", Items: "servers.server", Key: "interface", Filters: []Filter{NewFilter("enabled", filled)}}}}
	}},
	// devices of running services by pattern, none by name
	"netbird_devices":     {forms: forms("9a21b80e2bf5308b", "26.1.8-26.7"), apply: func() []device { return nil }},
	"openconnect_devices": {forms: forms("47bb57737d306207", "25.7-26.7"), apply: func() []device { return nil }},
	"tailscale_devices":   {forms: forms("cca19d0493cb228c", "25.7-26.7"), apply: func() []device { return nil }},
	"tinc_devices":        {forms: forms("c51b0ff64f747e27", "25.7-26.7"), apply: func() []device { return nil }},
	"zerotier_devices":    {forms: forms("1007afba01297ce3", "25.7-26.7"), apply: func() []device { return nil }},
}

// vlanParents: the devices VlanInterfaceField takes from the running
// system (see there).
func vlanParents(kind string, r *Relation) bool {
	switch kind {
	case "gif", "gre", "ppp", "ipsec", "loopback", "vlan":
		return false
	case "openvpn":
		field := "dev_type" // instances: ovpn (DCO), tun, tap
		if r.Config != "" {
			field = "dev_mode" // legacy: tun, tap
		}
		r.Filters = append(r.Filters, NewFilter(field, "/^tap$/"))
	}
	return true
}

// backendForms lists the forms of the reviewed actions and source files
// present, and of every device hook (one nobody described is NOT
// REVIEWED as well).
func (t *TypeIndex) backendForms() []string {
	var out []string
	line := func(unit, f, note string) {
		if note == "" {
			note = "NOT REVIEWED"
		}
		out = append(out, fmt.Sprintf("%s %s %s", unit, f, note))
	}
	for key, r := range configdRefs {
		if t.actions[key] {
			f := t.form(configdNS+key, &checker{deps: r.deps})
			line("configd("+key+")", f, r.forms[f])
		}
	}
	for path, r := range fileRefs {
		if t.code[fileNS+path] != "" {
			f := t.form(fileNS+path, &checker{})
			line("file("+path+")", f, r.forms[f])
		}
	}
	for _, h := range t.hooks {
		ck, note := &checker{}, ""
		r, ok := hookRefs[h]
		if ok {
			ck.deps = r.deps
		}
		f := t.form(hookNS+h, ck)
		if ok {
			note = r.forms[f]
		}
		line("hook("+h+")", f, note)
	}
	return out
}

// functions: the top-level functions of PHP code by lower-case name.
func functions(code string) map[string]string {
	out := map[string]string{}
	for _, loc := range functionRe.FindAllStringSubmatchIndex(code, -1) {
		end := php.Match(code, loc[1]-1, '{', '}')
		if end < 0 {
			continue
		}
		out[strings.ToLower(code[loc[2]:loc[3]])] = code[loc[1]-1 : end+1]
	}
	return out
}

// gatewayNames describes scripts/routes/gateways.php: the gateways by
// name, with -l not the disabled ones, with -g also the groups.
func gatewayNames(groups Relation) backendApply {
	return func(_ *TypeIndex, params []string, _ keepDevice) ([]Relation, error) {
		gw := Relation{Source: gateways, Items: "gateway_item", Key: "name"}
		withGroups := false
		for _, p := range params {
			for _, o := range strings.TrimPrefix(p, "-") {
				switch o {
				case 'l':
					gw.Filters = []Filter{NewFilter("disabled", notEmpty)}
				case 'g':
					withGroups = true
				default:
					return nil, fmt.Errorf("gateways.php -%c is not reviewed", o)
				}
			}
		}
		if withGroups {
			return []Relation{gw, groups}, nil
		}
		return []Relation{gw}, nil
	}
}

// legacyGroups: gateways.php before 26.7, the groups legacy entries
// (<gateways><gateway_group>) beside the gateways.
var legacyGroups = gatewayNames(Relation{Config: "gateways.gateway_group", Key: "name"})

// legacyDevices: the device lists of core_devices().
func legacyDevices() []device {
	return []device{
		{"bridge", Relation{Source: "OPNsense.Interfaces.Bridge", Items: "bridged", Key: "bridgeif"}},
		{"gif", Relation{Source: "OPNsense.Interfaces.Gif", Items: "gif", Key: "gifif"}},
		{"gre", Relation{Source: "OPNsense.Interfaces.Gre", Items: "gre", Key: "greif"}},
		{"lagg", Relation{Source: "OPNsense.Interfaces.Lagg", Items: "lagg", Key: "laggif"}},
		{"ppp", Relation{Config: "ppps.ppp", Key: "if"}},
		{"vlan", Relation{Source: "OPNsense.Interfaces.Vlan", Items: "vlan", Key: "vlanif"}},
		{"wlan", Relation{Source: "OPNsense.Interfaces.Wlan", Items: "clone", Key: "cloneif"}},
	}
}
