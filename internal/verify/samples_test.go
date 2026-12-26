// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// Every sample says why it exists, names fields its model has (a renamed
// field would silently leave the test without its value) and holds
// documentation addresses only.
func TestSamples(t *testing.T) {
	if len(samples) == 0 {
		t.Fatal("no samples")
	}
	classes := map[string]string{ // module/controller -> model class, where the names differ
		"firewall/one_to_one": `OPNsense\Firewall\Filter`, "interfaces/gif_settings": `OPNsense\Interfaces\Gif`,
		"interfaces/gre_settings": `OPNsense\Interfaces\Gre`, "interfaces/vip_settings": `OPNsense\Interfaces\Vip`,
		"interfaces/vlan_settings": `OPNsense\Interfaces\Vlan`, "interfaces/vxlan_settings": `OPNsense\Interfaces\VxLan`,
		"ipsec/key_pairs": `OPNsense\IPsec\IPsec`, "kea/dhcpv4": `OPNsense\Kea\KeaDhcpv4`, "kea/dhcpv6": `OPNsense\Kea\KeaDhcpv6`,
		"monit/settings": `OPNsense\Monit\Monit`, "openvpn/instances": `OPNsense\OpenVPN\OpenVPN`, "openvpn/export": `OPNsense\OpenVPN\Export`, "caddy/reverse_proxy": `OPNsense\Caddy\Caddy`,
		"nginx/settings": `OPNsense\Nginx\Nginx`, "radsecproxy/tls": `OPNsense\RadSecProxy\RadSecProxy`, "beats/settings": `OPNsense\Beats\Filebeat`,
		"cloudflared/settings": `OPNsense\Cloudflared\Cloudflared`, "helloworld/settings": `OPNsense\HelloWorld\HelloWorld`,
		"captiveportal/template": `OPNsense\CaptivePortal\CaptivePortal`, "captiveportal/service": `OPNsense\CaptivePortal\CaptivePortal`, "auth/user_api_key": `OPNsense\Auth\ApiKey`,
		"interfaces/wireless_settings": `OPNsense\Interfaces\Wireless`, "core/firmware": `OPNsense\Core\Firmware`, "siproxd/general": `OPNsense\Siproxd\General`, "tailscale/authentication": `OPNsense\Tailscale\Authentication`, "trust/cert": `OPNsense\Trust\Cert`, "zerotier/network": `OPNsense\Zerotier\Zerotier`,
		"auth/user":                  `OPNsense\Auth\User`,
		"ipsec/manual_spd":           `OPNsense\IPsec\Swanctl`,
		"netflector/settings":        `OPNsense\Netflector\Netflector`,
		"ntopng/general":             `OPNsense\Ntopng\General`,
		"quagga/bgp":                 `OPNsense\Quagga\BGP`,
		"trust/ca":                   `OPNsense\Trust\Ca`,
		"dnsmasq/settings":           `OPNsense\Dnsmasq\Dnsmasq`,
		"firewall/filter":            `OPNsense\Firewall\Filter`,
		"firewall/d_nat":             `OPNsense\Firewall\DNat`,
		"interfaces/assignment":      `OPNsense\Interfaces\NetworkInterface`,
		"interfaces/bridge_settings": `OPNsense\Interfaces\Bridge`,
		"quagga/bfd":                 `OPNsense\Quagga\BFD`,
		"quagga/static":              `OPNsense\Quagga\STATICd`,
		"radsecproxy/clients":        `OPNsense\RadSecProxy\RadSecProxy`,
		"radsecproxy/servers":        `OPNsense\RadSecProxy\RadSecProxy`,
		"radvd/settings":             `OPNsense\Radvd\Radvd`,
		"relayd/settings":            `OPNsense\Relayd\Relayd`,
		"routing/settings":           `OPNsense\Routing\Gateways`,
		"rspamd/settings":            `OPNsense\Rspamd\RSpamd`,
		"syslog/settings":            `OPNsense\Syslog\Syslog`,
		"tor/general":                `OPNsense\Tor\General`, "wazuhagent/settings": `OPNsense\WazuhAgent\WazuhAgent`,
	}
	newer := map[string]bool{"auth/user_api_key#apikey": true, "interfaces/wireless_settings#clone": true, "netflector/settings#reflectors.reflector": true} // not in goldenApp yet
	newerFields := []string{"interface", "match_code", "match_data", "match_encoding"}                                                                       // of kea/dhcpv4#subnets.subnet4
	models := map[string]*model.Model{}
	if _, err := os.Stat(goldenApp); err == nil {
		ms, _, err := model.LoadAll(goldenApp)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ms {
			models[m.Class] = m
		}
	} else if os.Getenv("GOLDEN_REQUIRED") == "1" {
		t.Fatalf("%s not extracted", goldenApp)
	}
	address := regexp.MustCompile(`\d+\.\d+\.\d+\.\d+|[0-9a-f]+:[0-9a-f:]*::[0-9a-f]*`)
	for _, id := range slices.Sorted(maps.Keys(samples)) {
		s := samples[id]
		if s.Why == "" || len(s.Values)+len(s.Needs)+len(s.Lacks)+len(s.With) == 0 {
			t.Errorf("%s: no reason or nothing to write", id)
		}
		for k, v := range s.Values {
			for _, a := range address.FindAllString(v, -1) {
				ip, err := netip.ParseAddr(a)
				doc := func(p string) bool { return netip.MustParsePrefix(p).Contains(ip) }
				if err != nil || !doc("192.0.2.0/24") && !doc("198.51.100.0/24") && !doc("203.0.113.0/24") && !doc("2001:db8::/32") {
					t.Errorf("%s %s: %s is no documentation address", id, k, a)
				}
			}
		}
		if len(models) == 0 {
			continue
		}
		ctl, path, _ := strings.Cut(id, "#")
		m := models[classes[ctl]]
		if m == nil {
			if newer[id] {
				continue
			}
			t.Errorf("%s: model %q not found", id, classes[ctl])
			continue
		}
		root := m.Root
		if path != "" {
			root = m.Find(path)
		}
		// the rule of withoutConnection holds for the samples as well
		lans := map[string]string{}
		for k, v := range s.Values {
			lans[k] = v
		}
		for _, w := range s.With {
			for k, v := range w.Values {
				lans[k] = v
			}
		}
		for k, v := range lans {
			// siproxd: settings, so no assignment can be made for it, and
			// siproxd only listens there (no filter rule, no redirect)
			if id+" "+k == "siproxd/general if_inbound" {
				continue
			}
			if slices.Contains(strings.Split(v, ","), connection) && namesAssignments(node(root, k)) {
				t.Errorf("%s %s: names %s, the interface the test reaches the firewall through", id, k, connection)
			}
		}
		for _, f := range s.unknownFields(root) {
			if !(id == "kea/dhcpv4#subnets.subnet4" && slices.Contains(newerFields, f)) {
				t.Errorf("%s: the model has no field %s", id, f)
			}
		}
	}
}

// The sample's values come first, nothing of the template is sent, and a value
// the firewall refuses is replaced by a generated one.
func TestApplySample(t *testing.T) {
	const id = "x/settings#hosts.host"
	samples[id] = &sample{Values: map[string]string{"hostname": "fromsample", "server": "refused"}}
	defer delete(samples, id)
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN", "": ""}}
	r := hostCycle(t, f)
	if r.Status != StatusOK || r.Sample["hostname"] != "fromsample" || r.Sample["server"] != "192.0.2.10" {
		t.Errorf("status %s %v, sample %v", r.Status, r.Findings, r.Sample)
	}
	if _, sent := r.Sample["iface"]; sent {
		t.Errorf("a field of the template is sent: %v", r.Sample)
	}
}

// A change the firewall refuses for other fields says nothing about the
// set: the next field is tried, also one the add did not choose.
func TestUpdateTriesNextField(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}, rejectOnly: "description"}
	if r := hostCycle(t, f); r.Status != StatusOK || !slices.Contains(r.Steps, "read-back-set") {
		t.Errorf("status %s, steps %v, notes %v", r.Status, r.Steps, r.Notes)
	}
	entry := &model.Node{Kind: model.KindArray, Children: []*model.Node{
		{Name: "port", Kind: model.KindField, Type: "IntegerField", BaseType: "IntegerField"},
		{Name: "state", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField", Volatile: true},
		{Name: "enabled", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField"},
		{Name: "forced", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField"}}}
	got := changeable(entry, map[string]any{"enabled": "1"}, nil, &ir.Endpoint{Computed: []string{"forced"}})
	if len(got) != 2 || got[0] != (change{"enabled", "0"}) || got[1].field != "port" {
		t.Errorf("changes %v", got)
	}
}

// What the data says every change sends goes with every set.
func TestSendsWithEverySet(t *testing.T) {
	newF := func() *fakeInstance {
		return &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}, needOnSet: "action"}
	}
	if r := hostCycle(t, newF()); slices.Contains(r.Steps, "set") {
		t.Fatalf("the instance must refuse a set without the field: %v", r.Steps)
	}
	f := newF()
	f.sends = map[string]string{"action": "manual"}
	if r := hostCycle(t, f); r.Status != StatusOK || !slices.Contains(r.Steps, "read-back-set") {
		t.Errorf("status %s, steps %v, findings %v", r.Status, r.Steps, r.Findings)
	}
	for _, s := range f.setSent {
		if s["action"] != "manual" {
			t.Errorf("set sent without it: %v", s)
		}
	}
}

// An add or set sends the object below both keys where the data names two,
// and a search that takes only POST is asked with POST.
func TestRequestKeysAndSearchMethod(t *testing.T) {
	object := map[string]any{"name": "x"}
	if k := (&ir.Endpoint{Key: "filename"}); k.Request(object)["name"] != "x" {
		t.Errorf("the object of a keyed entry is the whole body: %v", k.Request(object))
	}
	e := &ir.Endpoint{Outer: "relayd", Wrapper: "host"}
	inner, _ := e.Request(object)["relayd"].(map[string]any)
	if inner["host"] == nil || e.Root() != "relayd.host" {
		t.Errorf("request %v, root %s", e.Request(object), e.Root())
	}
	if e = (&ir.Endpoint{Wrapper: "host"}); e.Request(object)["host"] == nil || e.Root() != "host" {
		t.Errorf("request %v, root %s", e.Request(object), e.Root())
	}
	for want, methods := range map[string][]string{"POST": {"POST"}, "GET": {"GET", "POST"}} {
		if got := searchMethod(&ir.Endpoint{Methods: methods}); got != want {
			t.Errorf("%v: %s", methods, got)
		}
	}
}

// What the test VM lacks is named only when nothing was accepted.
func TestSampleLacks(t *testing.T) {
	const id = "x/settings#hosts.host"
	samples[id] = &sample{Lacks: "a card"}
	defer delete(samples, id)
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN", "": ""}}
	if r := hostCycle(t, f); r.Status != StatusOK || r.Lacks != "" {
		t.Errorf("accepted: %s, lacks %q", r.Status, r.Lacks)
	}
	f = &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{}}
	if r := hostCycle(t, f); r.Status != StatusSkipped || r.Lacks != "a card" {
		t.Errorf("not accepted: %s %v, lacks %q", r.Status, r.Findings, r.Lacks)
	}
}

// TestEmptySampleIsKept: an add the instance accepted without any value
// (Tor's client authentications, Telegraf keys, radsecproxy rewrites since
// the body holds only what the data says, ADR 0033) is a sample without
// values, `{}`. It stays one in the report: without it, the data read as
// "no sample" and a consumer had nothing to create such an entry with.
func TestEmptySampleIsKept(t *testing.T) {
	r := &Result{Check: CheckWriteCycle, Status: StatusOK, Sample: wireBody(nil, map[string]any{})}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"sample":{}`) {
		t.Fatalf("report %s: the empty sample is lost", b)
	}
	var back Result
	if err := json.Unmarshal(b, &back); err != nil || back.Sample == nil {
		t.Fatalf("read back %#v, %v", back.Sample, err)
	}
	if b, _ := json.Marshal(&Result{Check: CheckShape}); strings.Contains(string(b), "sample") {
		t.Errorf("a result without a sample shows one: %s", b)
	}
}
