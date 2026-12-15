// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"maps"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// shownByGet: sample fields that the controller has and the model has not.
var shownByGet = map[string]string{"interfaces/vip_settings#vip": "network"}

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
		"monit/settings": `OPNsense\Monit\Monit`, "openvpn/instances": `OPNsense\OpenVPN\OpenVPN`, "caddy/reverse_proxy": `OPNsense\Caddy\Caddy`,
		"nginx/settings": `OPNsense\Nginx\Nginx`, "radsecproxy/tls": `OPNsense\RadSecProxy\RadSecProxy`, "beats/settings": `OPNsense\Beats\Filebeat`,
		"cloudflared/settings": `OPNsense\Cloudflared\Cloudflared`, "helloworld/settings": `OPNsense\HelloWorld\HelloWorld`,
		"tor/general": `OPNsense\Tor\General`, "wazuhagent/settings": `OPNsense\WazuhAgent\WazuhAgent`,
	}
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
		if s.Why == "" || len(s.Values) == 0 && len(s.Needs) == 0 {
			t.Errorf("%s: no reason or no values", id)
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
			t.Errorf("%s: model %q not found", id, classes[ctl])
			continue
		}
		root := m.Root
		if path != "" {
			root = m.Find(path)
		}
		for _, f := range s.unknownFields(root) {
			if shownByGet[id] != f {
				t.Errorf("%s: the model has no field %s", id, f)
			}
		}
	}
}

// The sample's values come first, what it omits is not sent, and a value
// the firewall refuses is replaced by a generated one.
func TestApplySample(t *testing.T) {
	const id = "x/settings#hosts.host"
	samples[id] = &sample{Values: map[string]string{"hostname": "fromsample", "server": "refused"}, Omit: []string{"iface"}}
	defer delete(samples, id)
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN", "": ""}}
	r := hostCycle(t, f)
	if r.Status != StatusOK || r.Sample["hostname"] != "fromsample" || r.Sample["server"] != "192.0.2.10" {
		t.Errorf("status %s %v, sample %v", r.Status, r.Findings, r.Sample)
	}
	if _, sent := r.Sample["iface"]; sent {
		t.Errorf("omitted field sent: %v", r.Sample)
	}
}
