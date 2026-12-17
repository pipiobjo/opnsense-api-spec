// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package controller

import (
	"slices"
	"testing"
)

// The forms in which OPNsense's controllers read a field of the request; a field
// of something else is none.
func TestRequestReads(t *testing.T) {
	for name, tc := range map[string]struct {
		body    string
		helpers map[string]string
		want    []string
	}{
		"of getPost, directly (groups)":        {`{ $new = $this->request->getPost("group")['ifname']; }`, nil, []string{"ifname"}},
		"of $_POST (routes)":                   {`{ if ($_POST['route']['network'] != $node['route']['network']) {} }`, nil, []string{"network"}},
		"of a variable (cron)":                 {`{ $j = $this->request->getPost("job"); if ($j["command"] != $x["other"]) {} }`, nil, []string{"command"}},
		"of the whole request (caddy)":         {`{ $d = $this->request->getPost(); match ($d['basicauth']['hash_algorithm'] ?? '') {}; }`, nil, []string{"hash_algorithm"}},
		"of a key of it (dnsmasq)":             {`{ $option = $this->request->getPost()['option']; if ($option['type'] === 'set') {} }`, nil, []string{"type"}},
		"by the model's name (wireguard)":      {`{ $s = explode(',', $this->request->getPost(static::$internalModelName)['servers']); }`, nil, []string{"servers"}},
		"in a text (vlan), by a helper of its": {`{ return $this->setBase('vlan', 'vlan', $uuid, ['vlanif' => $this->name($uuid)]); }`, map[string]string{"name": `{ $tmp = $this->request->getPost('vlan'); return "{$tmp['if']}_vlan{$tmp['tag']}"; }`}, []string{"if", "tag"}},
		"nothing, only passed on":              {`{ $node->setNodes($this->request->getPost("network")); $r['result'] = 1; }`, nil, nil},
	} {
		if got := requestReads(tc.body, tc.helpers); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
