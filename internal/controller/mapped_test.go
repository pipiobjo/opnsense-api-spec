// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package controller

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestMappedList: lists read or written as one object, the key of an entry
// -> one value (properties of the IDS rulesets) or -> the entry (export
// presets of the OpenVPN servers), and only from the exact forms.
func TestMappedList(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile("testdata/legacy/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	type source struct{ ctlFile, ctl, mdlFile, mdl string }
	ids := source{"IDS/Api/SettingsController.php", read("IDSSettingsController.php"), "IDS/IDS.php", read("IDSModel.php")}
	ovpn := source{"OpenVPN/Api/ExportController.php", read("OpenVPNExportController.php"), "OpenVPN/Export.php", read("OpenVPNExport.php")}
	get := func(s source) map[string]string { return keyedIn(t, s.ctlFile, s.ctl, s.mdlFile, s.mdl, true) }
	for _, c := range []struct {
		src  source
		want map[string]string
	}{
		{ids, map[string]string{
			"getRulesetproperties": `searchBase fileTags.tag by property in "properties" map=true/value hides=false adds=[] OPNsense\IDS\IDS`,
			"setRulesetproperties": `setBase fileTags.tag by property in "properties" map=true/value hides=false adds=[] OPNsense\IDS\IDS`}},
		{ovpn, map[string]string{
			"providers":    `searchBase servers.server by vpnid in "" map=true/ hides=true adds=[mode name vpnid] OPNsense\OpenVPN\Export`,
			"storePresets": `setBase servers.server by vpnid in "openvpn_export" map=false/ hides=false adds=[] OPNsense\OpenVPN\Export answers ok`}},
	} {
		if got := get(c.src); fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("got  %v\nwant %v", got, c.want)
		}
	}
	for name, c := range map[string]struct {
		src      source
		from, to string
		model    bool
	}{
		"the get shows another field's key":     {ids, "$result['properties'][(string)$tag->property] = (string)$tag->value;", "$result['properties'][(string)$tag->value] = (string)$tag->value;", false},
		"the get answers under another key":     {ids, "$result['properties'][(string)$tag->property] = (string)$tag->value;", "$result['tags'][(string)$tag->property] = (string)$tag->value;", false},
		"the set takes another object":          {ids, `$this->request->getPost("properties")`, `$this->request->getPost("tags")`, false},
		"the set stores another field":          {ids, "$resultTag->value = (string)$value;", "$resultTag->note = (string)$value;", false},
		"the set swaps key and value":           {ids, "$resultTag->property = (string)$key;", "$resultTag->property = (string)$value;", false},
		"the set adds to another list":          {ids, "$resultTag = $this->getModel()->fileTags->tag->Add();", "$resultTag = $this->getModel()->rules->rule->Add();", false},
		"the read takes another finder":         {ovpn, "$serverModel = $this->getModel()->getServer($vpnid);\n        $server = ", "$serverModel = $this->getModel()->getOther($vpnid);\n        $server = ", false},
		"the read shows more than it stores":    {ovpn, "$result[$field] = (string)$value;", "$result[$field] = strtoupper($value);", false},
		"the list is under something else":      {ovpn, "$vpnid = $server['vpnid'];", "$vpnid = $server['name_of'];", false},
		"the check writes other fields":         {ovpn, "$serverModel->$key = (string)$value;", "$serverModel->$value = (string)$value;", false},
		"the model finds by another field":      {ovpn, "(string)$server->vpnid == (string)$vpnid", "(string)$server->hostname == (string)$vpnid", true},
		"the store answers under another key":   {ovpn, "$result['result'] == 'ok' && $result['changed']", "$result['state'] == 'ok' && $result['changed']", false},
		"the store does not save what it takes": {ovpn, "$this->getModel()->serializeToConfig();", "", false},
	} {
		s, at := c.src, &c.src.ctl
		if c.model {
			at = &c.src.mdl
		}
		if n := strings.Count(*at, c.from); n != 1 {
			t.Fatalf("%s: %q is %d times in the source", name, c.from, n)
		}
		changed := strings.Replace(*at, c.from, c.to, 1)
		if c.model {
			s.mdl = changed
		} else {
			s.ctl = changed
		}
		if got := get(s); len(got) != 0 {
			t.Errorf("%s: read as one object: %v", name, got)
		}
	}
}
