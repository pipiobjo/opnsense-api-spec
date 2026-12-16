// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package controller

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func nginxRows(src string) map[string]string {
	got := map[string]string{}
	for k, a := range ParseFile(src, "x")[0].Actions {
		for _, c := range a.Calls {
			if c.Rows != nil {
				got[k] = fmt.Sprintf("%s %s.%s %s %v", c.Func, c.Rows.Key, c.Rows.Field, c.Rows.Items, c.Rows.Fields)
			}
		}
	}
	return got
}

// TestRows: os-nginx's item actions turn the objects of a request into
// entries of another list and back; only the exact form counts, and only
// when get, add and set agree.
func TestRows(t *testing.T) {
	b, err := os.ReadFile("testdata/legacy/NginxSettingsController.php")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	want := map[string]string{
		"getipacl":  "getBase ipacl.data ip_acl_item [action network]",
		"addipacl":  "addBase ipacl.data ip_acl_item [action network]",
		"setipacl":  "setBase ipacl.data ip_acl_item [action network]",
		"getsnifwd": "getBase snihostname.data sni_hostname_upstream_map_item [hostname upstream]",
		"addsnifwd": "addBase snihostname.data sni_hostname_upstream_map_item [hostname upstream]",
		"setsnifwd": "setBase snihostname.data sni_hostname_upstream_map_item [hostname upstream]",
	}
	if got := nginxRows(src); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	for name, change := range map[string][2]string{
		"a member stored under another name":       {"$item->network = $post_item['network'];", "$item->network = $post_item['net'];"},
		"a member stored changed":                  {"$item->network = $post_item['network'];", "$item->network = trim($post_item['network']);"},
		"a member read changed":                    {"'network' => (string)$rowdata->network", "'network' => strtoupper((string)$rowdata->network)"},
		"a member read under another name":         {"'network' => (string)$rowdata->network", "'net' => (string)$rowdata->network"},
		"a member written but not read":            {"array('network' => (string)$rowdata->network,\n", "array(\n"},
		"a statement that is not known":            {"$item->network = $post_item['network'];", "$item->network = $post_item['network']; $this->log($item);"},
		"the rows read from another list":          {"getNodeByReference('ip_acl_item.'", "getNodeByReference('other_item.'"},
		"the uuids written into another field":     {"$_POST['ipacl']['data'] = implode", "$_POST['ipacl']['rows'] = implode"},
		"a set that does not turn rows to uuids":   {"$this->regenerate_ipacl($uuid);", ""},
		"a get that returns the uuids as they are": {"return $this->convert_ipacl_for_client($base);", "return $base;"},
	} {
		if strings.Count(src, change[0]) != 1 {
			t.Fatalf("%s: %q is not once in the source", name, change[0])
		}
		got := nginxRows(strings.Replace(src, change[0], change[1], 1))
		if got["getipacl"]+got["addipacl"]+got["setipacl"] != "" || len(got) != 3 {
			t.Errorf("%s: read as rows: %v", name, got)
		}
	}
}
