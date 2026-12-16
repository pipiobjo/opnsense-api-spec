// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package controller

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestGenericListActions: os-relayd's actions take the list as their first
// parameter; each is read once per name of the controller's own closed
// list, and the name the code treats apart is the settings.
func TestGenericListActions(t *testing.T) {
	src, err := os.ReadFile("testdata/legacy/RelaydSettingsController.php")
	if err != nil {
		t.Fatal(err)
	}
	cl := ParseFile(string(src), "x")[0]
	got := map[string]string{}
	for k, a := range cl.Actions {
		s := fmt.Sprintf("generic=%v params=%d keys=%s%s", a.Generic, len(a.Params), a.RespKey, a.ReqKey)
		for _, c := range a.Calls {
			s += fmt.Sprintf(" %s %s.%s %s creates=%v noid=%v", c.Func, c.Outer, c.Key, c.Path, c.Creates, c.NoID)
			if c.Answer != nil {
				s += " " + c.Answer.Key + "/" + c.Answer.Saved + "/" + c.Answer.Failed
			}
		}
		got[k] = s
	}
	for k, want := range map[string]string{
		"set/host":    "generic=false params=1 keys= setBase relayd.host host creates=true noid=true status/ok/",
		"get/table":   "generic=false params=1 keys= getBase relayd.table table creates=false noid=false",
		"del/host":    "generic=false params=1 keys= delBase . host creates=false noid=false status/ok/",
		"search/host": "generic=false params=0 keys= searchBase . host creates=false noid=false",
		"toggle/host": "generic=false params=2 keys= toggleBase . host creates=false noid=false",
		"get/general": "generic=false params=0 keys=relayd",
		"set/general": "generic=false params=0 keys=relayd",
		"del/general": "",
	} {
		if got[k] != want {
			t.Errorf("%s: %q, want %q", k, got[k], want)
		}
	}
	for _, k := range []string{"get", "set", "del", "search", "toggle"} {
		if !cl.Actions[k].Generic {
			t.Errorf("%s is served by its lists", k)
		}
	}
	if cl.Actions["dirty"].Generic {
		t.Error("dirty takes no list")
	}
	// an overridden base action stays an override for each list
	base := &Class{Name: `OPNsense\Base\ApiMutableModelControllerBase`, Actions: map[string]*Action{"get": {Name: "get", DeclaredIn: `OPNsense\Base\ApiMutableModelControllerBase`}}}
	for range 20 { // independent of the map order
		c := Resolve(map[string]*Class{strings.ToLower(cl.Name): cl, strings.ToLower(base.Name): base})[0]
		for _, a := range c.Actions {
			if a.Name == "get" && a.Overrides != base.Name {
				t.Fatalf("get %q overrides %q", a.Sub, a.Overrides)
			}
		}
	}
}

// Without a closed list of literal names that the action checks, nothing is
// read per name.
func TestListParamNotGuessed(t *testing.T) {
	const check = `private function check($t = null) { if (array_search($t, $this->types) === false) { throw new \Exception('x'); } } `
	const use = `public function delAction($t, $uuid) { $this->check($t); }`
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"checked":             {`private $types = array('a', 'b'); ` + check + use, 2},
		"names computed":      {`private $types = array('a', self::B); ` + check + use, 0},
		"no check":            {`private $types = array('a', 'b'); ` + use, 0},
		"check does not stop": {`private $types = array('a', 'b'); ` + strings.Replace(check, "throw new", "log", 1) + use, 0},
		"never checked":       {`private $types = array('a', 'b'); ` + check, 0},
	} {
		n := 0
		if l := listParam(tc.body); l != nil {
			n = len(l.names)
		}
		if n != tc.want {
			t.Errorf("%s: %d names, want %d", name, n, tc.want)
		}
	}
}
