// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package controller

import (
	"fmt"
	"os"
	"testing"
)

// TestLegacyItemActions: hand-written item actions of older controllers
// (real sources of 26.7) are read as the helper calls they replace:
// cron's setJob (the other job actions use helpers), os-freeradius's user
// list with suffixed names, os-zerotier's network with plain get/set/add/
// del/search; their adds answer without a uuid. os-wireguard's add only calls
// its set action. os-udpbroadcastrelay and os-ftp-proxy
// answer with the reload of their service, os-tinc's sets also add.
// Model-level get and set (no uuid) and other actions stay custom.
func TestLegacyItemActions(t *testing.T) {
	for file, want := range map[string]map[string]string{
		"CronSettingsController.php": {
			"setjob": "setBase job jobs.job legacy=true noid=false",
			"getjob": "getBase job jobs.job legacy=false noid=false",
		},
		"FreeradiusUserController.php": {
			"searchuser": "searchBase  users.user legacy=true noid=false",
			"getuser":    "getBase user users.user legacy=true noid=false",
			"adduser":    "addBase user users.user legacy=true noid=true",
			"setuser":    "setBase user users.user legacy=true noid=false",
			"deluser":    "delBase  users.user legacy=true noid=false",
			"get":        "",
			"set":        "",
			"toggleuser": "",
		},
		// these answer with the output of the service reload
		"UDPBroadcastRelaySettingsController.php": {
			"addrelay":    "addBase udpbroadcastrelay udpbroadcastrelay legacy=true noid=true answer=result//failed",
			"setrelay":    "setBase udpbroadcastrelay udpbroadcastrelay legacy=true noid=false answer=result//failed",
			"delrelay":    "delBase  udpbroadcastrelay legacy=true noid=false answer=result//failed",
			"togglerelay": "",
		},
		"FtpProxySettingsController.php": {
			"addproxy": "addBase ftpproxy ftpproxy legacy=true noid=true answer=result//failed",
			"setproxy": "setBase ftpproxy ftpproxy legacy=true noid=false answer=result//failed",
			"delproxy": "delBase  ftpproxy legacy=true noid=false answer=result//failed",
		},
		// its sets also add, its deletes answer "saved", and it makes the
		// key pair of a network itself
		"TincSettingsController.php": {
			"setnetwork": "setBase network networks.network legacy=true noid=false creates fills=[privkey pubkey]",
			"sethost":    "setBase host hosts.host legacy=true noid=false creates",
			"delhost":    "delBase  hosts.host legacy=true noid=false answer=result/saved/failed",
			"togglehost": "",
		},
		// its add only calls setClientAction(null), which answers the uuid
		"WireguardClientController.php": {
			"addclient": "addBase client clients.client legacy=false noid=false",
			"setclient": "setBase client clients.client legacy=false noid=false",
		},
		"ZerotierNetworkController.php": {
			"search": "searchBase  networks.network legacy=true noid=false",
			"get":    "getBase network networks.network legacy=true noid=false",
			"add":    "addBase network networks.network legacy=true noid=true",
			"set":    "setBase network networks.network legacy=true noid=false",
			"del":    "delBase  networks.network legacy=true noid=false",
			"info":   "",
		},
	} {
		src, err := os.ReadFile("testdata/legacy/" + file)
		if err != nil {
			t.Fatal(err)
		}
		cls := ParseFile(string(src), file)
		if len(cls) != 1 {
			t.Fatalf("%s: %d classes", file, len(cls))
		}
		for action, w := range want {
			a := cls[0].Actions[action]
			if a == nil {
				t.Errorf("%s: no action %s", file, action)
				continue
			}
			got := ""
			if len(a.Calls) == 1 {
				c := a.Calls[0]
				got = fmt.Sprintf("%s %s %s legacy=%v noid=%v", c.Func, c.Key, c.Path, c.Legacy, c.NoID)
				if c.Answer != nil {
					got += " answer=" + c.Answer.Key + "/" + c.Answer.Saved + "/" + c.Answer.Failed
				}
				if c.Creates {
					got += " creates"
				}
				if len(c.Fills) > 0 {
					got += fmt.Sprintf(" fills=%v", c.Fills)
				}
			}
			if got != w {
				t.Errorf("%s %s: %q, want %q", file, action, got, w)
			}
		}
	}
}

// A controller without $internalModelClass takes its model from what its
// actions instantiate (os-ftp-proxy); two different classes decide nothing.
func TestInstantiatedModel(t *testing.T) {
	src, err := os.ReadFile("testdata/legacy/FtpProxySettingsController.php")
	if err != nil {
		t.Fatal(err)
	}
	if got := ParseFile(string(src), "x")[0].ModelClass; got != `OPNsense\FtpProxy\FtpProxy` {
		t.Errorf("model class %q", got)
	}
	if got := instantiatedModel(`$mdlA = new A(); $mdlB = new B();`); got != "" {
		t.Errorf("two classes: %q", got)
	}
}

// Forms of a reload answer that say nothing about the store.
func TestReloadAnswer(t *testing.T) {
	const tail = `$svc = new ServiceController(); $result = $svc->reloadAction(); } return $result; }`
	for name, tc := range map[string]struct {
		body string
		want bool
	}{
		"stored, then reloaded":      {`{ $result = array("result" => "failed"); if ($ok) { $mdl->serializeToConfig(); Config::getInstance()->save(); ` + tail, true},
		"reloaded without a store":   {`{ $result = array("result" => "failed"); if ($ok) { ` + tail, false},
		"starts without a failure":   {`{ $result = array(); if ($ok) { $mdl->serializeToConfig(); Config::getInstance()->save(); ` + tail, false},
		"answer in another variable": {`{ $r = array("result" => "failed"); if ($ok) { $mdl->serializeToConfig(); Config::getInstance()->save(); ` + tail, false},
	} {
		if got := reloadAnswer(tc.body); (got != nil) != tc.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// Only fields named in a condition of empty() tests and assigned in its
// block are filled.
func TestEmptyFills(t *testing.T) {
	for body, want := range map[string]string{
		`{ if (empty((string)$node->a) || empty($node->b)) { $node->a = x(); $node->b = y(); } }`: "[a b]",
		`{ if (empty((string)$node->a)) { $node->b = x(); } }`:                                    "[]",
		`{ if (!empty((string)$node->a)) { $node->a = x(); } }`:                                   "[]",
		`{ if (empty((string)$node->a) && $other) { $node->a = x(); } }`:                          "[]",
		`{ if (empty((string)$node->a) || $other) { $node->a = x(); } }`:                          "[]",
	} {
		if got := fmt.Sprint(emptyFills(body)); got != want {
			t.Errorf("%s: %s, want %s", body, got, want)
		}
	}
}

// An overridden save() that assigns model fields computes them on every
// write (os-stunnel's general.enabled follows its services).
func TestSaveSets(t *testing.T) {
	src, err := os.ReadFile("testdata/legacy/StunnelServicesController.php")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(ParseFile(string(src), "x")[0].SaveSets); got != "[general.enabled]" {
		t.Errorf("fields set by save: %s", got)
	}
}
