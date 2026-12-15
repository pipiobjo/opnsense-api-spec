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
// its set action. Model-level get and set
// (no uuid), an add that answers something else than "saved"
// (os-udpbroadcastrelay) and other actions stay custom.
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
		// its add answers the service reload, not "saved": not the helper
		"UDPBroadcastRelaySettingsController.php": {
			"addrelay": "",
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
			}
			if got != w {
				t.Errorf("%s %s: %q, want %q", file, action, got, w)
			}
		}
	}
}
