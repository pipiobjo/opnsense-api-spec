// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"slices"
	"testing"
)

// Only the lists a follow-up belongs to get it, behind the activations they
// have, and only in a release that has the action.
func TestFollowUps(t *testing.T) {
	const ids, acme = `OPNsense\IDS\IDS`, `OPNsense\AcmeClient\AcmeClient`
	ruleset := &Endpoint{Path: "/api/ids/settings/setRuleset", Kind: KindItemSet, Model: ids, ModelPath: "files.file", Apply: "/api/ids/service/reconfigure", ApplyMore: []string{"/api/x"}}
	policy := &Endpoint{Path: "/api/ids/settings/setPolicy", Kind: KindItemSet, Model: ids, ModelPath: "policies.policy", Apply: "/api/ids/service/reconfigure"}
	read := &Endpoint{Path: "/api/ids/settings/getRuleset", Kind: KindItemGet, Model: ids, ModelPath: "files.file"}
	renewal := &Endpoint{Path: "/api/acmeclient/settings/set", Kind: KindModelSet, Model: acme, Apply: "/api/acmeclient/service/reconfigure"}
	proxy := &Endpoint{Path: "/api/proxy/settings/addRemoteBlacklist", Kind: KindItemAdd, Model: `OPNsense\Proxy\Proxy`, ModelPath: "forward.acl.remoteACLs.blacklists.blacklist", Apply: "/api/proxy/service/reconfigure"}
	const cron = "/api/acmeclient/settings/fetchCronIntegration"
	rules, job := &Endpoint{Path: "/api/ids/service/updateRules"}, &Endpoint{Path: cron}
	addFollowUps([]*Endpoint{ruleset, policy, read, renewal, proxy, rules, job})

	for _, c := range []struct {
		e    *Endpoint
		want []string
	}{
		{ruleset, []string{"/api/x", "/api/ids/service/updateRules"}},
		{policy, nil},
		{read, nil},
		{renewal, []string{cron}},
		{proxy, nil}, // this release lacks fetchacls
	} {
		if !slices.Equal(c.e.ApplyMore, c.want) {
			t.Errorf("%s: %v, want %v", c.e.Path, c.e.ApplyMore, c.want)
		}
	}
	if rules.Done != nil {
		t.Error("updateRules answers ok; nothing to describe")
	}
	a := job.Done
	if a == nil {
		t.Fatal("the answer of the cron job action is not described")
	}
	for v, want := range map[string]bool{"no change": true, "new": true, "deleted": true, "unable to add cron": false, "": false} {
		if got := a.Judge(map[string]any{"result": v}); got != want {
			t.Errorf("answer %q: done %v, want %v", v, got, want)
		}
	}
	if a.Judge(map[string]any{"status": "new"}) {
		t.Error("another key decides nothing")
	}
}
