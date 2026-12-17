// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Activations no name gives away. OPNsense's web pages make a further call
// after saving, or have a button of their own for it; nothing in the API code
// ties that action to the stored values. They were found by comparing every
// page's calls with the activation endpoints (ADR 0029) and are listed here.

package ir

import (
	"slices"
	"strings"
)

// ApplyAnswer says how an activation answers that it did its work, where that
// is not "ok".
type ApplyAnswer struct {
	Key string `json:"key"`
	// Done: every value that means success, "nothing to do" included.
	Done []string `json:"done"`
}

// Judge reports whether the activation did its work.
func (a *ApplyAnswer) Judge(resp map[string]any) bool {
	v, ok := resp[a.Key].(string)
	return ok && slices.Contains(a.Done, v)
}

type followUp struct {
	model string   // class
	paths []string // lists; "" is the settings set of the whole model
	path  string
	ans   *ApplyAnswer
}

// cronAnswer: the action compares the settings with the scheduled jobs and
// answers "no change" when they agree. "unable to ..." is its failure.
var cronAnswer = &ApplyAnswer{Key: "result", Done: []string{"deleted", "new", "no change"}}

var followUps = []followUp{
	// the entries in HAProxy that answer an ACME challenge, and their link to the
	// frontends a validation names
	{model: `OPNsense\AcmeClient\AcmeClient`, paths: []string{"", "validations.validation"}, path: "/api/acmeclient/settings/fetchHAProxyIntegration",
		ans: &ApplyAnswer{Key: "result", Done: []string{"new", "no change", "repaired"}}},
	// its reconfigure writes the configuration file only
	{model: `OPNsense\Tinc\Tinc`, paths: []string{"", "networks.network", "hosts.host"}, path: "/api/tinc/service/restart"},
	// a newly enabled ruleset has no rules until they are downloaded; the
	// properties hold the credentials of the download
	{model: `OPNsense\IDS\IDS`, paths: []string{"files.file", "fileTags.tag"}, path: "/api/ids/service/updateRules"},
	// the same for the proxy's remote access lists
	{model: `OPNsense\Proxy\Proxy`, paths: []string{"forward.acl.remoteACLs.blacklists.blacklist"}, path: "/api/proxy/service/fetchacls"},
	// automatic renewal and maintenance are cron jobs, which only these make
	{model: `OPNsense\AcmeClient\AcmeClient`, paths: []string{""}, path: "/api/acmeclient/settings/fetchCronIntegration", ans: cronAnswer},
	{model: `OPNsense\HAProxy\HAProxy`, paths: []string{""}, path: "/api/haproxy/maintenance/fetchCronIntegration", ans: cronAnswer},
}

// addFollowUps puts them behind the other activations of the endpoints they
// belong to, where the release has them.
func addFollowUps(eps []*Endpoint) {
	known := map[string]bool{}
	for _, e := range eps {
		known[e.Path] = true
		for _, f := range followUps {
			if f.path == e.Path {
				e.Done = f.ans
			}
		}
	}
	for _, e := range eps {
		if e.Apply == "" || e.ModelPath == "" && e.Kind != KindModelSet {
			continue
		}
		for _, f := range followUps {
			if !known[f.path] || !strings.EqualFold(f.model, e.Model) || !slices.Contains(f.paths, e.ModelPath) || slices.Contains(e.ApplyMore, f.path) {
				continue
			}
			e.ApplyMore = append(e.ApplyMore, f.path)
		}
	}
}
