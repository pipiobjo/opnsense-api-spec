// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package controller

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

// An add or set action that looks at a field of the request itself takes a field
// that was not sent for one that was sent empty. OPNsense's pages send every field,
// so nobody there sees it; a request with the changed field alone loses the value,
// or worse: a group of interfaces whose description is changed is taken for one that
// was renamed to nothing, and every firewall rule of the group loses its interface.

var (
	postedRe   = regexp.MustCompile(`(\$\w+)\s*=\s*(?:\$this->request->getPost\(([^()]*)\)|\$_POST)(\[[^\]]+\])?`)
	postIndex  = regexp.MustCompile(`(?:getPost\([^()\s][^()]*\)|(?:getPost\(\)|\$_POST)\[[^\]]+\])\[['"](\w+)['"]\]`)
	helperCall = regexp.MustCompile(`\$this->(\w+)\(`)
)

// requestReads names the keys of the posted object that the body, and the
// controller's own methods it calls, read. helpers: method -> body.
func requestReads(body string, helpers map[string]string) []string {
	found, seen := map[string]bool{}, map[string]bool{}
	var walk func(body string)
	walk = func(body string) {
		for _, m := range postIndex.FindAllStringSubmatch(body, -1) {
			found[m[1]] = true
		}
		for _, m := range postedRe.FindAllStringSubmatch(body, -1) {
			// $x = getPost("job"): $x['command']; $x = getPost(): $x['job']['command']
			inner := `\[['"](\w+)['"]\]`
			if strings.TrimSpace(m[2]) == "" && m[3] == "" {
				inner = `\[[^\]]+\]` + inner
			}
			for _, r := range regexp.MustCompile(regexp.QuoteMeta(m[1])+inner).FindAllStringSubmatch(body, -1) {
				found[r[1]] = true
			}
		}
		for _, m := range helperCall.FindAllStringSubmatch(body, -1) {
			if h, own := helpers[m[1]]; own && !seen[m[1]] && !strings.HasSuffix(m[1], "Action") {
				seen[m[1]] = true
				walk(h)
			}
		}
	}
	walk(body)
	return slices.Sorted(maps.Keys(found))
}
