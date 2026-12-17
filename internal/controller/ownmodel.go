// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Settings pages of controllers that name no model: the get and the set create
// it themselves (FreeRADIUS, Telegraf, Siproxd, Collectd, NetFlow). Without this
// form whole pages of settings were custom actions, and nothing said that they
// were missing (ADR 0032).

package controller

import (
	"regexp"
	"strings"
)

// ownPairs: the names such a pair has.
var ownPairs = [][2]string{{"get", "set"}, {"getconfig", "setconfig"}}

var (
	ownGetRe  = regexp.MustCompile(`\$\w+\s*\[\s*['"](\w+)['"]\s*\]\s*=\s*(\$\w+)\s*->\s*getNodes\s*\(\s*\)\s*;`)
	ownKeepRe = regexp.MustCompile(`->\s*serializeToConfig\s*\(\s*\)\s*;\s*Config::getInstance\s*\(\s*\)\s*->\s*save\s*\(\s*\)\s*;\s*\$\w+\s*\[\s*['"]result['"]\s*\]\s*=\s*['"]saved['"]\s*;`)
	ownTestRe = regexp.MustCompile(`->\s*(?:performValidation|validate)\s*\(\s*\)`)
)

// ownModel finds such a pair in a class, marks its actions and returns the
// class of the model as written. code holds the bodies by lower-case action.
//
//	$mdl = new General(); $result['general'] = $mdl->getNodes();
//	$mdl = new General(); $mdl->setNodes($this->request->getPost("general"));
//	... performValidation() ... serializeToConfig(); ... "saved"
//
// Both have to be on the same class and key, and the set has to check and store.
func ownModel(cl *Class, code map[string]string) string {
	for _, p := range ownPairs {
		get, set := cl.Actions[p[0]], cl.Actions[p[1]]
		if get == nil || set == nil || len(get.Params)+len(set.Params) > 0 {
			continue
		}
		gb, sb := code[p[0]], code[p[1]]
		key, class := requestKey(sb)
		m := ownGetRe.FindAllStringSubmatch(gb, -1)
		if key == "" || class == "" || len(m) != 1 || m[0][1] != key || responseKey(gb) != key ||
			!ownKeepRe.MatchString(sb) || !ownTestRe.MatchString(sb) {
			continue
		}
		if c, ok := modelVar(gb, []string{m[0][2]}); !ok || c != class {
			continue
		}
		get.OwnModel, set.OwnModel = "get", "set"
		get.RespKey, set.ReqKey = key, key
		// values the set changes itself before it stores them
		if v := regexp.MustCompile(`(\$\w+)\s*->\s*setNodes`).FindStringSubmatch(sb); v != nil {
			set.OwnSets = assigned(regexp.MustCompile(regexp.QuoteMeta(v[1])+`((?:\s*->\s*\w+)+)\s*=[^=>]`), sb)
		}
		return strings.TrimPrefix(class, `\`)
	}
	return ""
}
