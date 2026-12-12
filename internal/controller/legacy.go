// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package controller

import (
	"regexp"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/php"
)

// Hand-written item actions. Older controllers (cron, os-freeradius,
// os-siproxd, os-zerotier, os-tinc, ...) predate the *Base helpers of
// ApiMutableModelControllerBase and do the same with their own code:
//
//	get:    $node = $mdl->getNodeByReference('users.user.' . $uuid);
//	        return array("user" => $node->getNodes());
//	add:    $node = $mdl->users->user->Add();
//	        $node->setNodes($this->request->getPost("user")); ... save()
//	set:    $node = $mdl->getNodeByReference('users.user.' . $uuid);
//	        $node->setNodes($this->request->getPost("user")); ... save()
//	del:    $mdl->users->user->del($uuid) ... save()
//	search: new UIModelGrid($mdl->users->user)
//
// legacyCall reads such an action as the helper call it replaces, marked
// Legacy, so the IR types it like a wrapper around the helper, with the
// gap custom-logic (its own code may differ). Only these shapes count;
// anything else stays a custom action. The action's name prefix (get,
// add, set, del, search) says which helper it stands for, as the IR names
// helper wrappers.

var (
	// $mdl->users->user or $this->getModel()->users->user
	chainExpr      = `(?:\$\w+|\$this->getModel\(\))((?:\s*->\s*\w+)+?)`
	legacyAddRe    = regexp.MustCompile(chainExpr + `\s*->\s*[Aa]dd\s*\(\s*\)`)
	legacyDelRe    = regexp.MustCompile(chainExpr + `\s*->\s*del\s*\(\s*\$uuid\s*\)`)
	legacyGridRe   = regexp.MustCompile(`new\s+UIModelGrid\s*\(\s*` + chainExpr + `\s*\)`)
	legacyRefRe    = regexp.MustCompile(`getNodeByReference\s*\(\s*['"]([\w.]+)\.['"]\s*\.\s*\$uuid\s*\)`)
	legacyGetRetRe = regexp.MustCompile(`return\s*(?:array\s*\(|\[)\s*['"](\w+)['"]\s*=>\s*\$\w+->getNodes\s*\(\s*\)`)
	legacySaveRe   = regexp.MustCompile(`->save\s*\(\s*\)`)
	// the answer is the helper's: "saved" (or the base class's save(),
	// which answers it) and "deleted"; an action that answers with
	// something else (os-udpbroadcastrelay's add answers the service
	// reload's {"result": "OK"}) is not read as the helper
	legacySavedRe   = regexp.MustCompile(`['"]saved['"]|\$this->save\s*\(\s*\)`)
	legacyDeletedRe = regexp.MustCompile(`['"]deleted['"]`)
	legacyUUIDRe    = regexp.MustCompile(`['"]uuid['"]`)
)

// chainPath turns "->users ->user" into "users.user".
func chainPath(chain string) string {
	var parts []string
	for _, p := range strings.Split(chain, "->") {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ".")
}

// itemKey: the request key every setNodes call of the action takes
// (requestKey's rule for the argument; the receiver is the entry here, not
// the model), "" when the code does not show one.
func itemKey(body string) string {
	key := ""
	for _, m := range setNodesRe.FindAllStringSubmatchIndex(body, -1) {
		open := m[1] - 1
		cl := php.Match(body, open, '(', ')')
		if cl < 0 {
			return ""
		}
		k, ok := postKey(body, strings.TrimSpace(body[open+1:cl]))
		if !ok || (key != "" && k != key) {
			return ""
		}
		key = k
	}
	return key
}

// legacyCall reads a hand-written item action (see above); ok is false for
// any other action.
func legacyCall(name string, body string) (BaseCall, bool) {
	switch {
	case strings.HasPrefix(name, "search"):
		if m := legacyGridRe.FindStringSubmatch(body); m != nil {
			return BaseCall{Func: "searchBase", Path: chainPath(m[1]), Legacy: true}, true
		}
	case strings.HasPrefix(name, "get"):
		ref, ret := legacyRefRe.FindStringSubmatch(body), legacyGetRetRe.FindStringSubmatch(body)
		if ref != nil && ret != nil {
			return BaseCall{Func: "getBase", Key: ret[1], Path: ref[1], Legacy: true}, true
		}
	case strings.HasPrefix(name, "add"):
		add, key := legacyAddRe.FindStringSubmatch(body), itemKey(body)
		if add != nil && key != "" && legacySaveRe.MatchString(body) && legacySavedRe.MatchString(body) {
			return BaseCall{Func: "addBase", Key: key, Path: chainPath(add[1]), Legacy: true,
				NoID: !legacyUUIDRe.MatchString(body)}, true
		}
	case strings.HasPrefix(name, "set"):
		ref, key := legacyRefRe.FindStringSubmatch(body), itemKey(body)
		if ref != nil && key != "" && legacySaveRe.MatchString(body) && legacySavedRe.MatchString(body) {
			return BaseCall{Func: "setBase", Key: key, Path: ref[1], Legacy: true}, true
		}
	case strings.HasPrefix(name, "del"):
		if m := legacyDelRe.FindStringSubmatch(body); m != nil && legacySaveRe.MatchString(body) && legacyDeletedRe.MatchString(body) {
			return BaseCall{Func: "delBase", Path: chainPath(m[1]), Legacy: true}, true
		}
	}
	return BaseCall{}, false
}
