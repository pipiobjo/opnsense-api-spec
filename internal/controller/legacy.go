// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package controller

import (
	"regexp"
	"slices"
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
	legacySaveRe   = regexp.MustCompile(`->save\s*\(\s*\)|\$this->validateAndSave\s*\(`)
	// the answer is the helper's: "saved" (or what the base class's save()
	// and validateAndSave() answer) and "deleted"; an action that answers
	// otherwise is typed only where its code shows how (reloadAnswer)
	legacySavedRe   = regexp.MustCompile(`['"]saved['"]|\$this->(?:save|validateAndSave)\s*\(`)
	legacyDeletedRe = regexp.MustCompile(`['"]deleted['"]`)
	legacyUUIDRe    = regexp.MustCompile(`['"]uuid['"]|\$this->validateAndSave\s*\(\s*\$`)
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
// the model), "" when the code does not show one. outer is the key around
// it when the code takes the entry out of a larger object
// (getPost('relayd')['host']).
func itemKey(body string) (key, outer string) {
	for _, m := range setNodesRe.FindAllStringSubmatchIndex(body, -1) {
		open := m[1] - 1
		cl := php.Match(body, open, '(', ')')
		if cl < 0 {
			return "", ""
		}
		arg := strings.TrimSpace(body[open+1 : cl])
		k, ok := postKey(body, arg)
		o := ""
		if s := subKeyRe.FindStringSubmatch(arg); s != nil {
			k, o = s[1], k
		}
		if !ok || (key != "" && (k != key || o != outer)) {
			return "", ""
		}
		key, outer = k, o
	}
	return key, outer
}

// subKeyRe: the one literal subscript of getPost('relayd')['host']
var subKeyRe = regexp.MustCompile(`\)\s*\[\s*['"](\w+)['"]\s*\]$`)

// legacyCall reads a hand-written item action (see above); ok is false for
// any other action.
func legacyCall(name string, params []Param, body string) (BaseCall, bool) {
	saved := legacySaveRe.MatchString(body) && legacySavedRe.MatchString(body)
	var own *Answer
	if !saved {
		if own = reloadAnswer(body); own == nil {
			own = statusAnswer(body)
		}
	}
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
		if set := legacyGetSetRe.FindStringSubmatch(body); ref != nil && set != nil {
			return BaseCall{Func: "getBase", Key: set[2], Outer: set[1], Path: ref[1], Legacy: true}, true
		}
	case strings.HasPrefix(name, "add"):
		add := legacyAddRe.FindStringSubmatch(body)
		key, outer := itemKey(body)
		if add != nil && key != "" && (saved || own != nil) {
			return BaseCall{Func: "addBase", Key: key, Outer: outer, Path: chainPath(add[1]), Legacy: true, Answer: own,
				NoID: !legacyUUIDRe.MatchString(body)}, true
		}
	case strings.HasPrefix(name, "set"):
		ref := legacyRefRe.FindStringSubmatch(body)
		key, outer := itemKey(body)
		if ref != nil && key != "" && (saved || own != nil) {
			bc := BaseCall{Func: "setBase", Key: key, Outer: outer, Path: ref[1], Legacy: true, Answer: own}
			// os-tinc: without a uuid the same action adds an entry
			if add := legacyAddRe.FindStringSubmatch(body); add != nil && chainPath(add[1]) == ref[1] &&
				len(params) == 1 && params[0].Optional {
				bc.Creates, bc.NoID = true, !legacyUUIDRe.MatchString(body)
			}
			return bc, true
		}
	case strings.HasPrefix(name, "del"):
		m := legacyDelRe.FindStringSubmatch(body)
		if m == nil {
			break
		}
		switch {
		case legacySaveRe.MatchString(body) && legacyDeletedRe.MatchString(body):
		case saveResultRe.MatchString(body):
			// a delete that answers as a write: {"result": "saved"}
			own = &Answer{Key: "result", Saved: "saved", Failed: "failed"}
		case own == nil:
			return BaseCall{}, false
		}
		return BaseCall{Func: "delBase", Path: chainPath(m[1]), Legacy: true, Answer: own}, true
	}
	return BaseCall{}, false
}

var (
	// $result = $this->validateAndSave(); the answer is the save's
	saveResultRe = regexp.MustCompile(`(?:\$\w+\s*=|\breturn)\s*\$this->(?:save|validateAndSave)\s*\(\s*\)\s*;`)
	// the entry is stored, then the answer is that of a service action:
	//	Config::getInstance()->save();
	//	$svc = new ServiceController();
	//	$result = $svc->reloadAction();
	reloadAnswerRe = regexp.MustCompile(`->serializeToConfig\s*\(\s*\)\s*;\s*Config::getInstance\s*\(\s*\)\s*->save\s*\(\s*\)\s*;\s*\$(\w+)\s*=\s*new\s+ServiceController\s*\(\s*\)\s*;\s*\$(\w+)\s*=\s*\$(\w+)->\w+Action\s*\(\s*\)\s*;`)
)

// reloadAnswer: the answer of an item action that stores the entry and then
// answers with the output of its service's reload (os-udpbroadcastrelay,
// os-ftp-proxy). The action starts with {"result": "failed"} and keeps it
// until the entry is stored, so every other value means stored, whatever
// the service made of it. nil: another form.
func reloadAnswer(body string) *Answer {
	m, r := answerInitRe.FindStringSubmatch(body), reloadAnswerRe.FindStringSubmatch(body)
	if m == nil || r == nil || r[1] != r[3] || r[2] != m[1] || len(reloadAnswerRe.FindAllString(body, -1)) != 1 {
		return nil
	}
	return &Answer{Key: m[2] + m[3], Failed: m[4] + m[5]}
}

// instantiatedModel: the one class a controller's hand-written item actions
// instantiate as their model ($mdl = new FtpProxy();), "" when there is
// none or more than one.
func instantiatedModel(body string) string {
	class := ""
	for _, m := range newModelRe.FindAllStringSubmatch(body, -1) {
		if class != "" && m[1] != class {
			return ""
		}
		class = m[1]
	}
	return class
}

var newModelRe = regexp.MustCompile(`\$mdl\w*\s*=\s*new\s+(\\?[\w\\]+)\s*\(\s*\)\s*;`)

var (
	emptyIfRe    = regexp.MustCompile(`\bif\s*\(`)
	emptyFieldRe = regexp.MustCompile(`^empty\s*\(\s*(?:\(string\)\s*)?\$node\s*->\s*(\w+)\s*\)$`)
)

// emptyFills: the fields an action fills itself when they are stored empty,
// sorted, as os-tinc's key pair:
//
//	if (empty((string)$node->pubkey) || empty((string)$node->privkey)) {
//	    $node->pubkey = ...; $node->privkey = ...;
//	}
//
// Only fields that a condition of nothing but empty() tests joined by ||
// names and that its block assigns.
func emptyFills(body string) []string {
	var out []string
	for _, m := range emptyIfRe.FindAllStringIndex(body, -1) {
		open := m[1] - 1
		cl := php.Match(body, open, '(', ')')
		if cl < 0 {
			continue
		}
		var fields []string
		for _, t := range strings.Split(body[open+1:cl], "||") {
			f := emptyFieldRe.FindStringSubmatch(strings.TrimSpace(t))
			if f == nil {
				fields = nil
				break
			}
			fields = append(fields, f[1])
		}
		rest := strings.TrimLeft(body[cl+1:], " \t\r\n")
		if len(fields) == 0 || !strings.HasPrefix(rest, "{") {
			continue
		}
		end := php.Match(rest, 0, '{', '}')
		if end < 0 {
			continue
		}
		set := hookSets(rest[:end+1])
		for _, f := range fields {
			if slices.Contains(set, f) && !slices.Contains(out, f) {
				out = append(out, f)
			}
		}
	}
	slices.Sort(out)
	return out
}
