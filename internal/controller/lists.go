// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Generic actions that take the list as a parameter. os-relayd has one
// get, set, del, search and toggle for all its lists:
//
//	private $nodeTypes = array('general', 'host', 'table');
//	public function setAction($nodeType = null, $uuid = null) {
//	    $this->validateNodeType($nodeType);
//	    if ($nodeType == 'general') {
//	        $node = $this->getModel()->getNodeByReference($nodeType);
//	    } else { ... $this->getModel()->$nodeType->Add(); }
//	    $node->setNodes($this->request->getPost('relayd')[$nodeType]);
//
// The names are the controller's own closed list, so each action is read
// once per name with the parameter replaced by it, as the action on
// set/host, set/table, ... A name the code compares the parameter with is
// no list but a section of the settings.

package controller

import (
	"regexp"
	"slices"
	"strings"
)

// listNames is the closed list of names a controller accepts as the first
// parameter of its generic actions.
type listNames struct {
	names  []string
	single []string        // names that are a section, not a list
	params map[string]bool // parameter names that are checked against it
}

var (
	namesPropRe = regexp.MustCompile(`(?s)(?:private|protected|public)\s+(?:static\s+)?\$(\w+)\s*=\s*(\[[^\]]*\]|array\s*\([^)]*\))\s*;`)
	// function validateNodeType($nodeType = null) {
	//     if (array_search($nodeType, $this->nodeTypes) === false) { throw
	checkFuncRe = regexp.MustCompile(`function\s+(\w+)\s*\(\s*\$(\w+)[^)]*\)\s*\{\s*if\s*\(\s*(?:array_search\s*\(\s*\$(\w+)\s*,\s*\$this->(\w+)\s*\)\s*===\s*false|!\s*in_array\s*\(\s*\$(\w+)\s*,\s*\$this->(\w+)\s*\))\s*\)\s*\{\s*throw\b`)
)

// listParam reads the names; nil when the class has no such check.
func listParam(body string) *listNames {
	for _, m := range checkFuncRe.FindAllStringSubmatch(body, -1) {
		if m[2] != m[3]+m[5] {
			continue
		}
		l := &listNames{params: map[string]bool{}}
		for _, p := range namesPropRe.FindAllStringSubmatch(body, -1) {
			if p[1] != m[4]+m[6] {
				continue
			}
			inner := arrayLitRe.FindStringSubmatch(p[2])
			if inner == nil {
				return nil
			}
			for _, n := range strings.Split(inner[1]+inner[2], ",") {
				if strings.TrimSpace(n) == "" {
					continue
				}
				v, ok := lit(n)
				if !ok {
					return nil
				}
				l.names = append(l.names, v)
			}
		}
		for _, c := range regexp.MustCompile(`\$this->`+m[1]+`\s*\(\s*\$(\w+)\s*\)`).FindAllStringSubmatch(body, -1) {
			l.params[c[1]] = true
			for _, s := range regexp.MustCompile(`if\s*\(\s*\$`+c[1]+`\s*===?\s*['"](\w+)['"]\s*\)`).FindAllStringSubmatch(body, -1) {
				if slices.Contains(l.names, s[1]) && !slices.Contains(l.single, s[1]) {
					l.single = append(l.single, s[1])
				}
			}
		}
		if len(l.names) > 0 && len(l.params) > 0 {
			return l
		}
	}
	return nil
}

// variants reads action a once per name; nil for an action that does not
// take the name, or whose code is not understood for any of them.
func (l *listNames) variants(a *Action, body string) []*Action {
	if l == nil || len(a.Params) == 0 || !l.params[a.Params[0].Name] {
		return nil
	}
	var out []*Action
	for _, n := range l.names {
		v := &Action{Name: a.Name, Sub: n, DeclaredIn: a.DeclaredIn, Params: a.Params[1:]}
		code := withName(body, a.Params[0].Name, n)
		if !slices.Contains(l.single, n) {
			if v.read(code); len(v.Calls) == 1 && v.Calls[0].Raw == "" {
				out = append(out, v)
			}
			continue
		}
		// a section of the settings: the same keys as the lists, without
		// an entry
		v.Params, v.Lines = nil, strings.Count(body, "\n")+1
		switch ref := regexp.MustCompile(`getNodeByReference\s*\(\s*'` + n + `'\s*\)`); {
		case !ref.MatchString(code):
			continue
		case a.Name == "get":
			if m := legacyGetSetRe.FindStringSubmatch(code); m != nil && m[2] == n {
				v.RespKey, v.Section = m[1], n
			}
		case a.Name == "set":
			if key, outer := itemKey(code); key == n {
				v.ReqKey, v.Answer, v.Section = outer, statusAnswer(code), n
			}
		}
		if v.RespKey+v.ReqKey != "" {
			out = append(out, v)
		}
	}
	return out
}

// withName is the code with parameter $p replaced by the literal name n:
// ->$p-> becomes ->n->, $p . '.' becomes 'n.', any other $p 'n'.
func withName(code, p, n string) string {
	v := `\$` + regexp.QuoteMeta(p) + `\b`
	code = regexp.MustCompile(`->\s*`+v).ReplaceAllString(code, "->"+n)
	code = regexp.MustCompile(v+`\s*\.\s*(['"])\.`).ReplaceAllString(code, "${1}"+n+".")
	return regexp.MustCompile(v).ReplaceAllString(code, "'"+n+"'")
}

var (
	// $result['relayd'] = array('host' => $node->getNodes());
	legacyGetSetRe = regexp.MustCompile(`\$\w+\s*\[\s*['"](\w+)['"]\s*\]\s*=\s*(?:array\s*\(|\[)\s*['"](\w+)['"]\s*=>\s*\$\w+->getNodes\s*\(\s*\)\s*[\])]\s*;`)
	// the entry is stored, then one key of the answer says so:
	//	Config::getInstance()->save();
	//	if ($this->getModel()->configDirty()) { $result['status'] = 'ok'; }
	statusAnswerRe = regexp.MustCompile(`->serializeToConfig\s*\(\s*\)\s*;\s*(?:\$\w+\s*=\s*)?Config::getInstance\s*\(\s*\)\s*->save\s*\(\s*\)\s*;\s*if\s*\(\s*\$this->getModel\s*\(\s*\)\s*->\w+\s*\(\s*\)\s*\)\s*\{\s*\$(\w+)\s*\[\s*['"](\w+)['"]\s*\]\s*=\s*['"](\w+)['"]\s*;\s*\}`)
)

// statusAnswer: the answer of an action that reports a store in a key it
// sets nowhere else. No value says that nothing was stored (os-relayd
// keeps "result": "failed" even after a store), so Failed stays empty.
func statusAnswer(body string) *Answer {
	m := statusAnswerRe.FindStringSubmatch(body)
	if m == nil || len(regexp.MustCompile(`\[\s*['"]`+m[2]+`['"]\s*\]\s*=[^=>]|['"]`+m[2]+`['"]\s*=>`).FindAllString(body, -1)) != 1 ||
		!regexp.MustCompile(`\breturn\s+\$`+m[1]+`\s*;`).MatchString(body) {
		return nil
	}
	return &Answer{Key: m[2], Saved: m[3]}
}
