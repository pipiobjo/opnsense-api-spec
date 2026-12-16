// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Lists whose entries have a fixed key. The rulesets of the intrusion
// detection are known to the firewall by file name; the configuration only
// holds what the user set for them. The model finds the entry of a key, or
// makes one, and the controller reads and writes through that:
//
//	model:  public function getFileNode($filename) {
//	            foreach ($this->files->file->iterateItems() as $NodeKey => $NodeValue) {
//	                if ($filename == $NodeValue->filename) { return $NodeValue; }
//	            }
//	            $node = $this->files->file->Add(); $node->filename = $filename; return $node;
//	rows:   $fileNode = $this->getModel()->getFileNode($fileinfo['filename']);
//	        $item['filename'] = $fileinfo['filename'];
//	        $item['enabled'] = (string)$fileNode->enabled; ... $result[] = $item;
//	set:    $node = $mdlIDS->getFileNode($filename); $node->setNodes($_POST); ... $this->save()
//	get:    foreach ($this->rows() as $rule) { if ($rule['filename'] == $id) { return $rule; } }
//	search: return $this->searchRecordsetBase($this->rows(), ...)
//
// So get and set take the key in the path, the object has no key around it,
// and nothing adds or deletes an entry.

package controller

import (
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/php"
)

// keyedUse is what a class shows of such a list before its model is read:
// the model's finder, the actions, and the keys of a row.
type keyedUse struct {
	finder           string
	get, set, search *Action
	key              string   // the row's key
	fields           []string // keys of the row taken from the entry
	others           []string // keys of the row from elsewhere
}

var (
	finderRe = regexp.MustCompile(`function\s+(\w+)\s*\(\s*(\$\w+)\s*\)\s*\{\s*` +
		`foreach\s*\(\s*\$this((?:\s*->\s*\w+)+?)\s*->\s*iterateItems\s*\(\s*\)\s+as\s+(?:\$\w+\s*=>\s*)?(\$\w+)\s*\)\s*\{\s*` +
		`if\s*\(([^{};]+)\)\s*\{\s*return\s+(\$\w+)\s*;\s*\}\s*\}\s*` +
		`(\$\w+)\s*=\s*\$this((?:\s*->\s*\w+)+?)\s*->\s*[Aa]dd\s*\(\s*\)\s*;\s*` +
		`(\$\w+)\s*->\s*(\w+)\s*=\s*(?:\(string\)\s*)?(\$\w+)\s*;\s*((?:\$\w+\s*->\s*\w+\s*=\s*[^;{}]+;\s*)*)return\s+(\$\w+)\s*;\s*\}`)
	keyedNodeRe   = regexp.MustCompile(`(\$\w+)\s*=\s*(?:\$\w+|\$this->getModel\s*\(\s*\))\s*->\s*(\w+)\s*\(\s*(\$\w+)\s*\)\s*;`)
	keyedPostRe   = regexp.MustCompile(`(\$\w+)\s*->\s*setNodes\s*\(\s*\$_POST\s*\)\s*;`)
	keyedSaveRe   = regexp.MustCompile(`\$result\s*=\s*\$this->save\s*\(\s*\)\s*;`)
	keyedGetRe    = regexp.MustCompile(`^\{\s*(\$\w+)\s*=\s*\$this->(\w+)\s*\(\s*\)\s*;\s*foreach\s*\(\s*(\$\w+)\s+as\s+(\$\w+)\s*\)\s*\{\s*if\s*\(\s*(\$\w+)\s*\[\s*['"](\w+)['"]\s*\]\s*==\s*(\$\w+)\s*\)\s*\{\s*return\s+(\$\w+)\s*;\s*\}\s*\}\s*return\s*\[\s*\]\s*;\s*\}$`)
	keyedSearchRe = regexp.MustCompile(`^\{\s*return\s+\$this->searchRecordsetBase\s*\(\s*\$this->(\w+)\s*\(\s*\)\s*[,)]`)
	// the statements that build a row
	rowNodeRe = regexp.MustCompile(`(\$\w+)\s*=\s*\$this->getModel\s*\(\s*\)\s*->\s*(\w+)\s*\(\s*(\$\w+)\s*\[\s*['"](\w+)['"]\s*\]\s*\)\s*;`)
	rowItemRe = regexp.MustCompile(`(\$\w+)\s*\[\s*['"](\w+)['"]\s*\]\s*(?:\.?=)\s*([^;]+);`)
	rowPushRe = regexp.MustCompile(`\$\w+\s*\[\s*\]\s*=\s*(\$\w+)\s*;`)
)

// finder reads the method name of a model class: the list it searches and
// the field it compares, and the other fields it fills in a new entry; ok is
// false for any other code.
func finder(code, name string) (list, key string, filled []string, ok bool) {
	for _, m := range finderRe.FindAllStringSubmatch(php.StripComments(code), -1) {
		param, each, node, key := m[2], m[4], m[7], m[10]
		if m[1] == name && compares(m[5], param, each+"->"+key) && m[6] == each &&
			chainPath(m[3]) == chainPath(m[8]) && m[9] == node && m[11] == param && m[13] == node {
			for _, s := range bodyAssignRe.FindAllStringSubmatch(m[12], -1) {
				if s[1] != node {
					return "", "", nil, false
				}
				filled = append(filled, s[2])
			}
			return chainPath(m[3]), key, filled, true
		}
	}
	return "", "", nil, false
}

// compares: the condition is a == b, in either order, with or without casts
// to string.
func compares(cond, a, b string) bool {
	cond = strings.Join(strings.Fields(strings.ReplaceAll(cond, "(string)", "")), "")
	cond = strings.Replace(cond, "===", "==", 1)
	return cond == a+"=="+b || cond == b+"=="+a
}

// keyedRow reads the method that builds the rows.
func keyedRow(code string) *keyedUse {
	nodes, pushes := rowNodeRe.FindAllStringSubmatch(code, -1), rowPushRe.FindAllStringSubmatch(code, -1)
	if len(nodes) != 1 || len(pushes) != 1 {
		return nil
	}
	node, item := nodes[0], pushes[0][1]
	u := &keyedUse{finder: node[2]}
	entryRe := regexp.MustCompile(`^\(string\)\s*` + regexp.QuoteMeta(node[1]) + `\s*->\s*(\w+)$`)
	keyRe := regexp.MustCompile(`^` + regexp.QuoteMeta(node[3]) + `\s*\[\s*['"]` + node[4] + `['"]\s*\]$`)
	for _, m := range rowItemRe.FindAllStringSubmatch(code, -1) {
		if m[1] != item {
			continue
		}
		val := strings.TrimSpace(m[3])
		f := entryRe.FindStringSubmatch(val)
		switch {
		case f != nil && f[1] == m[2]:
			u.fields = append(u.fields, m[2])
		case f != nil:
			return nil // an entry's field under another name
		case keyRe.MatchString(val) && u.key == "":
			u.key = m[2]
		case !slices.Contains(u.others, m[2]):
			u.others = append(u.others, m[2])
		}
	}
	if u.key == "" || len(u.fields) == 0 {
		return nil
	}
	slices.Sort(u.others)
	return u
}

// keyedUses finds the lists of the class that get, set and search reach
// this way; code holds the action bodies.
func keyedUses(cl *Class, code map[string]string, body string) []*keyedUse {
	var out []*keyedUse
	for name, src := range methods(body) {
		u := keyedRow(src)
		if u == nil {
			continue
		}
		for k, a := range cl.Actions {
			b := code[k]
			one := len(a.Params) == 1 && !a.Params[0].Optional
			if m := keyedSearchRe.FindStringSubmatch(b); m != nil && m[1] == name && len(a.Params) == 0 {
				u.search = a
			}
			if m := keyedGetRe.FindStringSubmatch(b); m != nil && one && m[2] == name && m[1] == m[3] && m[4] == m[5] && m[4] == m[8] &&
				m[6] == u.key && m[7] == "$"+a.Params[0].Name {
				u.get = a
			}
			n, p := keyedNodeRe.FindAllStringSubmatch(b, -1), keyedPostRe.FindStringSubmatch(b)
			if len(n) == 1 && p != nil && one && n[0][2] == u.finder && n[0][3] == "$"+a.Params[0].Name && p[1] == n[0][1] && keyedSaveRe.MatchString(b) {
				u.set = a
			}
		}
		if u.get != nil && u.set != nil && u.search != nil {
			out = append(out, u)
		}
	}
	return out
}

// resolveKeyed types the actions once the model's class shows which list the
// finder searches, and by which field.
func resolveKeyed(cl *Class, appDir string) {
	if len(cl.keyed)+len(cl.mapped)+len(cl.bodies) == 0 || cl.ModelClass == "" {
		return
	}
	src, err := os.ReadFile(modelFile(appDir, cl.ModelClass, ".php"))
	if err != nil {
		return // no such class: the actions stay custom
	}
	resolveMapped(cl, string(src))
	resolveBody(cl, php.StripComments(string(src)))
	for _, u := range cl.keyed {
		list, key, filled, ok := finder(string(src), u.finder)
		if !ok || len(filled) > 0 || key != u.key {
			continue
		}
		call := func(a *Action, fn string) {
			a.Calls = []BaseCall{{Func: fn, Path: list, KeyField: key, Legacy: true}}
		}
		call(u.search, "searchBase")
		call(u.get, "getBase")
		call(u.set, "setBase")
		u.get.Adds = u.others
	}
}
