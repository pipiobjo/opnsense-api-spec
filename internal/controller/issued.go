// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Entries the firewall issues: API keys. They are kept in a field of the user
// and have a model of their own that only shows them. An action of the user's
// controller adds one; the parameter names the user, there is no body, and
// only the answer holds the secret:
//
//	add:    $user = $this->getModel()->getUserByName($username);
//	        if ($user != null) {
//	            $tmp = $user->apikeys->add();
//	            if (!empty($tmp)) { $this->save(false, true);
//	                return array_merge(['result' => 'ok', 'hostname' => ...], $tmp); } }
//	field:  public function add() { $result = ['key' => ..., 'secret' => ..., ...]; ... return $result; }
//	view:   foreach ((new User())->user->iterateItems() as $user) {
//	            foreach ($user->apikeys->all() as $item) {
//	                $node = $this->apikey->add($item['id']);
//	                $node->username = $user->name->getValue();
//	                $node->key = $item['key']; ...
//	store:  foreach ($this->apikey->iterateItems() as $uuid => $apikey) {
//	            ... setDescription($key, $apikey->descr->getValue());
//
// So the add belongs to the list of the view, under the path of the other
// controller.

package controller

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/php"
)

// issue is such an add before the models are read.
type issue struct {
	add    *Action
	finder string
	field  string   // of the owner, holds the entries
	adds   []string // keys the action puts into the answer
	answer *Answer
}

var (
	issueRe = ws(`(\$\w+) = \$this->getModel \( \) -> (\w+) \( (\$\w+) \) ; if \( (\$\w+) !==? null \) \{ ` +
		`(\$\w+) = (\$\w+) -> (\w+) -> add \( \) ; if \( ! empty \( (\$\w+) \) \) \{ \$this->save \([^;]*\) ; ` +
		`return\s+array_merge \( \[([^;]*)\] , (\$\w+) \) ; \} \}`)
	issueFailRe = ws(`return \[ ['"](\w+)['"] => ['"](\w+)['"] \] ; \}$`)
	ownerRe     = ws(`function\s+(\w+) \( (?:\w+\s+)?(\$\w+) \) \{ foreach \( \$this((?: -> \w+)+?) -> iterateItems \( \) as\s+(?:\$\w+ => )?(\$\w+) \) \{ ` +
		`if \( ([^{};]+) \) \{ return\s+(\$\w+) ; \} \} return\s+null ; \}`)
	madeRe = ws(`(\$\w+) = (\[[^;]*\]) ;`)
	viewRe = ws(`foreach \( \( new\s+(\w+) \( \) \)((?: -> \w+)+?) -> iterateItems \( \) as\s+(\$\w+) \) \{ ` +
		`foreach \( (\$\w+) -> (\w+) -> all \( \) as\s+(\$\w+) \) \{ ` +
		`(\$\w+) = \$this((?: -> \w+)+?) -> add \( (\$\w+) \[ ['"]\w+['"] \] \) ; ([^{}]*)\}`)
	viewOwnerRe = ws(`(\$\w+) -> (\w+) = (\$\w+) -> (\w+) -> getValue \( \) ;`)
	viewItemRe  = ws(`(\$\w+) -> (\w+) = (\$\w+) \[ ['"](\w+)['"] \] ;`)
	viewStoreRe = ws(`foreach \( \$this((?: -> \w+)+?) -> iterateItems \( \) as\s+(?:\$\w+ => )?(\$\w+) \) \{`)
)

func issues(cl *Class, code map[string]string) []*issue {
	var out []*issue
	for k, a := range cl.Actions {
		m, no := issueRe.FindStringSubmatch(code[k]), issueFailRe.FindStringSubmatch(code[k])
		if m == nil || no == nil || len(a.Params) != 1 || a.Params[0].Optional || m[3] != "$"+a.Params[0].Name ||
			m[4] != m[1] || m[6] != m[1] || m[8] != m[5] || m[10] != m[5] {
			continue
		}
		u := &issue{add: a, finder: m[2], field: m[7], answer: &Answer{Key: no[1], Failed: no[2]}}
		for _, arg := range php.SplitArgs(m[9]) {
			key, val, _ := strings.Cut(arg, "=>")
			name, ok := lit(key)
			if !ok {
				continue
			}
			if v, isLit := lit(val); name == no[1] && isLit {
				u.answer.Saved = v
				continue
			}
			u.adds = append(u.adds, name)
		}
		if u.answer.Saved != "" && u.answer.Saved != u.answer.Failed {
			out = append(out, u)
		}
	}
	return out
}

// owner reads the model's method that finds the owner of an entry: the list
// and the field it compares.
func owner(code, name string) (list, key string) {
	for _, m := range ownerRe.FindAllStringSubmatch(code, -1) {
		if m[1] != name || m[6] != m[4] {
			continue
		}
		for _, side := range strings.SplitN(m[5], "==", 2) {
			k := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(side), m[4]+"->"))
			if compares(m[5], m[2], m[4]+"->"+k) {
				return chainPath(m[3]), k
			}
		}
	}
	return "", ""
}

// made: the keys of the array the method add of a field type class answers.
func made(src string) []string {
	body := methods(src)["add"]
	m := madeRe.FindStringSubmatch(body)
	if m == nil || !regexp.MustCompile(`return\s+`+regexp.QuoteMeta(m[1])+`\s*;\s*\}$`).MatchString(body) {
		return nil
	}
	return arrayKeys(m[2])
}

// view is what a model that only shows the entries says about them.
type view struct {
	list    string
	owner   string   // the field that holds the owner's key
	copied  []string // fields taken from the entry
	changes []string // fields its serializeToConfig passes on
}

func readView(src, ownerClass, ownerList, ownerKey, field string) *view {
	var m []string
	header := php.ParseHeader(src)
	for _, f := range viewRe.FindAllStringSubmatch(src, -1) {
		if strings.EqualFold(header.Qualify(f[1]), ownerClass) && chainPath(f[2]) == ownerList && f[4] == f[3] && f[5] == field && f[9] == f[6] {
			m = f
		}
	}
	if m == nil {
		return nil
	}
	v := &view{list: chainPath(m[8])}
	for _, o := range viewOwnerRe.FindAllStringSubmatch(m[10], -1) {
		if o[1] == m[7] && o[3] == m[3] && o[4] == ownerKey {
			v.owner = o[2]
		}
	}
	for _, i := range viewItemRe.FindAllStringSubmatch(m[10], -1) {
		if i[1] == m[7] && i[3] == m[6] && i[2] == i[4] {
			v.copied = append(v.copied, i[2])
		}
	}
	store := methods(src)["serializeToConfig"]
	if l := viewStoreRe.FindStringSubmatch(store); l != nil && chainPath(l[1]) == v.list {
		for _, g := range regexp.MustCompile(regexp.QuoteMeta(l[2])+`\s*->\s*(\w+)\s*->\s*getValue\s*\(`).FindAllStringSubmatch(store, -1) {
			v.changes = append(v.changes, g[1])
		}
	}
	if v.owner == "" || len(v.changes) == 0 {
		return nil
	}
	return v
}

// resolveIssued gives the add to the controller of the model that shows the
// entries.
func resolveIssued(classes map[string]*Class, appDir string) {
	source := func(class, ext string) string {
		b, err := os.ReadFile(modelFile(appDir, class, ext))
		if err != nil {
			return ""
		}
		if ext == ".php" {
			return php.StripComments(string(b))
		}
		return string(b)
	}
	for _, cl := range classes {
		for _, u := range cl.issues {
			list, key := owner(source(cl.ModelClass, ".php"), u.finder)
			t := regexp.MustCompile(`<` + u.field + `\s+type="\.\\(\w+)"`).FindStringSubmatch(source(cl.ModelClass, ".xml"))
			if list == "" || t == nil {
				continue
			}
			keys := made(source(cl.ModelClass[:strings.LastIndex(cl.ModelClass, `\`)]+`\FieldTypes\`+t[1], ".php"))
			for _, other := range classes {
				if other == cl || other.ModelClass == "" || other.Actions["add"] != nil || len(keys) == 0 {
					continue
				}
				if v := readView(source(other.ModelClass, ".php"), cl.ModelClass, list, key, u.field); v != nil {
					u.move(cl, other, v, keys)
				}
			}
		}
	}
}

func (u *issue) move(from, to *Class, v *view, keys []string) {
	module, name, ok := Route(from.Name)
	set := to.Actions["set"]
	if !ok || set == nil || len(set.Calls) != 1 || set.Calls[0].Path != v.list {
		return
	}
	bc := BaseCall{Func: "addBase", Path: v.list, Legacy: true, NoID: true, Takes: []string{v.owner}, Answer: u.answer}
	for _, k := range keys {
		if slices.Contains(v.copied, k) {
			bc.Returns = append(bc.Returns, k)
			bc.Overlay = append(bc.Overlay, Overlay{Field: k})
		} else {
			bc.Once = append(bc.Once, k)
		}
	}
	// a set takes every field and passes on only some
	for _, f := range append([]string{v.owner}, v.copied...) {
		if !slices.Contains(v.changes, f) {
			set.Calls[0].Overlay = append(set.Calls[0].Overlay, Overlay{Field: f})
		}
	}
	add := *u.add
	add.Name, add.At = "add", "/api/"+module+"/"+name+"/"+u.add.Name
	add.Adds, add.Calls = u.adds, []BaseCall{bc}
	to.Actions["add"] = &add
	u.add.Moved = true
}

// modelFile: the file of a model class below appDir.
func modelFile(appDir, class, ext string) string {
	return filepath.Join(appDir, "models", filepath.FromSlash(strings.ReplaceAll(strings.TrimPrefix(class, `\`), `\`, "/"))+ext)
}
