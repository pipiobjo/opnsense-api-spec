// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// One action that adds and updates: the body is the entry itself, and the id
// of the entry to update is a key of it. Without the id the model finds the
// entry by its name, or makes one. Templates of the captive portal:
//
//	if (!$this->request->isPost() || !$this->request->hasPost("name")) { return null; }
//	$content = $this->request->getPost("content", "striptags", "");
//	$templateName = $this->request->getPost("name", "striptags");
//	if ($this->request->hasPost("uuid")) {
//	    $uuid = $this->request->getPost("uuid", "striptags");
//	    $template = $this->getModel()->getNodeByReference('templates.template.' . $uuid);
//	    if ($template === null) { return ["error" => "node not found"]; }
//	} else {
//	    $template = $this->getModel()->getTemplateByName($templateName);
//	}
//	if (strlen($content) > 20 || strlen((string)$template->content) === 0) {
//	    ... $template->content = $result['payload']; ... return ["name" => ..., "error" => ...];
//	}
//	$template->name = $templateName;
//	...
//	$this->getModel()->serializeToConfig(); ...
//	return ["name" => (string)$template->name];

package controller

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/php"
)

// bodyUse is such an action before the model's class is read.
type bodyUse struct {
	set     *Action
	finder  string
	list    string
	named   string   // the field the finder is asked for
	idField string   // the key of the id
	needs   []string // keys without which nothing happens
	changed []string // fields stored in another form than sent
	keeps   []string // fields an empty value leaves as they are
	answer  *Answer
}

var (
	bodyEntryRe = ws(`if \( \$this->request->hasPost \( ['"](\w+)['"] \) \) \{ ` +
		`(\$\w+) = \$this->request->getPost \( ['"](\w+)['"][^;]*\) ; ` +
		`(\$\w+) = \$this->getModel \( \) -> getNodeByReference \( ['"]([\w.]+)\.['"] \. (\$\w+) \) ; ` +
		`if \( (\$\w+) ===? null \) \{ return[^;]*; \} \} ` +
		`else \{ (\$\w+) = \$this->getModel \( \) -> (\w+) \( (\$\w+) \) ; \}`)
	bodyFirstIfRe = regexp.MustCompile(`^\{\s*if\s*\(`)
	bodyHasRe     = ws(`->hasPost \( ['"](\w+)['"] \)`)
	bodyPostRe    = ws(`(\$\w+) = \$this->request->getPost \( ['"](\w+)['"] [,)]`)
	bodyAssignRe  = ws(`(\$\w+) -> (\w+) = ([^=;][^;]*) ;`)
	bodyKeepRe    = ws(`if \( strlen \( (\$\w+) \) > \d+ \|\| strlen \( \(string\) (\$\w+) -> (\w+) \) ===? 0 \)`)
	bodyReturnRe  = regexp.MustCompile(`\breturn\s+`)
)

// arrayKeys: the keys of an array literal, sorted, nil for anything else.
func arrayKeys(expr string) []string {
	keys := map[string]bool{}
	if m := arrayLitRe.FindStringSubmatch(expr); m == nil || !literalKeys(m[1]+m[2], keys) {
		return nil
	}
	return slices.Sorted(maps.Keys(keys))
}

// errorAnswer: every answer but null has either the keys of the one after
// the store, or the key that says why nothing was stored.
func errorAnswer(body string) *Answer {
	stores := storeRe.FindAllStringIndex(body, -1)
	if len(stores) != 1 {
		return nil
	}
	var good string
	var bad [][]string
	for _, r := range bodyReturnRe.FindAllStringIndex(body, -1) {
		end := php.StatementEnd(body, r[1])
		if end < 0 {
			return nil
		}
		expr := strings.TrimSpace(body[r[1]:end])
		if expr == "null" {
			continue
		}
		keys := arrayKeys(expr)
		if r[0] > stores[0][1] {
			if good != "" || len(keys) != 1 {
				return nil
			}
			good = keys[0]
			continue
		}
		bad = append(bad, keys)
	}
	if good == "" || len(bad) == 0 {
		return nil
	}
	var says []string
	for _, k := range bad[0] {
		if k != good && !slices.ContainsFunc(bad, func(ks []string) bool { return !slices.Contains(ks, k) }) {
			says = append(says, k)
		}
	}
	if len(says) != 1 {
		return nil
	}
	return &Answer{Key: good, Error: says[0]}
}

// readBodyUse reads one action; nil for any other form.
func readBodyUse(a *Action, body string) *bodyUse {
	m, first := bodyEntryRe.FindStringSubmatch(body), bodyFirstIfRe.FindStringIndex(body)
	if m == nil || first == nil || len(a.Params) != 0 ||
		m[1] != m[3] || m[2] != m[6] || m[4] != m[7] || m[4] != m[8] {
		return nil
	}
	u := &bodyUse{set: a, finder: m[9], list: m[5], idField: m[1], answer: errorAnswer(body)}
	node := m[4]
	end := php.Match(body, first[1]-1, '(', ')')
	if end < 0 || u.answer == nil {
		return nil
	}
	for _, h := range bodyHasRe.FindAllStringSubmatch(body[first[1]:end], -1) {
		u.needs = append(u.needs, h[1])
	}
	posted := map[string]string{} // variable -> key
	for _, p := range bodyPostRe.FindAllStringSubmatch(body, -1) {
		if p[2] != u.idField {
			posted[p[1]] = p[2]
		}
	}
	u.named = posted[m[10]]
	open := map[string]bool{} // posted, not stored yet
	for _, k := range posted {
		open[k] = true
	}
	for _, s := range bodyAssignRe.FindAllStringSubmatch(body, -1) {
		if s[1] != node {
			continue
		}
		if !open[s[2]] {
			return nil // a field the request does not name, or twice
		}
		delete(open, s[2])
		if posted[strings.TrimSpace(s[3])] != s[2] {
			u.changed = append(u.changed, s[2])
		}
	}
	if k := bodyKeepRe.FindStringSubmatch(body); k != nil && k[2] == node && posted[k[1]] == k[3] {
		u.keeps = []string{k[3]}
	}
	if u.named == "" || len(open) != 0 || slices.Contains(u.changed, u.named) {
		return nil
	}
	return u
}

func bodyUses(cl *Class, code map[string]string) []*bodyUse {
	var out []*bodyUse
	for k, a := range cl.Actions {
		if u := readBodyUse(a, code[k]); u != nil && len(a.Calls) == 0 {
			out = append(out, u)
		}
	}
	return out
}

// resolveBody types the actions once the model's class shows the list and
// what it fills in a new entry.
func resolveBody(cl *Class, src string) {
	for _, u := range cl.bodies {
		list, key, filled, ok := finder(src, u.finder)
		if !ok || list != u.list || key != u.named {
			continue
		}
		bc := BaseCall{Func: "setBase", Path: list, Legacy: true, Creates: true, NoID: true,
			IDField: u.idField, Needs: u.needs, Replaces: key, Keeps: u.keeps, Answer: u.answer}
		for _, f := range u.changed {
			bc.Overlay = append(bc.Overlay, Overlay{Field: f, FromRequest: true})
		}
		for _, f := range filled {
			bc.Overlay = append(bc.Overlay, Overlay{Field: f})
		}
		u.set.Calls = []BaseCall{bc}
	}
}
