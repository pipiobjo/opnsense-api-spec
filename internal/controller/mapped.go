// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Lists whose entries have a fixed key and that are read or written as one
// object: the key of an entry is a key of that object. Two forms.
//
// Properties of the rulesets: key -> value of one field, read and written
// for all entries at once.
//
//	get: foreach ($data['properties'] as $key => $settings) { ...
//	         foreach ($this->getModel()->fileTags->tag->iterateItems() as $tag) {
//	             if ((string)$tag->property == $key) {
//	                 $result['properties'][(string)$tag->property] = (string)$tag->value;
//	set: $setProperties = $this->request->getPost("properties");
//	     foreach ($setProperties as $key => $value) { if (isset($data['properties'][$key])) { ...
//	         $resultTag = $this->getModel()->fileTags->tag->Add();
//	         $resultTag->property = (string)$key;
//	         $resultTag->value = (string)$value;
//
// Export presets of the OpenVPN servers: key -> entry on read, one entry at
// its key on write, found through the model's finder (keyed.go).
//
//	read:  $serverModel = $this->getModel()->getServer($vpnid);
//	       foreach ($serverModel->iterateItems() as $field => $value) {
//	           if (!empty((string)$value)) { $result[$field] = (string)$value; }
//	list:  foreach ($this->openvpnServers() as $server) { $vpnid = $server['vpnid'];
//	           $result[$vpnid] = array_merge($server, $this->configuredSettings($vpnid)); }
//	check: $serverModel = $this->getModel()->getServer($vpnid);
//	       foreach ($this->request->getPost('openvpn_export') as $key => $value) {
//	           if ($serverModel->$key !== null) { $serverModel->$key = (string)$value; ...
//	store: $result = $this->validatePresetsAction($vpnid);
//	       if ($result['result'] == 'ok' && $result['changed']) { ... serializeToConfig(); ...

package controller

import (
	"regexp"
	"slices"
)

// ws makes the blanks of a pattern optional white space.
func ws(pattern string) *regexp.Regexp {
	return regexp.MustCompile(regexp.MustCompile(` +`).ReplaceAllString(pattern, `\s*`))
}

var (
	mapGetRe = ws(`foreach \( \$this->getModel \( \) ((?:-> \w+ )+?) -> iterateItems \( \) as\s+(\$\w+) \) \{ ` +
		`if \( \(string\) (\$\w+) -> (\w+) == (\$\w+) \) \{ ` +
		`(\$\w+) \[ ['"](\w+)['"] \] \[ \(string\) (\$\w+) -> (\w+) \] = \(string\) (\$\w+) -> (\w+) ; \} \}`)
	mapPostRe = ws(`(\$\w+) = \$this->request->getPost \( ['"](\w+)['"] \) ; foreach \( (\$\w+) as\s+(\$\w+) => (\$\w+) \) \{ ` +
		`if \( isset \( \$\w+ \[ ['"](\w+)['"] \] \[ (\$\w+) \] \) \)`)
	mapAddRe   = ws(`(\$\w+) = \$this->getModel \( \) ((?:-> \w+ )+?) -> [Aa]dd \( \) ;`)
	mapStoreRe = ws(`(\$\w+) -> (\w+) = \(string\) (\$\w+) ; (\$\w+) -> (\w+) = \(string\) (\$\w+) ;`)

	mapEntryRe = ws(`foreach \( (\$\w+) -> iterateItems \( \) as\s+(\$\w+) => (\$\w+) \) \{ ` +
		`if \( ! empty \( \(string\) (\$\w+) \) \) \{ (\$\w+) \[ (\$\w+) \] = \(string\) (\$\w+) ; \}`)
	mapListRe = ws(`^\{ (\$\w+) = (?:array \( \)|\[ \]) ; foreach \( \$this->(\w+) \( \) as\s+(\$\w+) \) \{ ` +
		`(\$\w+) = (\$\w+) \[ ['"](\w+)['"] \] ; (\$\w+) \[ (\$\w+) \] = array_merge \( (\$\w+) , \$this->(\w+) \( (\$\w+) \) \) ; \} return (\$\w+) ; \}$`)
	mapYieldRe = ws(`yield \[([^;]*)\] ;`)
	mapNameRe  = regexp.MustCompile(`['"](\w+)['"]\s*=>`)
	mapCheckRe = ws(`foreach \( \$this->request->getPost \( ['"](\w+)['"] \) as\s+(\$\w+) => (\$\w+) \) \{ ` +
		`if \( (\$\w+) -> (\$\w+) !== null \) \{ (\$\w+) -> (\$\w+) = \(string\) (\$\w+) ;`)
	// the model of a controller that has no $internalModelClass
	mapModelRe = ws(`(\$this->\w+) = new\s+(\w+) \( \) ; \} return (\$this->\w+) ; \}$`)
	mapCallRe  = ws(`(\$\w+) = \$this->(\w+) \( (\$\w+) \) ; if \( (\$\w+) \[ ['"](\w+)['"] \] == ['"](\w+)['"] && `)
)

// mappedValues finds the first form; it needs no model class.
func mappedValues(cl *Class, code map[string]string) {
	type use struct {
		a                        *Action
		list, key, value, object string
	}
	var gets, sets []use
	for k, a := range cl.Actions {
		if len(a.Params) != 0 {
			continue
		}
		b := code[k]
		if m := mapGetRe.FindAllStringSubmatch(b, -1); len(m) == 1 {
			g := m[0]
			if each := g[2]; g[3] == each && g[8] == each && g[10] == each && g[4] == g[9] {
				gets = append(gets, use{a, chainPath(g[1]), g[4], g[11], g[7]})
			}
		}
		post, adds, st := mapPostRe.FindStringSubmatch(b), mapAddRe.FindAllStringSubmatch(b, -1), mapStoreRe.FindStringSubmatch(b)
		if post == nil || len(adds) != 1 || st == nil || !keyedSaveRe.MatchString(b) {
			continue
		}
		if post[1] == post[3] && post[4] == post[7] && post[2] == post[6] &&
			st[1] == adds[0][1] && st[4] == st[1] && st[3] == post[4] && st[6] == post[5] {
			sets = append(sets, use{a, chainPath(adds[0][2]), st[2], st[5], post[2]})
		}
	}
	if len(gets) != 1 || len(sets) != 1 {
		return
	}
	g, s := gets[0], sets[0]
	if g.list != s.list || g.key != s.key || g.value != s.value || g.object != s.object {
		return
	}
	for fn, a := range map[string]*Action{"searchBase": g.a, "setBase": s.a} {
		a.Calls = []BaseCall{{Func: fn, Path: g.list, Key: g.object, KeyField: g.key, Map: true, MapField: g.value, Legacy: true}}
	}
}

// mappedUse is the second form before the model's class is read.
type mappedUse struct {
	finder    string
	list, set *Action
	key       string // of the servers' rows
	object    string // around the entry in the request
	adds      []string
	saved     string // the answer of a store
}

func mappedUses(cl *Class, code map[string]string, body string) []*mappedUse {
	ms := methods(body)
	// entryOf: the method gets its entry from the model's finder, by its
	// parameter
	entryOf := func(src string) (node, find, param string) {
		n := keyedNodeRe.FindAllStringSubmatch(src, -1)
		if len(n) != 1 {
			return "", "", ""
		}
		return n[0][1], n[0][2], n[0][3]
	}
	var lists, sets []*mappedUse
	for k, a := range cl.Actions {
		b := code[k]
		if m := mapListRe.FindStringSubmatch(b); m != nil && len(a.Params) == 0 &&
			m[1] == m[7] && m[1] == m[12] && m[3] == m[5] && m[3] == m[9] && m[4] == m[8] && m[4] == m[11] {
			node, find, _ := entryOf(ms[m[10]])
			e := mapEntryRe.FindStringSubmatch(ms[m[10]])
			if e == nil || e[1] != node || e[4] != e[3] || e[6] != e[2] || e[7] != e[3] {
				continue
			}
			u := &mappedUse{finder: find, list: a, key: m[6]}
			for _, y := range mapYieldRe.FindAllStringSubmatch(ms[m[2]], -1) {
				for _, n := range mapNameRe.FindAllStringSubmatch(y[1], -1) {
					if !slices.Contains(u.adds, n[1]) {
						u.adds = append(u.adds, n[1])
					}
				}
			}
			slices.Sort(u.adds)
			if slices.Contains(u.adds, u.key) {
				lists = append(lists, u)
			}
		}
		if m := mapCallRe.FindStringSubmatch(b); m != nil && len(a.Params) == 1 && !a.Params[0].Optional &&
			m[3] == "$"+a.Params[0].Name && m[4] == m[1] && m[5] == "result" && storeRe.MatchString(b) {
			src := ms[m[2]]
			node, find, _ := entryOf(src)
			c := mapCheckRe.FindStringSubmatch(src)
			if c == nil || c[4] != node || c[6] != node || c[5] != c[2] || c[7] != c[2] || c[8] != c[3] {
				continue
			}
			sets = append(sets, &mappedUse{finder: find, set: a, object: c[1], saved: m[6]})
		}
	}
	// download stores too, but not through this form
	if len(lists) != 1 || len(sets) != 1 || lists[0].finder == "" || lists[0].finder != sets[0].finder {
		return nil
	}
	u := lists[0]
	u.set, u.object, u.saved = sets[0].set, sets[0].object, sets[0].saved
	return []*mappedUse{u}
}

// resolveMapped types the actions once the model's class shows the list.
func resolveMapped(cl *Class, src string) {
	for _, u := range cl.mapped {
		list, key, filled, ok := finder(src, u.finder)
		if !ok || len(filled) > 0 || key != u.key {
			continue
		}
		u.list.Calls = []BaseCall{{Func: "searchBase", Path: list, KeyField: key, Map: true, HidesEmpty: true, Legacy: true}}
		u.list.Adds = u.adds
		u.set.Calls = []BaseCall{{Func: "setBase", Path: list, Key: u.object, KeyField: key, Legacy: true,
			Answer: &Answer{Key: "result", Saved: u.saved, Failed: "failed"}}}
	}
}
