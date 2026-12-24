// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// What a deletion does with the entries that refer to the deleted one. The
// base class's delBase refuses to delete an entry another entry refers to
// (checkAndThrowSafeDelete). Some delete actions handle those entries first,
// in a loop over the referring list:
//
//	foreach ($node->aliases->alias->iterateItems() as $alias_uuid => $alias) {
//	    if ($alias->host == $uuid) {
//	        $this->delBase('aliases.alias', $alias_uuid);       // deleted with it
//
//	foreach ($mdl->servers->server->iterateItems() as $key => $node) {
//	    $peers = array_filter(explode(',', (string)$node->peers));
//	    if (!empty(array_intersect($uuids, $peers))) {
//	        $node->peers = implode(',', array_diff($peers, $uuids)); // reference removed

package controller

import (
	"regexp"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/php"
)

// Effects of a delete action on a referring entry.
const (
	ReferrerDeleted = "deleted" // the referring entry is deleted with it
	ReferrerCleared = "cleared" // the reference is removed from the referring entry
)

// Referrer: the entries of the list Items (of the model class Model; "" for
// the controller's own model) whose field Field names the deleted entry, and
// what the delete action does with them (Effect).
type Referrer struct {
	Model  string `json:"model,omitempty"`
	Items  string `json:"items"`
	Field  string `json:"field"`
	Effect string `json:"effect"`
}

var (
	// foreach ($node->aliases->alias->iterateItems() as $alias_uuid => $alias) {
	iterateRe = regexp.MustCompile(`foreach\s*\(\s*(\$\w+|\$this->getModel\(\s*\))((?:\s*->\s*\w+)*)\s*->\s*iterateItems\s*\(\s*\)\s+as\s+(\$\w+)\s*=>\s*(\$\w+)\s*\)\s*\{`)
	// foreach (['locals.local', 'remotes.remote'] as $ref) {
	literalLoopRe = regexp.MustCompile(`foreach\s*\(\s*(?:\[|array\s*\()([^\])]*)[\])]\s+as\s+(\$\w+)\s*\)`)
	literalRe     = regexp.MustCompile(`['"]([\w.]+)['"]`)
	// $tmp = $this->getModel()->getNodeByReference($ref);
	byReferenceRe = regexp.MustCompile(`(\$\w+)\s*=\s*\$this->getModel\(\s*\)\s*->\s*getNodeByReference\s*\(\s*(\$\w+)\s*\)`)
	// $mdl = new Server();  $node = $this->getModel();
	assignedRe = regexp.MustCompile(`(\$\w+)\s*=\s*(?:new\s+([\\\w]+)\s*\(|(\$this->getModel)\s*\()`)
)

// referrers reads a delete action's code (fbody) for loops that delete or
// change the entries referring to the deleted one; qualify resolves a class
// name the code instantiates.
func referrers(fbody string, qualify func(string) string) []Referrer {
	var out []Referrer
	for _, m := range iterateRe.FindAllStringSubmatchIndex(fbody, -1) {
		open := m[1] - 1
		end := php.Match(fbody, open, '{', '}')
		if end < 0 {
			continue
		}
		head, chain := fbody[m[2]:m[3]], fbody[m[4]:m[5]]
		key, item := fbody[m[6]:m[7]], fbody[m[8]:m[9]]
		loop := fbody[open : end+1]
		field := func(re string) string {
			if fm := regexp.MustCompile(re).FindStringSubmatch(loop); fm != nil {
				return fm[1]
			}
			return ""
		}
		q := regexp.QuoteMeta
		// if ($alias->host == $uuid)
		if f := field(`if\s*\(\s*` + q(item) + `\s*->\s*(\w+)\s*==\s*\$\w+\s*\)`); f != "" {
			dm := regexp.MustCompile(`\$this->delBase\(\s*(['"][\w.]+['"]|\$\w+)\s*,\s*` + q(key) + `\s*\)`).FindStringSubmatch(loop)
			if dm != nil {
				for _, items := range deletedLists(fbody[:m[0]], head, chain, dm[1]) {
					out = append(out, Referrer{Items: items, Field: f, Effect: ReferrerDeleted})
				}
			}
		}
		// $node->peers = implode(',', array_diff($peers, $uuids));
		if f := field(q(item) + `\s*->\s*(\w+)\s*=\s*implode\s*\(\s*['"],['"]\s*,\s*array_diff\s*\(`); f != "" {
			if cls, ok := listModel(fbody[:m[0]], head, qualify); ok && chain != "" {
				out = append(out, Referrer{Model: cls, Items: chainItems(chain), Field: f, Effect: ReferrerCleared})
			}
		}
	}
	slices.SortFunc(out, func(a, b Referrer) int {
		return strings.Compare(a.Model+"#"+a.Items+"#"+a.Field, b.Model+"#"+b.Items+"#"+b.Field)
	})
	return slices.Compact(out)
}

// deletedLists: the lists a delBase in the loop deletes from: its literal
// path, or the literals of the loop over paths its variable comes from.
func deletedLists(before, head, chain, arg string) []string {
	if lm := literalRe.FindStringSubmatch(arg); lm != nil && !strings.HasPrefix(strings.TrimSpace(arg), "$") {
		return []string{lm[1]}
	}
	// delBase($ref, ...) over $tmp = getNodeByReference($ref), $ref from a
	// loop over literal paths
	if chain != "" {
		return nil
	}
	ref := ""
	for _, bm := range byReferenceRe.FindAllStringSubmatch(before, -1) {
		if bm[1] == head {
			ref = bm[2]
		}
	}
	if ref != arg {
		return nil
	}
	var out []string
	for _, lm := range literalLoopRe.FindAllStringSubmatch(before, -1) {
		if lm[2] != ref {
			continue
		}
		out = nil
		for _, l := range literalRe.FindAllStringSubmatch(lm[1], -1) {
			out = append(out, l[1])
		}
	}
	return out
}

// listModel: the model class whose list the loop iterates ("" for the
// controller's own model); false when the code does not show it.
func listModel(before, head string, qualify func(string) string) (string, bool) {
	if strings.HasPrefix(head, "$this") {
		return "", true
	}
	cls, ok := "", false
	for _, am := range assignedRe.FindAllStringSubmatch(before, -1) {
		if am[1] != head {
			continue
		}
		switch {
		case am[2] != "":
			cls, ok = qualify(strings.TrimPrefix(am[2], `\`)), true
		default:
			cls, ok = "", true
		}
	}
	return cls, ok
}

// chainItems: "->servers->server" as the list path "servers.server".
func chainItems(chain string) string {
	var parts []string
	for _, p := range strings.Split(chain, "->") {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ".")
}

var (
	// $this->checkAndThrowValueInUse((string)$node->refid, false, false, ['cert', 'system.user']);
	valueInUseRe = regexp.MustCompile(`\$this\s*->\s*checkAndThrowValueInUse\s*\(`)
	delBaseRe    = regexp.MustCompile(`\$this\s*->\s*delBase\s*\(`)
)

// refusesInUse reads a delete action's code (fbody) for the base class's
// checkAndThrowValueInUse, called by the action itself before its delBase:
// Trust's certificates and, from 26.7, authorities, with the refid by which
// their relation fields name them. A check by another key does not count:
// the firewall alias's whereUsed searches by the alias's name, so a rule
// or a nested alias makes the delete refuse, while a relation field that
// names the alias by its uuid does not (dnsmasq's ipset, ndpproxy's alias
// and nginx's trusted proxies: deleted, the reference left; contract test
// 2026-12-24 on 25.7.11, 26.1.11, 26.7.11). Such checks and other throws
// before delBase (a VLAN still in a QinQ interface, a cron job the system
// registered) are what the action's gap custom-logic stands for.
func refusesInUse(fbody string) bool {
	loc := delBaseRe.FindStringIndex(fbody)
	return loc != nil && valueInUseRe.MatchString(fbody[:loc[0]])
}

// What a class's delBase checks before it deletes: checkAndThrowValueInUse
// always refuses an entry in use; checkAndThrowSafeDelete only where the
// controller sets $internalModelUseSafeDelete = true (the base class sets
// false).
const (
	checkAlways     = "always"
	checkSafeDelete = "safe-delete"
	checkNone       = "none"
)

var safeDeleteRe = regexp.MustCompile(`static\s+\$internalModelUseSafeDelete\s*=\s*(true|false)\s*;`)

// deleteChecks reads a class body: the check of its own delBase ("" when
// it declares none) and its $internalModelUseSafeDelete (nil when it sets
// none).
func deleteChecks(body string) (check string, safeDelete *bool) {
	if db, ok := methods(body)["delBase"]; ok {
		switch {
		case strings.Contains(db, "checkAndThrowValueInUse("):
			check = checkAlways
		case strings.Contains(db, "checkAndThrowSafeDelete("):
			check = checkSafeDelete
		default:
			check = checkNone
		}
	}
	if m := safeDeleteRe.FindStringSubmatch(body); m != nil {
		v := m[1] == "true"
		safeDelete = &v
	}
	return check, safeDelete
}
