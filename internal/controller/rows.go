// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Fields that hold rows of another list. os-nginx keeps the rules of an
// access list as entries of a second list and their uuids, joined by ",",
// in a text field of the first. Its item actions hide that: private methods
// turn rows into entries before addBase/setBase and back after getBase:
//
//	foreach ($_POST['ipacl']['data'] as $post_item) {
//	    $item = $nginx->ip_acl_item->Add();
//	    $ids[] = $item->getAttributes()['uuid'];
//	    $item->network = $post_item['network'];
//	}
//	$_POST['ipacl']['data'] = implode(',', $ids);
//
//	foreach ($uuids as $uuid) {
//	    $rowdata = $nginx->getNodeByReference('ip_acl_item.' . $uuid);
//	    $response_data['ipacl']['data'][] = array('network' => (string)$rowdata->network);
//
// The model shows none of it: there the field is plain text.

package controller

import (
	"regexp"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/php"
)

// Rows says that the field Field of an entry (under the key Key) is read and
// written as a list of objects with the members Fields, each stored as an
// entry of the list Items of the same model.
type Rows struct {
	Key    string   `json:"key"`
	Field  string   `json:"field"`
	Items  string   `json:"items"`
	Fields []string `json:"fields"`
}

func (r *Rows) equal(o *Rows) bool {
	return r != nil && o != nil && r.Key == o.Key && r.Field == o.Field && r.Items == o.Items && slices.Equal(r.Fields, o.Fields)
}

var (
	methodRe  = regexp.MustCompile(`function\s+(\w+)\s*\(`)
	foreachRe = regexp.MustCompile(`foreach\s*\(\s*(\$\w+)\s+as\s+(\$\w+)\s*\)\s*\{`)
	// $postdata = $_POST['ipacl']['data'];
	postRowsRe = regexp.MustCompile(`(\$\w+)\s*=\s*\$_POST\s*\[\s*['"](\w+)['"]\s*\]\s*\[\s*['"](\w+)['"]\s*\]\s*;`)
	// $_POST['ipacl']['data'] = implode(',', $ids);
	postIDsRe = regexp.MustCompile(`\$_POST\s*\[\s*['"](\w+)['"]\s*\]\s*\[\s*['"](\w+)['"]\s*\]\s*=\s*implode\s*\(\s*['"],['"]\s*,\s*(\$\w+)\s*\)\s*;`)
	// the statements of the loop that writes
	rowAddRe = regexp.MustCompile(`^(\$\w+)\s*=\s*\$\w+((?:\s*->\s*\w+)+?)\s*->\s*[Aa]dd\s*\(\s*\)$`)
	rowIDRe  = regexp.MustCompile(`^(\$\w+)\s*\[\s*\]\s*=\s*(\$\w+)\s*->\s*getAttributes\s*\(\s*\)\s*\[\s*['"]uuid['"]\s*\]$`)
	rowSetRe = regexp.MustCompile(`^(\$\w+)\s*->\s*(\w+)\s*=\s*(\$\w+)\s*\[\s*['"](\w+)['"]\s*\]$`)
	// the loop that reads
	rowRefRe  = regexp.MustCompile(`^\{\s*(\$\w+)\s*=\s*\$\w+->getNodeByReference\s*\(\s*['"]([\w.]+)\.['"]\s*\.\s*(\$\w+)\s*\)\s*;\s*if\s*\(\s*(\$\w+)\s*!==?\s*null\s*\)\s*\{\s*(\$\w+)\s*\[\s*['"](\w+)['"]\s*\]\s*\[\s*['"](\w+)['"]\s*\]\s*\[\s*\]\s*=\s*(?:array\s*\(|\[)([^;]*)[\])]\s*;\s*\}\s*\}$`)
	rowCellRe = regexp.MustCompile(`^['"](\w+)['"]\s*=>\s*\(string\)\s*(\$\w+)\s*->\s*(\w+)$`)
)

// rowMethods: the methods of a class that turn rows into entries (write) or
// entries into rows (read), by name.
func rowMethods(body string) (write, read map[string]*Rows) {
	write, read = map[string]*Rows{}, map[string]*Rows{}
	for name, code := range methods(body) {
		if r := rowsWritten(code); r != nil {
			write[name] = r
		}
		if r := rowsRead(code); r != nil {
			read[name] = r
		}
	}
	return write, read
}

// methods: the bodies of the methods of a class, by name.
func methods(body string) map[string]string {
	out := map[string]string{}
	for _, m := range methodRe.FindAllStringSubmatchIndex(body, -1) {
		end := php.Match(body, m[1]-1, '(', ')')
		if end < 0 {
			continue
		}
		open := strings.IndexByte(body[end:], '{')
		if open < 0 {
			continue
		}
		cl := php.Match(body, end+open, '{', '}')
		if cl < 0 {
			continue
		}
		out[body[m[2]:m[3]]] = body[end+open : cl+1]
	}
	return out
}

// loop is the one foreach of the code: the variable it runs over, the one of
// an element, and its block.
func loop(code string) (over, each, block string) {
	ms := foreachRe.FindAllStringSubmatchIndex(code, -1)
	if len(ms) != 1 {
		return "", "", ""
	}
	m := ms[0]
	end := php.Match(code, m[1]-1, '{', '}')
	if end < 0 {
		return "", "", ""
	}
	return code[m[2]:m[3]], code[m[4]:m[5]], code[m[1]-1 : end+1]
}

// rowsWritten reads a method that stores rows as entries; nil when a
// statement of its loop is anything else.
func rowsWritten(code string) *Rows {
	from, ids := postRowsRe.FindStringSubmatch(code), postIDsRe.FindStringSubmatch(code)
	over, each, block := loop(code)
	if from == nil || ids == nil || over != from[1] || from[2] != ids[1] || from[3] != ids[2] {
		return nil
	}
	r := &Rows{Key: from[2], Field: from[3]}
	item, listed := "", false
	for _, st := range strings.Split(strings.Trim(block, "{} \t\r\n"), ";") {
		st = strings.TrimSpace(st)
		if st == "" {
			continue
		}
		if m := rowAddRe.FindStringSubmatch(st); m != nil && item == "" {
			item, r.Items = m[1], chainPath(m[2])
			continue
		}
		if m := rowIDRe.FindStringSubmatch(st); m != nil && m[1] == ids[3] && m[2] == item {
			listed = true
			continue
		}
		if m := rowSetRe.FindStringSubmatch(st); m != nil && m[1] == item && m[3] == each && m[2] == m[4] {
			r.Fields = append(r.Fields, m[2])
			continue
		}
		return nil
	}
	if !listed || len(r.Fields) == 0 {
		return nil
	}
	slices.Sort(r.Fields)
	return r
}

// rowsRead reads a method that replaces the uuids of an answer by the rows.
func rowsRead(code string) *Rows {
	_, each, block := loop(code)
	m := rowRefRe.FindStringSubmatch(block)
	if m == nil || m[3] != each || m[4] != m[1] {
		return nil
	}
	r := &Rows{Key: m[6], Field: m[7], Items: m[2]}
	for _, cell := range php.SplitArgs(m[8]) {
		c := rowCellRe.FindStringSubmatch(strings.TrimSpace(cell))
		if c == nil || c[2] != m[1] || c[1] != c[3] {
			return nil
		}
		r.Fields = append(r.Fields, c[1])
	}
	slices.Sort(r.Fields)
	return r
}

// markRows notes the rows on the helper calls of the item actions that use
// such a method. The field counts only when every get, add and set of the
// list treats it the same way: else a value read could not be written back.
func markRows(cl *Class, code map[string]string, body string) {
	write, read := rowMethods(body)
	if len(write) == 0 || len(read) == 0 {
		return
	}
	calls := map[string]map[string][]*BaseCall{} // list -> helper -> calls
	found := map[*BaseCall]*Rows{}
	for k, a := range cl.Actions {
		if len(a.Calls) != 1 || a.Calls[0].Raw != "" {
			continue
		}
		bc := &a.Calls[0]
		from := write
		switch bc.Func {
		case "getBase":
			from = read
		case "addBase", "setBase":
		default:
			continue
		}
		if calls[bc.Path] == nil {
			calls[bc.Path] = map[string][]*BaseCall{}
		}
		calls[bc.Path][bc.Func] = append(calls[bc.Path][bc.Func], bc)
		for _, m := range ownCallRe.FindAllStringSubmatch(code[k], -1) {
			if r := from[m[1]]; r != nil && r.Key == bc.Key {
				found[bc] = r
			}
		}
	}
	for _, byFunc := range calls {
		if len(byFunc) != 3 { // no get, no add or no set
			continue
		}
		all := slices.Concat(byFunc["getBase"], byFunc["addBase"], byFunc["setBase"])
		if slices.ContainsFunc(all, func(bc *BaseCall) bool { return !found[bc].equal(found[all[0]]) }) {
			continue
		}
		for _, bc := range all {
			bc.Rows = found[bc]
		}
	}
}

var ownCallRe = regexp.MustCompile(`\$this->(\w+)\s*\(`)
