// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package model

import (
	"regexp"
	"strings"
)

// NewFilter: the filter of a relation on field with the PHP pattern php,
// in Go where Go can express it. A leading negative lookahead, which Go
// regexp lacks, is split as PCRE reads it: ^(?!A)B matches a value that
// does not start with A (Unless, ^A) and matches ^B (Pattern). The
// filters of interface fields are mostly of that kind: enable /^(?!0).*$/,
// a device that is not a GRE tunnel or loopback /^(?!gre|lo)/.
func NewFilter(field, php string) Filter {
	f := Filter{Field: field, PHP: php}
	if p, ok := GoSearch(php); ok {
		f.Pattern = p
		return f
	}
	if a, b, ok := splitLookahead(php); ok {
		u, okU := GoSearch(a)
		p, okP := GoSearch(b)
		if okU && okP {
			f.Unless, f.Pattern = u, p
		}
	}
	return f
}

// Match: whether value v passes the filter (preg_match: a match anywhere
// counts, the patterns anchor themselves); ok false when Go cannot
// express its pattern.
func (f Filter) Match(v string) (match, ok bool) {
	if f.Pattern == "" {
		return false, false
	}
	if f.Unless != "" && search(f.Unless, v) {
		return false, true
	}
	return search(f.Pattern, v), true
}

func search(pattern, v string) bool {
	re, ok := compiled.Load(pattern)
	if !ok {
		re, _ = compiled.LoadOrStore(pattern, regexp.MustCompile(pattern))
	}
	return re.(*regexp.Regexp).MatchString(v)
}

// splitLookahead: a PHP pattern "/^(?!A)B/flags" as the two patterns
// "/^(?:A)/flags" and "/^B/flags"; false for any other form.
func splitLookahead(php string) (unless, rest string, ok bool) {
	if len(php) < 2 {
		return "", "", false
	}
	d := php[0]
	end := strings.LastIndexByte(php, d)
	if end <= 0 {
		return "", "", false
	}
	expr, flags := php[1:end], php[end+1:]
	if !strings.HasPrefix(expr, "^(?!") {
		return "", "", false
	}
	close := closingParen(expr, 1)
	if close < 0 {
		return "", "", false
	}
	a, b := expr[4:close], expr[close+1:]
	// a "$" that ends the lookahead ends the value, as at the end of a
	// pattern (GoSearch reads it so only there)
	tail := ""
	if strings.HasSuffix(a, "$") && !strings.HasSuffix(a, `\$`) {
		a, tail = strings.TrimSuffix(a, "$"), "$"
	}
	ds := string(d)
	return ds + "^(?:" + a + ")" + tail + ds + flags, ds + "^" + b + ds + flags, true
}

// closingParen: the index of the parenthesis that closes the one at open,
// skipping escapes and character classes; -1 when there is none.
func closingParen(expr string, open int) int {
	depth, class := 0, false
	for i := open; i < len(expr); i++ {
		switch c := expr[i]; {
		case c == '\\':
			i++
		case class:
			class = c != ']'
		case c == '[':
			class = true
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// Admits: whether an entry with the values row passes the relation's
// filters; a field the row lacks reads as "0", and with FalsePasses a
// value PHP reads as false passes. ok false when a filter has no Go form.
func (r Relation) Admits(row map[string]string) (match, ok bool) {
	for _, f := range r.Filters {
		v, has := row[f.Field]
		if !has {
			v = "0"
		}
		if r.FalsePasses && (v == "" || v == "0") {
			continue
		}
		m, known := f.Match(v)
		if !known {
			return false, false
		}
		if !m {
			return false, true
		}
	}
	return true, true
}
