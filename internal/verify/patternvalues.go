// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"regexp/syntax"
	"strings"
	"unicode"
)

// examples: strings a pattern may match, built from its syntax: each
// repeat its least number of times, or once more, and each alternation
// its first or its last branch. Candidates only: the caller checks them
// with the field's limits (anchors, length, case).
func examples(pattern string) []string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	re = re.Simplify()
	var out []string
	for _, more := range []bool{false, true} {
		for _, last := range []bool{false, true} {
			var b strings.Builder
			example(re, &b, more, last)
			out = append(out, b.String())
		}
	}
	return out
}

func example(re *syntax.Regexp, b *strings.Builder, more, last bool) {
	switch re.Op {
	case syntax.OpLiteral:
		s := string(re.Rune)
		if re.Flags&syntax.FoldCase != 0 {
			s = strings.ToLower(s) // (?i): the case a person writes
		}
		b.WriteString(s)
	case syntax.OpCharClass:
		b.WriteRune(classRune(re.Rune))
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteByte('x')
	case syntax.OpCapture:
		example(re.Sub[0], b, more, last)
	case syntax.OpConcat:
		for _, s := range re.Sub {
			example(s, b, more, last)
		}
	case syntax.OpAlternate:
		i := 0
		if last {
			i = len(re.Sub) - 1
		}
		example(re.Sub[i], b, more, last)
	case syntax.OpStar, syntax.OpQuest:
		if more {
			example(re.Sub[0], b, more, last)
		}
	case syntax.OpPlus:
		example(re.Sub[0], b, more, last)
		if more {
			example(re.Sub[0], b, more, last)
		}
	case syntax.OpRepeat:
		n := re.Min
		if more && (re.Max < 0 || re.Max > n) {
			n++
		}
		for range n {
			example(re.Sub[0], b, more, last)
		}
	}
	// anchors, word boundaries and empty matches add nothing
}

// preferred: characters an example takes from a class, in this order,
// before the class's first printable one
const preferred = "axz0A-._/:"

// classRune: a character of the class (pairs of range bounds), printable
// and not a space where it has one.
func classRune(ranges []rune) rune {
	in := func(c rune) bool {
		for i := 0; i+1 < len(ranges); i += 2 {
			if ranges[i] <= c && c <= ranges[i+1] {
				return true
			}
		}
		return false
	}
	for _, c := range preferred {
		if in(c) {
			return c
		}
	}
	for i := 0; i+1 < len(ranges); i += 2 {
		for c := max(ranges[i], '!'); c <= ranges[i+1] && c < 0x7f; c++ {
			if unicode.IsPrint(c) {
				return c
			}
		}
	}
	if in(' ') {
		return ' '
	}
	if len(ranges) > 0 {
		return ranges[0]
	}
	return 'x'
}

// mutationChars: what a refused value is made of, by replacing,
// inserting or appending one character of an accepted one; whitespace
// last, so that a pattern refuses the value rather than a check of
// spaces or newlines
const mutationChars = "!~{\",#x0A/ \n\x01"

// mutations: values one character away from v.
func mutations(v string) []string {
	var out []string
	r := []rune(v)
	for _, c := range mutationChars {
		for i := range r {
			out = append(out, string(r[:i])+string(c)+string(r[i+1:]))
		}
		out = append(out, v+string(c), string(c)+v)
	}
	for i := range r {
		out = append(out, string(r[:i])+string(r[i+1:]))
	}
	return out
}
