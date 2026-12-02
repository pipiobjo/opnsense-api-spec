// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package php

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzScan runs every scanner function on arbitrary input. The input comes
// from OPNsense packages, so a malformed or hostile file must not crash the
// generator, and each function must keep its contract: an index it returns
// points at what it promises. go test runs the seeds; go test -fuzz
// FuzzScan ./internal/php explores.
func FuzzScan(f *testing.F) {
	seeds, _ := filepath.Glob("../controller/testdata/*.php")
	for _, s := range seeds {
		if b, err := os.ReadFile(s); err == nil {
			f.Add(string(b))
		}
	}
	for _, s := range []string{
		"", "'", "\"", "'\\", "/*", "/* x", "//", "#", "(", ")", "{'}'}", "a;", "f('a;', [1, (2)]);",
		"namespace A\\B;\nuse C\\D as E;\nabstract class X extends E { function f() { return '}'; } }",
		"class Y {", "class Z extends", "\"\\\"\" /* \" */ ;",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		code := StripComments(src)
		if !strings.ContainsAny(src, "/#") && code != src {
			t.Fatalf("StripComments changed code without comments: %q -> %q", src, code)
		}
		for i := 0; i < len(code); i++ {
			if o, c, ok := pair(code[i]); ok {
				if m := Match(code, i, o, c); m != -1 && (m < i || code[m] != c) {
					t.Fatalf("Match(%q, %d) = %d, not a %q", code, i, m, c)
				}
			}
		}
		if e := StatementEnd(code, 0); e != -1 && code[e] != ';' {
			t.Fatalf("StatementEnd(%q) = %d, not a ';'", code, e)
		}
		for _, a := range SplitArgs(code) {
			if a != strings.TrimSpace(a) { // empty is kept: it holds the position (f(, x))
				t.Fatalf("SplitArgs(%q) gave %q", code, a)
			}
		}
		h := ParseHeader(code)
		for _, c := range Classes(code, h) {
			if !strings.HasPrefix(c.Body, "{") || !strings.Contains(code, c.Body) {
				t.Fatalf("class %s of %q: body %q", c.Name, code, c.Body)
			}
		}
	})
}

func pair(b byte) (byte, byte, bool) {
	switch b {
	case '(':
		return '(', ')', true
	case '[':
		return '[', ']', true
	case '{':
		return '{', '}', true
	}
	return 0, 0, false
}
