// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// valueLists returns every list of values the schema defines (an enum, or
// the const of a "format" key), each as its values sorted and joined by
// ", ", with the schema paths that use it.
func valueLists(schema []byte) (map[string][]string, error) {
	var doc any
	if err := json.Unmarshal(schema, &doc); err != nil {
		return nil, err
	}
	lists := map[string][]string{}
	var walk func(n any, path string)
	walk = func(n any, path string) {
		switch n := n.(type) {
		case map[string]any:
			if e, ok := n["enum"].([]any); ok {
				var vals []string
				for _, v := range e {
					vals = append(vals, fmt.Sprint(v))
				}
				slices.Sort(vals)
				k := strings.Join(vals, ", ")
				lists[k] = append(lists[k], path)
			}
			if c, ok := n["const"]; ok && strings.HasSuffix(path, "/format") {
				k := fmt.Sprint(c)
				lists[k] = append(lists[k], path)
			}
			for k, v := range n {
				walk(v, path+"/"+k)
			}
		case []any:
			for i, v := range n {
				walk(v, fmt.Sprintf("%s[%d]", path, i))
			}
		}
	}
	walk(doc, "")
	return lists, nil
}

// classified returns the value lists of the table "Lists of values" in
// docs/capabilities.md (the backticked values of its Values column, sorted
// and joined as valueLists does), each with its "In format 1" column.
func classified(md string) (map[string]string, error) {
	const head = "| Key | Values | In format 1 |"
	i := strings.Index(md, head)
	if i < 0 {
		return nil, fmt.Errorf("table %q not found", head)
	}
	tick := regexp.MustCompile("`([^`]+)`")
	rows := map[string]string{}
	for _, line := range strings.Split(md[i:], "\n")[2:] {
		if !strings.HasPrefix(line, "|") {
			break
		}
		cols := strings.Split(line, "|")
		if len(cols) < 5 {
			return nil, fmt.Errorf("row with too few columns: %s", line)
		}
		var vals []string
		for _, m := range tick.FindAllStringSubmatch(cols[2], -1) {
			vals = append(vals, m[1])
		}
		class := strings.TrimSpace(cols[3])
		if class != "open" && class != "closed" {
			return nil, fmt.Errorf("row %q: %q is neither open nor closed", strings.TrimSpace(cols[1]), class)
		}
		if len(vals) == 0 {
			continue // a list the schema does not enumerate (gap codes)
		}
		slices.Sort(vals)
		rows[strings.Join(vals, ", ")] = class
	}
	return rows, nil
}

// Format 1 promises that a reader stays correct with newer data of the
// same format (docs/capabilities.md, Compatibility rules). For lists of
// values that holds only if each list is declared open (with what a reader
// does with an unknown value) or closed (a new value is a new format).
// Fails when the schema gains a list, or a list gains or loses a value,
// without the table saying how readers treat it; and for a table row the
// schema no longer has.
func TestEveryValueListClassified(t *testing.T) {
	lists, err := valueLists(schemaJSON)
	if err != nil {
		t.Fatal(err)
	}
	md, err := os.ReadFile("../../docs/capabilities.md")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := classified(string(md))
	if err != nil {
		t.Fatal(err)
	}
	for vals, paths := range lists {
		if _, ok := rows[vals]; !ok {
			t.Errorf("schema list [%s] (%s) is not in the table \"Lists of values\" of docs/capabilities.md", vals, strings.Join(paths, ", "))
		}
	}
	for vals := range rows {
		if _, ok := lists[vals]; !ok {
			t.Errorf("table row [%s] matches no list of values in the schema", vals)
		}
	}
	if len(lists) < 10 {
		t.Errorf("only %d value lists found in the schema; the walk is broken", len(lists))
	}
}
