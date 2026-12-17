// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var updateStatements = flag.Bool("update-statements", false, "write docs/statements.md")

type statement struct{ Key, Says, Check, None, Consumer string }

func loadStatements(t *testing.T) []statement {
	t.Helper()
	b, err := os.ReadFile("statements.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Statements []statement }
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f.Statements
}

// statementKeys: the keys of the schema that say something about the firewall.
// Left out: what addresses the data itself (in), the test's evidence
// (verification), the catalog's structure, and the members of a format, which
// TestEveryClaimProbed holds to the probes of its kind.
func statementKeys(t *testing.T) []string {
	t.Helper()
	var s struct {
		Defs map[string]struct {
			Properties map[string]json.RawMessage
		} `json:"$defs"`
	}
	if err := json.Unmarshal(schemaJSON, &s); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, def := range []string{"api", "operation", "action", "field"} {
		for k := range s.Defs[def].Properties {
			if k != "in" {
				out = append(out, def+"."+k)
			}
		}
	}
	var limits struct {
		Properties map[string]json.RawMessage
	}
	if err := json.Unmarshal(s.Defs["field"].Properties["limits"], &limits); err != nil {
		t.Fatal(err)
	}
	for k := range limits.Properties {
		out = append(out, "limits."+k)
	}
	slices.Sort(out)
	return out
}

// TestEveryStatementListed: no statement without the check that can refute it,
// or the reason why nothing can. The check has to exist.
func TestEveryStatementListed(t *testing.T) {
	known := map[string]bool{}
	for _, f := range []string{"status.go", "probe.go", "inert.go", "omit.go"} {
		b, err := os.ReadFile("../verify/" + f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`(?m)^\s*(?:const )?(?:Check|Claim)\w+\s+(?:Check|Claim) = "([a-z-]+)"`).FindAllStringSubmatch(string(b), -1) {
			known[m[1]] = true
		}
	}
	listed := map[string]bool{}
	for _, s := range loadStatements(t) {
		if listed[s.Key] {
			t.Errorf("%s: listed twice", s.Key)
		}
		listed[s.Key] = true
		switch {
		case s.Says == "":
			t.Errorf("%s: does not say what it says", s.Key)
		case (s.Check == "") == (s.None == ""):
			t.Errorf("%s: needs a check, or the reason why there is none", s.Key)
		case s.Check != "" && !known[s.Check]:
			t.Errorf("%s: internal/verify has no check %q", s.Key, s.Check)
		}
	}
	keys := statementKeys(t)
	for _, k := range keys {
		if !listed[k] {
			t.Errorf("%s: a statement no check is named for; add it to statements.json", k)
		}
		delete(listed, k)
	}
	for k := range listed {
		t.Errorf("%s: no key of the schema", k)
	}
}

// TestStatementsDocument: docs/statements.md is made from statements.json.
func TestStatementsDocument(t *testing.T) {
	var b strings.Builder
	b.WriteString("# What the data states, what checks it, what a consumer does\n\n" +
		"Made from `internal/capability/statements.json`; change that file, then run\n" +
		"`go test ./internal/capability -run Statements -update-statements`.\n\n" +
		"A statement that nothing tries to refute can be wrong for months: up to\n" +
		"generator 0.35.0 the test left out every field the data called ineffective, and\n" +
		"some of them were not. So every key has a check of the contract test, or the\n" +
		"reason why it has none.\n\n" +
		"| Key | States | Refuted by | A consumer |\n|---|---|---|---|\n")
	for _, s := range loadStatements(t) {
		by := "`" + s.Check + "`"
		if s.Check == "" {
			by = "nothing: " + s.None
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", s.Key, s.Says, by, s.Consumer)
	}
	const file = "../../docs/statements.md"
	if *updateStatements {
		if err := os.WriteFile(file, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(file)
	if err != nil || string(got) != b.String() {
		t.Errorf("%s differs from statements.json (%v); run with -update-statements", file, err)
	}
}
