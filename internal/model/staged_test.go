// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package model

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// TestStaged: a model whose save is a reviewed form of a class in
// stagedModels holds back writes and says which fields it stores at once;
// another form of the same class still holds back writes, with the fields
// unknown (Unreviewed); a class outside the table stores as it is written.
func TestStaged(t *testing.T) {
	ni := `opnsense\interfaces\networkinterface`
	idx := &TypeIndex{code: map[string]string{}, methodCode: map[string]map[string]string{}}
	for c, src := range map[string]string{
		ni:                     "class NetworkInterface { public function serializeToConfig() { return parent::serializeToConfig(); } }",
		`opnsense\auth\apikey`: "class ApiKey { public function serializeToConfig() { return true; } }",
	} {
		idx.code[c], idx.methodCode[c] = src, methods(src)
	}

	s := idx.stagedFor(&Model{Class: `OPNsense\Interfaces\NetworkInterface`})
	if s == nil || s.Items != "interface" || s.Config != "interfaces" {
		t.Fatalf("assignments: %+v, want staged list interface kept at interfaces", s)
	}
	if s.Unreviewed == "" || !strings.HasPrefix(s.Unreviewed, `OPNsense\Interfaces\NetworkInterface::serializeToConfig `) || s.AddStores != nil || s.SetStores != nil {
		t.Errorf("an unreviewed form: %+v, want Unreviewed and no fields", s)
	}
	if s := idx.stagedFor(&Model{Class: `OPNsense\Auth\ApiKey`}); s != nil {
		t.Errorf("API keys: %+v, want nil (stored as written)", s)
	}
	if f := idx.stagedForms(); len(f) != 1 || !strings.HasSuffix(f[0], "NOT REVIEWED") {
		t.Errorf("forms: %v", f)
	}
}

// TestLiveStaged: on the golden release (26.7.7) the assignments' save is
// reviewed; a new assignment stores its device and description at once,
// a change its description and lock, everything else waits for the apply.
func TestLiveStaged(t *testing.T) {
	if _, err := os.Stat(liveApp); err != nil {
		if os.Getenv("GOLDEN_REQUIRED") == "1" {
			t.Fatalf("%s not extracted", liveApp)
		}
		t.Skip("no fetched release in .cache")
	}
	models, idx, err := LoadAll(liveApp)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range idx.stagedForms() {
		if strings.HasSuffix(f, "NOT REVIEWED") {
			t.Errorf("not reviewed: %s", f)
		}
	}
	var staged []string
	for _, m := range models {
		if m.Staged != nil {
			staged = append(staged, m.Class)
		}
		if m.Class != `OPNsense\Interfaces\NetworkInterface` {
			continue
		}
		s := m.Staged
		if s == nil || s.Unreviewed != "" || !slices.Equal(s.AddStores, []string{"descr", "if"}) || !slices.Equal(s.SetStores, []string{"descr", "lock"}) {
			t.Errorf("assignments: %+v", s)
		}
	}
	if !slices.Equal(staged, []string{`OPNsense\Interfaces\NetworkInterface`}) {
		t.Errorf("staged models %v, want the assignments only (API keys and tools store as written)", staged)
	}
}
