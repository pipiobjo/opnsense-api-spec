// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestLost: a write or a field that the same software confirmed before and
// not any more is named; other software and a smaller run are not compared; a
// loss that is meant holds from its generator on, until the report compared
// with is of that generator.
func TestLost(t *testing.T) {
	report := func(gen, comp string, status Status, fields ...string) *Report {
		r := &Report{Generator: gen, Composition: comp, Packages: []string{"opnsense"},
			Results: []*Result{{Path: "/a/add", Check: CheckWriteCycle, Status: status, Steps: []string{"add"}}, {Path: "/a/set", Check: CheckFieldProbe, Status: StatusOK}}}
		for _, f := range fields {
			r.Results[1].Probes = append(r.Results[1].Probes, Probe{Field: f, Value: "v", Accept: true, Outcome: OutcomeAgreed})
		}
		return r
	}
	before := report("1", "c", StatusOK, "x", "y")
	for name, c := range map[string]struct {
		after *Report
		meant []Withdrawn
		want  string
		ok    bool
	}{
		"nothing":                           {report("2", "c", StatusOK, "x", "y", "z"), nil, "[]", true},
		"a field":                           {report("2", "c", StatusOK, "x"), nil, "[/a/set: no longer confirmed: y]", true},
		"the write":                         {report("2", "c", StatusSkipped, "x", "y"), nil, "[/a/add: no longer confirmed]", true},
		"other software":                    {report("2", "d", StatusOK), nil, "[]", false},
		"a meant field":                     {report("2", "c", StatusOK, "x"), []Withdrawn{{Path: "/a/set", Fields: []string{"y"}, Generator: "2"}}, "[]", true},
		"meant before the last publication": {report("3", "c", StatusOK, "x"), []Withdrawn{{Path: "/a/set", Fields: []string{"y"}, Generator: "2"}}, "[]", true},
		"meant for a later one":             {report("2", "c", StatusOK, "x"), []Withdrawn{{Path: "/a/set", Fields: []string{"y"}, Generator: "3"}}, "[/a/set: no longer confirmed: y]", true},
		"a meant write is not a meant field": {report("2", "c", StatusSkipped, "x"), []Withdrawn{{Path: "/a/add", Generator: "2"}, {Path: "/a/set", Generator: "2"}},
			"[/a/set: no longer confirmed: y]", true},
	} {
		if got, ok := Lost(before, c.after, c.meant); fmt.Sprint(got) != c.want || ok != c.ok {
			t.Errorf("%s: %v %v, want %s %v", name, got, ok, c.want, c.ok)
		}
	}
	// the report compared with already has the entry's version: a loss is new
	if got, _ := Lost(report("2", "c", StatusOK, "x", "y"), report("3", "c", StatusOK, "x"), []Withdrawn{{Path: "/a/set", Fields: []string{"y"}, Generator: "2"}}); fmt.Sprint(got) != "[/a/set: no longer confirmed: y]" {
		t.Errorf("a loss after the published version holds the entry: %v", got)
	}
	less := report("2", "c", StatusOK)
	less.Packages = nil
	if _, ok := Lost(before, less, nil); ok {
		t.Error("a run of fewer packages is compared")
	}
}

// TestWithdrawn: every entry says which generator and why; the real list
// can be read.
func TestWithdrawn(t *testing.T) {
	if _, err := LoadWithdrawn("../../verify/withdrawn.json"); err != nil {
		t.Error(err)
	}
	f := filepath.Join(t.TempDir(), "w.json")
	if err := os.WriteFile(f, []byte(`[{"path": "/a", "generator": "1"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWithdrawn(f); err == nil {
		t.Error("an entry without a reason is read")
	}
}

// TestLostActivation: an activation the test VM could not show is not lost when
// it cannot show it again.
func TestLostActivation(t *testing.T) {
	rep := func(s Status) *Report {
		return &Report{Composition: "c", Results: []*Result{{Path: "/api/x/service/reconfigure", Check: CheckActivation, Status: s}}}
	}
	for _, c := range []struct {
		before, after Status
		lost          int
	}{{StatusOK, StatusOK, 0}, {StatusOK, StatusSkipped, 1}, {StatusSkipped, StatusSkipped, 0}} {
		if lost, ok := Lost(rep(c.before), rep(c.after), nil); !ok || len(lost) != c.lost {
			t.Errorf("%s then %s: %v", c.before, c.after, lost)
		}
	}
}

// TestUnsteadyIsNotLost: a service that does not always stop on a busy machine is
// confirmed in one run and not in the next; that is no loss.
func TestUnsteadyIsNotLost(t *testing.T) {
	report := func(s Status) *Report {
		return &Report{Composition: "c", Results: []*Result{{Path: "/api/maltrail/service/reconfigure", Check: CheckActivation, Status: s}}}
	}
	if got, ok := Lost(report(StatusOK), report(StatusSkipped), nil); len(got) != 0 || !ok {
		t.Errorf("lost %v, compared %v", got, ok)
	}
}
