// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"maps"
	"slices"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
)

// TestInUse: after the cycle, a host names a new zone and the zone is
// deleted. What the instance does (refuses, deletes the host, or the host
// no longer names it) is a note when the data says the same and a finding
// when it says otherwise. A refusal or a deletion the data does not state
// is a finding too, unless the delete carries the gap custom-logic; a
// cleared reference it does not state is a note. Each check is counted by
// how it compared. A zone named by its refid (as a certificate) is named
// so. Nothing the check made is left.
func TestInUse(t *testing.T) {
	refused := &ir.InUse{Refused: true}
	handles := func(effect string) *ir.InUse {
		return &ir.InUse{Refused: true, Referrers: []controller.Referrer{{Items: "hosts.host", Field: "zone", Effect: effect}}}
	}
	custom := []gap.Gap{gap.New(gap.CustomLogic, "test")}
	for _, c := range []struct {
		name, does string
		says       *ir.InUse
		gaps       []gap.Gap
		byRefid    bool
		note, find string
		outcome    string
	}{
		{"refused as said", "refused", refused, nil, false, "refused, as the data says", "", InUseConfirmed},
		{"deleted as said", "deleted", handles(controller.ReferrerDeleted), nil, false, "deleted, as the data says", "", InUseConfirmed},
		{"cleared as said", "cleared", handles(controller.ReferrerCleared), nil, false, "cleared, as the data says", "", InUseConfirmed},
		{"deleted, said refused", "deleted", refused, nil, false, "", "deleted, the data says refused", InUseMismatch},
		{"refused, said deleted", "refused", handles(controller.ReferrerDeleted), nil, false, "", "refused, the data says deleted", InUseMismatch},
		{"deleted, said nothing", "deleted", nil, nil, false, "", "deleted; the data does not say", InUseUndeclared},
		{"refused, said nothing", "refused", nil, nil, false, "", "refused; the data does not say", InUseUndeclared},
		{"refused, said nothing, custom-logic", "refused", nil, custom, false, "refused; the data does not say, its gap custom-logic does", "", InUseExplained},
		{"cleared, said nothing", "cleared", nil, nil, false, "cleared; the data does not say", "", InUseSilent},
		{"refused by refid as said", "refused", refused, nil, true, "refused, as the data says", "", InUseConfirmed},
	} {
		f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"},
			needZone: true, zoneDel: c.does, inUse: c.says, zoneGaps: c.gaps, byRefid: c.byRefid}
		r := hostCycle(t, f)
		const what = "deleting an entry of zones.zone that zone names: "
		hasNote := slices.Contains(r.Notes, what+c.note)
		hasFinding := slices.ContainsFunc(r.Findings, func(s string) bool { return s == what+c.find })
		if c.note != "" && !hasNote || c.find != "" && !hasFinding || c.find == "" && len(r.Findings) > 0 {
			t.Errorf("%s: notes %q, findings %q", c.name, r.Notes, r.Findings)
		}
		if c.find != "" && r.Status != StatusMismatch {
			t.Errorf("%s: status %s with a finding", c.name, r.Status)
		}
		if !maps.Equal(r.InUse, map[string]int{c.outcome: 1}) {
			t.Errorf("%s: counted %v, want 1 %s", c.name, r.InUse, c.outcome)
		}
		if f.readGone > 0 {
			t.Errorf("%s: %d gets of a zone that is gone", c.name, f.readGone)
		}
		if len(f.entries) > 0 || len(f.zones) > 0 {
			t.Errorf("%s: left hosts %v, zones %v", c.name, f.entries, f.zones)
		}
	}
}

// TestInUseCounted: the summary of a report adds up the checks of all its
// results by how they compared, and prints them on one line.
func TestInUseCounted(t *testing.T) {
	s := Summarize([]*Result{
		{Check: CheckWriteCycle, InUse: map[string]int{InUseConfirmed: 2, InUseNotTested: 1}},
		{Check: CheckWriteCycle, InUse: map[string]int{InUseConfirmed: 1, InUseUndeclared: 1}},
		{Check: CheckWriteCycle},
	})
	if want := map[string]int{InUseConfirmed: 3, InUseNotTested: 1, InUseUndeclared: 1}; !maps.Equal(s.InUse, want) {
		t.Errorf("counted %v, want %v", s.InUse, want)
	}
	if !slices.Contains(s.Lines(), "deletes of an entry in use: 3 confirmed, 1 not-tested, 1 undeclared") {
		t.Errorf("lines %q", s.Lines())
	}
}

// TestInUseOutcome: refused only with OPNsense's own error answer while the
// entry is still there; a referring entry that still names it is kept.
func TestInUseOutcome(t *testing.T) {
	msg := map[string]any{"errorMessage": "x"}
	for _, c := range []struct {
		named, referring bool
		code             int
		answer           map[string]any
		field, want      string
	}{
		{true, true, 500, msg, "z1", inUseRefused},
		{true, true, 500, nil, "z1", ""},
		{true, true, 200, map[string]any{"result": "failed"}, "z1", ""},
		{false, false, 200, nil, "", controller.ReferrerDeleted},
		{false, true, 200, nil, "a,z1", inUseKept},
		{false, true, 200, nil, "a", controller.ReferrerCleared},
	} {
		if got := inUseOutcome(c.named, c.referring, c.code, c.answer, c.field, "z1"); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}
