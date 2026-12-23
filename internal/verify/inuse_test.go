// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"slices"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
)

// TestInUse: after the cycle, a host names a new zone and the zone is
// deleted. What the instance does (refuses, deletes the host, or the host
// no longer names it) is a note when the data says the same, a finding
// when it says otherwise, and a note when it says nothing. Nothing the
// check made is left.
func TestInUse(t *testing.T) {
	refused := &ir.InUse{Refused: true}
	handles := func(effect string) *ir.InUse {
		return &ir.InUse{Refused: true, Referrers: []controller.Referrer{{Items: "hosts.host", Field: "zone", Effect: effect}}}
	}
	for _, c := range []struct {
		name, does string
		says       *ir.InUse
		note, find string
	}{
		{"refused as said", "refused", refused, "refused, as the data says", ""},
		{"deleted as said", "deleted", handles(controller.ReferrerDeleted), "deleted, as the data says", ""},
		{"cleared as said", "cleared", handles(controller.ReferrerCleared), "cleared, as the data says", ""},
		{"deleted, said refused", "deleted", refused, "", "deleted, the data says refused"},
		{"refused, said deleted", "refused", handles(controller.ReferrerDeleted), "", "refused, the data says deleted"},
		{"deleted, said nothing", "deleted", nil, "deleted; the data does not say", ""},
	} {
		f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"},
			needZone: true, zoneDel: c.does, inUse: c.says}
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
		if f.readGone > 0 {
			t.Errorf("%s: %d gets of a zone that is gone", c.name, f.readGone)
		}
		if len(f.entries) > 0 || len(f.zones) > 0 {
			t.Errorf("%s: left hosts %v, zones %v", c.name, f.entries, f.zones)
		}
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
