// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// TestInUse: after the cycle, a host names a new zone and the zone is
// deleted. What the instance does (refuses, deletes the host, or the host
// no longer names it) is a note when the data says the same and a finding
// when it says otherwise. A refusal or a deletion the data does not state
// is a finding too, unless the delete carries the gap in-use-unknown; a
// cleared reference it does not state is a note. Each check is counted by
// how it compared. A zone named by its refid (as a certificate) is named
// so. Nothing the check made is left.
func TestInUse(t *testing.T) {
	refused, kept := zoneUse(model.EffectRefused), zoneUse(model.EffectKept)
	handles := zoneUse
	custom := []gap.Gap{gap.New(gap.InUseUnknown, "test")}
	for _, c := range []struct {
		name, does string
		says       *ir.InUse
		gaps       []gap.Gap
		byRefid    bool
		note, find string
		outcome    string
	}{
		{"refused as said", "refused", refused, nil, false, "refused, as the data says", "", InUseConfirmed},
		{"deleted as said", "deleted", handles(model.EffectDeleted), nil, false, "deleted, as the data says", "", InUseConfirmed},
		{"cleared as said", "cleared", handles(model.EffectCleared), nil, false, "cleared, as the data says", "", InUseConfirmed},
		{"deleted, said refused", "deleted", refused, nil, false, "", "deleted, the data says refused", InUseMismatch},
		{"refused, said deleted", "refused", handles(model.EffectDeleted), nil, false, "", "refused, the data says deleted", InUseMismatch},
		{"deleted, said nothing", "deleted", nil, nil, false, "", "deleted; the data does not say", InUseUndeclared},
		{"refused, said nothing", "refused", nil, nil, false, "", "refused; the data does not say", InUseUndeclared},
		{"refused, said nothing, in-use-unknown", "refused", nil, custom, false, "refused; the data does not say, its gap in-use-unknown does", "", InUseExplained},
		{"cleared, said nothing", "cleared", nil, nil, false, "", "cleared; the data does not say", InUseUndeclared},
		{"kept as said", "", kept, nil, false, "kept, as the data says", "", InUseConfirmed},
		{"kept, said refused", "", refused, nil, false, "", "kept, the data says refused", InUseMismatch},
		{"cleared, said kept", "cleared", kept, nil, false, "", "cleared, the data says kept", InUseMismatch},
		{"kept, said nothing, in-use-unknown", "", nil, custom, false, "kept; the data does not say, its gap in-use-unknown does", "", InUseExplained},
		{"refused by refid as said", "refused", refused, nil, true, "refused, as the data says", "", InUseConfirmed},
	} {
		f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"},
			needZone: !c.byRefid, zoneDel: c.does, inUse: c.says, zoneGaps: c.gaps, byRefid: c.byRefid}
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
		// the add's zone and one more for the field probes: the check names
		// the second rather than make a third (a list of unique values has
		// none left for it)
		if f.zoneN != 2 {
			t.Errorf("%s: %d zones made, want 2", c.name, f.zoneN)
		}
		if len(f.entries) > 0 || len(f.zones) > 0 {
			t.Errorf("%s: left hosts %v, zones %v", c.name, f.entries, f.zones)
		}
	}
}

// TestInUseReadsStored: the zone is deleted and the host still names it, but
// a get shows the field empty (it shows only the zones there are, as
// OPNsense's option fields do). The check reads what the host stores: from
// the configuration, else, where the configuration keeps the hosts without
// their uuid (interface assignments), from the search row; a reference left
// behind is kept, not cleared. The data says kept: a reference cleared
// contradicts it. Where neither has it, the delete is not
// tested rather than counted as cleared.
func TestInUseReadsStored(t *testing.T) {
	const what = "deleting an entry of zones.zone that zone names: "
	for _, c := range []struct {
		name, does                 string
		configByName, searchNoZone bool
		note, outcome              string
	}{
		{"left behind, in the configuration", "", false, false, "kept, as the data says", InUseConfirmed},
		{"left behind, in the search row", "", true, false, "kept, as the data says", InUseConfirmed},
		{"cleared, in the search row", "cleared", true, false, "cleared, the data says kept", InUseMismatch},
		{"left behind, nowhere to read", "", true, true, "not tested (what the entry of hosts.host holds now is neither in the configuration nor in a search row)", InUseNotTested},
	} {
		f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"},
			needZone: true, zoneDel: c.does, configByName: c.configByName, searchNoZone: c.searchNoZone, inUse: zoneUse(model.EffectKept)}
		r := hostCycle(t, f)
		said := r.Notes
		if c.outcome == InUseMismatch {
			said = r.Findings
		}
		if !slices.Contains(said, what+c.note) || c.outcome != InUseMismatch && len(r.Findings) > 0 {
			t.Errorf("%s: notes %q, findings %q", c.name, r.Notes, r.Findings)
		}
		if !maps.Equal(r.InUse, map[string]int{c.outcome: 1}) {
			t.Errorf("%s: counted %v, want 1 %s", c.name, r.InUse, c.outcome)
		}
		if len(f.entries) > 0 || len(f.zones) > 0 {
			t.Errorf("%s: left hosts %v, zones %v", c.name, f.entries, f.zones)
		}
	}
}

// TestStoredIn: the text of a field of the entry with the uuid, nested
// fields by their dotted path; another entry's field, a uuid only named in
// text, or a missing entry do not count.
func TestStoredIn(t *testing.T) {
	cfg := []byte(`<?xml version="1.0"?>
<opnsense><monit><service uuid="a"><tests>t1,t2</tests><opts><depends>s9</depends></opts></service>
<service uuid="b"><tests/></service></monit><revision><description>/api/x/del/c made changes</description></revision></opnsense>`)
	for _, c := range []struct {
		uuid, path, want string
		ok               bool
	}{
		{"a", "tests", "t1,t2", true},
		{"a", "opts.depends", "s9", true},
		{"a", "depends", "", true},
		{"b", "tests", "", true},
		{"c", "tests", "", false},
	} {
		if got, ok := storedIn(cfg, c.uuid, c.path); got != c.want || ok != c.ok {
			t.Errorf("%s %s: %q %v, want %q %v", c.uuid, c.path, got, ok, c.want, c.ok)
		}
	}
}

// TestInUseWithOtherValues: a host may name a zone only on interface opt1
// (a rule over several fields), and the cycle's host is on lan. The host
// for the check is added as the sample has it, and the zone written with
// the value of iface that lets it: the one the list's sample gives for the
// field, else the one the field probes find where the data names the rule
// (model-validation). Without either the delete stays untested.
func TestInUseWithOtherValues(t *testing.T) {
	const id = "x/settings#hosts.host"
	for _, c := range []struct {
		name       string
		ruleUnsaid bool
		sample     *sample
		outcome    string
	}{
		{"the data names the rule", false, nil, InUseConfirmed},
		{"the sample gives the value", true, &sample{With: []with{{Fields: []string{"zone"}, Values: map[string]string{"iface": "opt1"}}}}, InUseConfirmed},
		{"neither", true, nil, InUseNotTested},
	} {
		samples[id] = c.sample
		f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN", "opt1": "OPT1"},
			byRefid: true, zoneOnOpt1: true, ruleUnsaid: c.ruleUnsaid, zoneDel: "refused", inUse: zoneUse(model.EffectRefused)}
		r := hostCycle(t, f)
		delete(samples, id)
		if !maps.Equal(r.InUse, map[string]int{c.outcome: 1}) {
			t.Errorf("%s: notes %q, findings %q, counted %v", c.name, r.Notes, r.Findings, r.InUse)
		}
		if len(f.entries) > 0 || len(f.zones) > 0 {
			t.Errorf("%s: left hosts %v, zones %v", c.name, f.entries, f.zones)
		}
	}
}

// TestInUseNamesAnEntryMadeBefore: the check names the newest entry the run
// made, and makes one only when there is none: not one the sample names in
// another field (the host it adds keeps the sample's other values, and an
// entry deleted under them would make that add fail), and not one passed
// over (the host was refused with it). The sample naming it in the field
// itself is no reason: the host names it anyway.
func TestInUseNamesAnEntryMadeBefore(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}, needZone: true}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	w, hosts := hostWriter(t, srv, f)
	zones := w.byList[listKey(`Test\Zones`, "zones.zone")]
	field := naming(node(hosts.entry, "zone"))
	z1, _, drop := w.create(zones, nil, 1)
	if z1 == "" {
		t.Fatal("no zone made")
	}
	defer drop()
	for _, c := range []struct {
		name   string
		sample map[string]any
		passed map[string]bool
		reuse  bool
	}{
		{"sample names none", map[string]any{}, nil, true},
		{"sample names it in the field", map[string]any{"zone": z1}, nil, true},
		{"sample names it in another field", map[string]any{"description": z1}, nil, false},
		{"passed over", map[string]any{}, map[string]bool{z1: true}, false},
	} {
		n := f.zoneN
		id, key, cleanup, why := w.nameIn(hosts, zones, field, "zone", c.sample, c.passed, func() []string { return w.templateOffers(hosts, "zone") })
		if c.reuse && (id != z1 || key != z1 || cleanup != nil || f.zoneN != n) {
			t.Errorf("%s: %q %q %v %q, want the zone made", c.name, id, key, cleanup != nil, why)
		}
		if !c.reuse && (id == "" || id == z1 || key != id || cleanup == nil || f.zoneN != n+1) {
			t.Errorf("%s: %q %q %v %q, want a new zone", c.name, id, key, cleanup != nil, why)
		}
		if cleanup != nil {
			cleanup()
		}
	}
}

// TestInUseNextWhenRefused: the host for the check is refused with the
// zone made last (for another field: a monit service that took the name the
// sample gives), and the list has no set to name it afterwards. The check
// names the zone made before it.
func TestInUseNextWhenRefused(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"},
		needZone: true, refuseZone: "z2", zoneDel: "refused", inUse: zoneUse(model.EffectRefused)}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	w, hosts := hostWriter(t, srv, f)
	hosts.set = nil
	zones := w.byList[listKey(`Test\Zones`, "zones.zone")]
	var drops []func() []string
	for range 2 {
		id, _, drop := w.create(zones, nil, 1)
		if id == "" {
			t.Fatal("no zone made")
		}
		drops = append(drops, drop)
	}
	sample := map[string]any{"hostname": "ct1", "server": "192.0.2.10", "iface": "lan", "zone": "z1"}
	note, findings, outcome := w.inUse(hosts, sample, probeField{path: "zone", node: node(hosts.entry, "zone")})
	if outcome != InUseConfirmed || len(findings) > 0 {
		t.Errorf("note %q, findings %q, outcome %s, zones %v", note, findings, outcome, f.zones)
	}
	for _, d := range drops {
		d()
	}
	if len(f.entries) > 0 || len(f.zones) > 0 {
		t.Errorf("left hosts %v, zones %v", f.entries, f.zones)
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
		{true, true, 500, msg, "z1", model.EffectRefused},
		{true, true, 500, nil, "z1", ""},
		{true, true, 200, map[string]any{"result": "failed"}, "z1", ""},
		{false, false, 200, nil, "", model.EffectDeleted},
		{false, true, 200, nil, "a,z1", model.EffectKept},
		{false, true, 200, nil, "a", model.EffectCleared},
	} {
		if got := inUseOutcome(c.named, c.referring, c.code, c.answer, c.field, "z1"); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// TestInUseReferringFirst: two zones the instance came with, so the cycle
// makes none, and a host and a zone must not share a name. A new zone takes
// the name the host's sample gives (the cycle's host is gone): the host for
// the check is added first, then the zone, then the zone written into it.
// The zones the instance came with stay.
func TestInUseReferringFirst(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{"s1": "system1", "s2": "system2"}, options: map[string]string{"lan": "LAN"},
		byRefid: true, sharedNames: true, zoneDel: "refused", inUse: zoneUse(model.EffectRefused)}
	r := hostCycle(t, f)
	if !maps.Equal(r.InUse, map[string]int{InUseConfirmed: 1}) || len(r.Findings) > 0 {
		t.Errorf("notes %q, findings %q, counted %v", r.Notes, r.Findings, r.InUse)
	}
	if len(f.entries) > 0 || !maps.Equal(f.zones, map[string]string{"s1": "system1", "s2": "system2"}) {
		t.Errorf("left hosts %v, zones %v", f.entries, f.zones)
	}
}

// TestKeyOf: the key an entry is offered by is the one its relation names,
// with the prefix (a loopback as lo<deviceId>), before any other value of
// the entry that happens to be offered; without a relation to the list,
// any offered value of it.
func TestKeyOf(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"zone": map[string]any{"name": "x", "number": "7"}})
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	w := &writer{c: c}
	to := &family{add: &ir.Endpoint{Model: `Test\Zones`, ModelPath: "zones.zone"}, get: &ir.Endpoint{Path: "/api/x/zones/getZone", Wrapper: "zone"}}
	byNumber := []model.Relation{{Source: "test.zones", Items: "zones.zone", Key: "number", Prefix: "zone"}}
	other := []model.Relation{{Source: "test.other", Items: "others.other", Key: "number", Prefix: "zone"}}
	keys := []string{"x", "zone7"}
	if got := w.keyOf(to, byNumber, "u1", keys); got != "zone7" {
		t.Errorf("by its relation: %q, want zone7", got)
	}
	if got := w.keyOf(to, other, "u1", keys); got != "x" {
		t.Errorf("a relation to another list: %q, want any offered value (x)", got)
	}
	// a field without options (a rule's source names an alias in free text)
	// gets the key its relation names; without a key, the uuid
	if got := w.keyOf(to, []model.Relation{{Source: "test.zones", Items: "zones.zone", Key: "name"}}, "u1", nil); got != "x" {
		t.Errorf("free text by name: %q, want x", got)
	}
	if got := w.keyOf(to, []model.Relation{{Source: "test.zones", Items: "zones.zone"}}, "u1", nil); got != "u1" {
		t.Errorf("free text by uuid: %q, want u1", got)
	}
	if got := w.keyOf(to, byNumber, "u1", []string{"u1"}); got != "u1" {
		t.Errorf("offered by uuid: %q", got)
	}
}

// zoneUse: the data says the delete of a zone has effect on the hosts that
// name it in their field zone.
func zoneUse(effect string) *ir.InUse {
	return &ir.InUse{Fields: []ir.FieldEffect{{Items: "hosts.host", Field: "zone", Effect: effect}}}
}

// TestInUseApplies: where the data says the delete's apply does it (the
// interface assignment's reconfigure deletes the rules on it), the check
// applies the deletion before it reads the referring entry: the effect is
// confirmed. Data that does not say so is not applied, and what the delete
// alone did (the reference kept) is a mismatch.
func TestInUseApplies(t *testing.T) {
	onApply := &ir.InUse{Fields: []ir.FieldEffect{{Items: "hosts.host", Field: "zone", Effect: model.EffectDeleted, Apply: true}}}
	for _, c := range []struct {
		name    string
		says    *ir.InUse
		note    string
		find    string
		applied int
	}{
		{"applied", onApply, "deleted, as the data says", "", 1},
		{"not said", zoneUse(model.EffectDeleted), "", "kept, the data says deleted", 0},
	} {
		f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"},
			needZone: true, zoneDel: "on-apply", inUse: c.says}
		r := hostCycle(t, f)
		const what = "deleting an entry of zones.zone that zone names: "
		if c.note != "" && !slices.Contains(r.Notes, what+c.note) || c.find != "" && !slices.Contains(r.Findings, what+c.find) {
			t.Errorf("%s: notes %q, findings %q", c.name, r.Notes, r.Findings)
		}
		if f.applied != c.applied {
			t.Errorf("%s: applied %d times, want %d", c.name, f.applied, c.applied)
		}
	}
}

// TestInUseMeetsTheDeletesConditions: the entry the check deletes is
// unlocked first, as the delete requires (an interface assignment), so
// what the firewall answers is about the reference: a zone nothing refuses
// for is deleted and the host keeps naming it. Deleting it locked would
// be refused for the lock, and count as a confirmed refusal.
func TestInUseMeetsTheDeletesConditions(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"},
		needZone: true, zoneLock: true, inUse: zoneUse(model.EffectKept)}
	r := hostCycle(t, f)
	const what = "deleting an entry of zones.zone that zone names: "
	if !slices.Contains(r.Notes, what+"kept, as the data says") || len(r.Findings) > 0 {
		t.Errorf("notes %q, findings %q", r.Notes, r.Findings)
	}
}

// TestWaitsForTheCache: a zone made for the host is offered only a while
// later, as a configd action that keeps its answer (a gateway 20 s, a
// device 60 s); the relation says so (Cache), and the write cycle and the
// deletion check send again until it is offered. Without Cache in the data
// the host is refused and the check is not tested.
func TestWaitsForTheCache(t *testing.T) {
	defer func(p time.Duration) { freshPoll = p }(freshPoll)
	freshPoll = 100 * time.Millisecond
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"},
		needZone: true, zoneOnce: true, zoneSlow: 1500 * time.Millisecond, inUse: zoneUse(model.EffectKept)}
	r := hostCycle(t, f)
	const what = "deleting an entry of zones.zone that zone names: "
	if r.Status != "ok" || !slices.Contains(r.Notes, what+"kept, as the data says") {
		t.Errorf("waited: status %s, notes %q, findings %q", r.Status, r.Notes, r.Findings)
	}
}

// TestInUseCombined: a field the firewall takes only together with another
// one naming the same entry (zone2 only the zone of zone, as a bridge's stp
// only its members) is checked together with it: the outcome is what the
// data says of both (a refusal by zone refuses), counted as combined, not
// as confirmed: zone2's own effect is not seen.
func TestInUseCombined(t *testing.T) {
	both := &ir.InUse{Fields: []ir.FieldEffect{{Items: "hosts.host", Field: "zone", Effect: model.EffectRefused}, {Items: "hosts.host", Field: "zone2", Effect: model.EffectKept}}}
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"},
		needZone: true, zone2: true, zoneDel: "refused", inUse: both}
	r := hostCycle(t, f)
	const what = "deleting an entry of zones.zone that "
	if !slices.Contains(r.Notes, what+"zone2 names: refused, as the data says of it together with zone (its own effect not seen)") || r.InUse[InUseCombined] != 1 || len(r.Findings) > 0 {
		t.Errorf("notes %q, findings %q, counted %v", r.Notes, r.Findings, r.InUse)
	}
}

// TestCombined: together, a refusal by any field refuses and a deletion by
// any deletes; else the first field's own effect; a field the data does not
// name makes it unknown.
func TestCombined(t *testing.T) {
	u := &ir.InUse{Fields: []ir.FieldEffect{{Items: "l", Field: "a", Effect: model.EffectKept}, {Items: "l", Field: "b", Effect: model.EffectRefused},
		{Items: "l", Field: "c", Effect: model.EffectDeleted}, {Items: "l", Field: "d", Effect: model.EffectCleared}}}
	for fields, want := range map[string]string{"a,b": model.EffectRefused, "a,c": model.EffectDeleted, "c,b": model.EffectRefused, "d,a": model.EffectCleared, "a,x": ""} {
		if got := combined(u, "", "l", strings.Split(fields, ",")); got != want {
			t.Errorf("%s: %q, want %q", fields, got, want)
		}
	}
}

// TestUsable: a value naming an entry a cycle works on, or one deleted
// within its relation's cache (still offered, but gone), is no candidate for
// what the cycle makes later (an assignment made for a bridge's members
// does not take that bridge as its device); other values stay.
func TestUsable(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"zone": map[string]any{"name": "bridge0", "if": "vtnet0"}})
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	zones := &family{add: &ir.Endpoint{Model: `Test\Zones`, ModelPath: "zones.zone"}, get: &ir.Endpoint{Path: "/api/x/zones/getZone", Wrapper: "zone"}}
	w := &writer{c: c, byList: map[string]*family{listKey("test.zones", "zones.zone"): zones}}
	n := &model.Node{Relations: []model.Relation{{Source: "test.zones", Items: "zones.zone", Key: "name"}}}
	cands := []string{"vtnet2", "bridge0", "lo1"}
	if got := w.usable(nil, n, cands); !slices.Equal(got, cands) {
		t.Errorf("nothing busy: %v", got)
	}
	w.busy = map[string][]string{listKey(`Test\Zones`, "zones.zone"): {"u1"}}
	if got := w.usable(nil, n, cands); !slices.Equal(got, []string{"vtnet2", "lo1"}) || len(cands) != 3 {
		t.Errorf("busy: %v (cands %v)", got, cands)
	}
	// deleted less than the relation's cache ago: still offered, but gone
	w.busy = nil
	w.forget(zones, "u9", map[string]any{"name": "lo1"})
	cached := &model.Node{Relations: []model.Relation{{Source: "test.zones", Items: "zones.zone", Key: "name", Cache: 60}}}
	if got := w.usable(nil, cached, cands); !slices.Equal(got, []string{"vtnet2", "bridge0"}) {
		t.Errorf("deleted within the cache: %v", got)
	}
	// a deleted entry the relation's filters keep out was never offered
	// through it (an assignment on vtnet3 does not hold vtnet3 for a field
	// naming wireless clones); a row without the filtered field still holds
	filtered := &model.Node{Relations: []model.Relation{{Source: "test.zones", Items: "zones.zone", Key: "name", Cache: 60,
		Filters: []model.Filter{{Field: "name", PHP: "/_wlan/", Pattern: "_wlan"}}}}}
	if got := w.usable(nil, filtered, cands); !slices.Equal(got, cands) {
		t.Errorf("deleted, kept out by the filters: %v", got)
	}
	unfiltered := &model.Node{Relations: []model.Relation{{Source: "test.zones", Items: "zones.zone", Key: "name", Cache: 60,
		Filters: []model.Filter{{Field: "mode", PHP: "/^x$/", Pattern: "^x\\n?$"}}}}}
	if got := w.usable(nil, unfiltered, cands); !slices.Equal(got, []string{"vtnet2", "bridge0"}) {
		t.Errorf("deleted, filtered field unknown: %v", got)
	}
	w.c.deleted[listKey(`Test\Zones`, "zones.zone")][0].at = time.Now().Add(-time.Hour)
	if got := w.usable(nil, cached, cands); !slices.Equal(got, cands) {
		t.Errorf("deleted long ago: %v", got)
	}
	// a device list (one an assignment's field if names) never takes the
	// assignment the test reaches the firewall through, nor its device
	assign := &family{add: &ir.Endpoint{Model: `OPNsense\Interfaces\NetworkInterface`, ModelPath: "interface"}, get: &ir.Endpoint{Path: "/api/x/zones/getZone", Wrapper: "zone"},
		entry: &model.Node{Children: []*model.Node{{Name: "if", Kind: model.KindField, Relations: []model.Relation{{Source: "test.zones", Items: "zones.zone"}}}}}}
	w.byList[assignments] = assign
	w.c.deleted = nil
	all := []string{"lan", "vtnet0", "opt1"}
	if got := w.usable(zones, n, all); !slices.Equal(got, []string{"opt1"}) {
		t.Errorf("a device: %v", got)
	}
	if got := w.usable(assign, n, all); !slices.Equal(got, all) {
		t.Errorf("not a device: %v", got)
	}
}

// TestSimplestFirst: a prerequisite is tried first from the list whose
// entries name the fewest other entries (a loopback before a bridge with
// its members), lists nothing adds to last, equal ones in the data's order.
func TestSimplestFirst(t *testing.T) {
	ref := &model.Node{Name: "members", Kind: model.KindField, Relations: []model.Relation{{Source: "x", Items: "y"}}}
	plain := &model.Node{Name: "description", Kind: model.KindField}
	w := &writer{byList: map[string]*family{
		listKey("t.bridge", "b"): {entry: &model.Node{Children: []*model.Node{ref, plain}}},
		listKey("t.lo", "l"):     {entry: &model.Node{Children: []*model.Node{plain}}},
		listKey("t.tap", "t"):    {entry: &model.Node{Children: []*model.Node{plain}}},
	}}
	rels := []model.Relation{{Source: "t.bridge", Items: "b"}, {Config: "ppps.ppp"}, {Source: "t.lo", Items: "l"}, {Source: "t.tap", Items: "t"}}
	var got []string
	for _, r := range w.simplestFirst(rels) {
		got = append(got, r.Source+r.Config)
	}
	if want := []string{"t.lo", "t.tap", "t.bridge", "ppps.ppp"}; !slices.Equal(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
}

// TestPrerequisiteLeftIsAFinding: a prerequisite whose delete answers HTTP
// 200 but does not delete it (an interface assignment that stays) is a
// finding, not counted as cleaned up.
func TestPrerequisiteLeftIsAFinding(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"},
		needZone: true, zoneKeeps: true, inUse: zoneUse(model.EffectKept)}
	r := hostCycle(t, f)
	if !slices.ContainsFunc(r.Findings, func(s string) bool { return strings.HasPrefix(s, "deleting prerequisite /api/x/zones/delZone/") }) {
		t.Errorf("findings %q", r.Findings)
	}
}

// TestNameInWaitsForTheCache: an entry the deletion check makes is named
// once the field offers it, up to the relation's cache; before that the
// check would give up ("not offered").
func TestNameInWaitsForTheCache(t *testing.T) {
	defer func(p time.Duration) { freshPoll = p }(freshPoll)
	freshPoll = 100 * time.Millisecond
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{"s1": "system1"}, options: map[string]string{"lan": "LAN"},
		needZone: true, zoneSlow: 700 * time.Millisecond}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	w, hosts := hostWriter(t, srv, f)
	zones := w.byList[listKey(`Test\Zones`, "zones.zone")]
	named := node(hosts.entry, "zone")
	id, key, cleanup, why := w.nameIn(hosts, zones, named, "zone", map[string]any{}, map[string]bool{}, func() []string { return w.templateOffers(hosts, "zone") })
	if id == "" || key != id || why != "" {
		t.Errorf("id %q key %q why %q", id, key, why)
	}
	if cleanup != nil {
		cleanup()
	}
}

// TestNewEntryUnderAKeyUsedBefore: an entry made under the key of one the
// check deleted before (OPNsense names a new interface assignment opt1
// again) is deleted when its cleanup runs; it is not the deleted one.
func TestNewEntryUnderAKeyUsedBefore(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}, zoneReuse: true}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	w, _ := hostWriter(t, srv, f)
	zones := w.byList[listKey(`Test\Zones`, "zones.zone")]
	w.gone = map[string]bool{"z1": true} // a zone z1 the check deleted earlier
	id, _, cleanup := w.create(zones, nil, 1)
	if id != "z1" {
		t.Fatalf("made %q, want the key used before (z1)", id)
	}
	if fs := cleanup(); len(fs) > 0 || len(f.zones) != 0 {
		t.Errorf("findings %v, zones left %v", fs, f.zones)
	}
}

// TestKeepConnection: an entry the test adds never names the interface it
// reaches the firewall through, neither in the body nor by a default the
// body leaves to the firewall (a captive portal zone on "lan" redirected
// every HTTPS connection and cut the contract test off, 26.7.11p3): another
// offered interface, else one made for it, else the entry is not added.
func TestKeepConnection(t *testing.T) {
	lan := "lan"
	ifs := &model.Node{Name: "interfaces", Kind: model.KindField, Default: &lan, List: &model.List{Separator: ","},
		Relations: []model.Relation{{Source: "OPNsense.Interfaces.NetworkInterface", Items: "interface"}}}
	other := &model.Node{Name: "mode", Kind: model.KindField, Default: &lan}
	f := &family{add: &ir.Endpoint{Path: "/api/x/zones/addZone"}, entry: &model.Node{Children: []*model.Node{ifs, other}}}
	w := &writer{byList: map[string]*family{}}
	offered := func(keys ...string) map[string]any {
		o := map[string]any{}
		for _, k := range keys {
			o[k] = map[string]any{"value": k, "selected": 0}
		}
		return map[string]any{"interfaces": o}
	}
	run := func(tmpl, body map[string]any, depth int) (string, *added) {
		res := &added{chosen: map[string]bool{}}
		return w.keepConnection(f, tmpl, body, depth, res, map[string]time.Time{}), res
	}

	body := map[string]any{}
	if why, res := run(offered("lan", "opt2"), body, 0); why != "" || body["interfaces"] != "opt2" || !res.chosen["interfaces"] {
		t.Errorf("default lan, opt2 offered: %q %v", why, body)
	}
	if _, ok := body["mode"]; ok {
		t.Errorf("a field naming no interface assignment was touched: %v", body)
	}
	body = map[string]any{"interfaces": "lan,opt3"}
	if why, _ := run(offered("lan", "opt2", "opt3"), body, 0); why != "" || body["interfaces"] != "opt3" {
		t.Errorf("lan among others: %q %v", why, body)
	}
	body = map[string]any{"interfaces": "opt2"}
	if why, res := run(offered("lan", "opt2"), body, 0); why != "" || body["interfaces"] != "opt2" || res.chosen["interfaces"] {
		t.Errorf("not the connection: %q %v", why, body)
	}
	// only the connection offered: an assignment is made for it; here the
	// list cannot be added to, so the entry is not added at all
	body = map[string]any{}
	if why, _ := run(offered("lan"), body, 0); !strings.Contains(why, "none other made") || body["interfaces"] != nil {
		t.Errorf("nothing else offered, nothing made: %q %v", why, body)
	}
	if why, _ := run(offered("lan"), map[string]any{}, maxDepth); !strings.Contains(why, "nothing else is offered") {
		t.Errorf("at the depth limit: %q", why)
	}
	// the same rule where the test picks values: retries and probes
	if got := withoutConnection(ifs, []string{"lan", "opt1"}); !slices.Equal(got, []string{"opt1"}) {
		t.Errorf("withoutConnection: %v", got)
	}
	// the spare takes the connection's place, before the loopback and
	// assignments the test made without an address
	if got := withoutConnection(ifs, []string{"lo0", "opt2", "lan", "opt1", "wan"}); !slices.Equal(got, []string{"opt1", "lo0", "opt2", "wan"}) {
		t.Errorf("withoutConnection, spare first: %v", got)
	}
	if got := withoutConnection(ifs, []string{"lo0", "opt2"}); !slices.Equal(got, []string{"lo0", "opt2"}) {
		t.Errorf("withoutConnection, no spare offered: %v", got)
	}
	if got := withoutConnection(other, []string{"lan", "opt1"}); !slices.Equal(got, []string{"lan", "opt1"}) {
		t.Errorf("withoutConnection, no assignments named: %v", got)
	}
	if got := w.usable(nil, ifs, []string{"lan", "opt1"}); !slices.Equal(got, []string{"opt1"}) {
		t.Errorf("usable: %v", got)
	}
}

// TestInUseAppliesAStagedReferrer: a referring entry of a model kept
// elsewhere until applied (an interface assignment) is applied before the
// named entry is deleted, as a consumer does: the gateway's delete finds an
// assignment's gateway only then (measured on 26.7.11p3). Not applied, the
// delete would leave it and the data's refusal would be a mismatch.
func TestInUseAppliesAStagedReferrer(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"},
		needZone: true, hostStaged: true, zoneDel: "refused", inUse: zoneUse(model.EffectRefused)}
	r := hostCycle(t, f)
	const what = "deleting an entry of zones.zone that zone names: "
	if !slices.Contains(r.Notes, what+"refused, as the data says") || len(r.Findings) > 0 {
		t.Errorf("notes %q, findings %q", r.Notes, r.Findings)
	}
}

// TestStagedDeletionApplied: an entry of a model kept elsewhere until
// applied is applied after its delete: a deleted interface assignment stays
// in the configuration, offered by other fields and keeping its device,
// until its reconfigure (measured on 26.7.11p3).
func TestStagedDeletionApplied(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}, hostStaged: true}
	if r := hostCycle(t, f); r.Status != "ok" || f.delPending {
		t.Errorf("status %s, a deletion not applied: %v, findings %v", r.Status, f.delPending, r.Findings)
	}
}

// TestCycleKeepsOffTheConnection: a whole write cycle on a list whose
// interface field defaults to the connection never stores the connection,
// in the add, the update or a probe.
func TestCycleKeepsOffTheConnection(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN", "opt2": "OPT2", "opt3": "OPT3"}, ifaceAssign: true}
	r := hostCycle(t, f)
	if r.Status != StatusOK || len(f.ifacesStored) == 0 || slices.Contains(f.ifacesStored, connection) {
		t.Errorf("status %s, stored %v, findings %v, notes %v", r.Status, f.ifacesStored, r.Findings, r.Notes)
	}
}

// TestKeptReferenceRemovedBeforeCleanup: an entry left naming the deleted
// one (kept) in a model that checks all its fields on every write refuses
// the unlock its delete needs (an interface assignment naming a deleted
// IPv6 gateway, 26.7.11p3); the check removes the reference first, so
// nothing is left behind.
func TestKeptReferenceRemovedBeforeCleanup(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"},
		needZone: true, lockable: true, checksAll: true, requires: map[string][]ir.Condition{"del": {{Field: "lock", Value: "0"}}},
		inUse: zoneUse(model.EffectKept)}
	r := hostCycle(t, f)
	const what = "deleting an entry of zones.zone that zone names: "
	if !slices.Contains(r.Notes, what+"kept, as the data says") || len(r.Findings) > 0 || len(f.entries) > 0 {
		t.Errorf("notes %q, findings %q, left %v", r.Notes, r.Findings, f.entries)
	}
}

// TestDeletedSeenByEveryWriter: an entry one writer deleted (the activation
// check's WireGuard instance) is not taken by another writer of the same
// run within its relation's cache, while the list still offers it (an
// interface assignment on wg0 that no longer exists can never be unlocked
// again, 26.7.11p3).
func TestDeletedSeenByEveryWriter(t *testing.T) {
	c := &Client{}
	servers := &family{add: &ir.Endpoint{Model: `Test\Servers`, ModelPath: "servers.server"}, get: &ir.Endpoint{Path: "/api/x/s/get", Wrapper: "server"}}
	lists := map[string]*family{listKey("test.servers", "servers.server"): servers}
	activation, cycles := &writer{c: c, byList: lists}, &writer{c: c, byList: lists}
	activation.forget(servers, "u1", map[string]any{"interface": "wg0"})
	dev := &model.Node{Relations: []model.Relation{{Source: "test.servers", Items: "servers.server", Key: "interface", Cache: 60}}}
	if got := cycles.usable(nil, dev, []string{"wg0", "vtnet2"}); !slices.Equal(got, []string{"vtnet2"}) {
		t.Errorf("another writer: %v", got)
	}
}
