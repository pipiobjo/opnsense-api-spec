// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/fragment"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
	"github.com/pipiobjo/opnsense-api-spec/internal/verify"
)

// Each combination of results gives the level a reader may rely on: only
// a passed write cycle is "written", and a failure anywhere shows.
func TestOverviewLevels(t *testing.T) {
	all := map[string]*Operation{"get": {}, "set": {}, "add": {}, "del": {}}
	entries := &Resource{Kind: "entries", API: []*API{{In: All, Operations: all}}}
	settings := &Resource{Kind: "settings", API: []*API{{In: All, Operations: all}}}
	const ok, skipped, gap, mismatch, accepted = verify.StatusOK, verify.StatusSkipped, verify.StatusKnownGap, verify.StatusMismatch, verify.StatusAccepted
	for _, c := range []struct {
		name   string
		res    *Resource
		v      *ResVerify
		fields int
		want   Level
	}{
		{"no result", entries, nil, 3, LevelUntested},
		{"no result, no fields", settings, nil, 0, LevelUntested},
		{"written", entries, &ResVerify{Read: ok, Write: ok, Probe: ok}, 3, LevelWritten},
		{"written, a probe in a known gap", entries, &ResVerify{Read: ok, Write: ok, Probe: gap}, 3, LevelWritten},
		{"written, a probe failed", entries, &ResVerify{Read: ok, Write: ok, Probe: mismatch}, 3, LevelDiffers},
		{"written, read failed", entries, &ResVerify{Read: mismatch, Write: ok}, 3, LevelDiffers},
		{"write failed", entries, &ResVerify{Read: ok, Write: mismatch}, 3, LevelDiffers},
		{"write in a known gap", entries, &ResVerify{Read: ok, Write: gap}, 3, LevelDiffers},
		{"write accepted as an upstream fault", entries, &ResVerify{Read: ok, Write: accepted}, 3, LevelDiffers},
		{"write skipped", entries, &ResVerify{Read: ok, Write: skipped}, 3, LevelNotWritten},
		{"write skipped for want of a device", entries, &ResVerify{Read: ok, Write: skipped, Lacks: "a card"}, 3, LevelLacks},
		{"a write that worked all the same", entries, &ResVerify{Read: ok, Write: ok, Lacks: "a card"}, 3, LevelWritten},
		{"only read", entries, &ResVerify{Read: ok}, 3, LevelNoWrite},
		{"settings without fields", settings, &ResVerify{Read: ok, Write: skipped}, 0, LevelContainer},
		{"settings with fields, skipped", settings, &ResVerify{Read: ok, Write: skipped}, 1, LevelNotWritten},
		{"settings without fields, read failed", settings, &ResVerify{Read: mismatch, Write: skipped}, 0, LevelDiffers},
	} {
		if got := levelOf(c.res, c.v, c.fields, false); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	// no configuration: whatever the write test said, but never over a
	// failure or a missing result
	for _, c := range []struct {
		v    *ResVerify
		want Level
	}{
		{&ResVerify{Read: ok, Write: ok}, LevelNoConfig},
		{&ResVerify{Read: ok, Write: skipped}, LevelNoConfig},
		{&ResVerify{Read: ok}, LevelNoConfig},
		{&ResVerify{Read: mismatch}, LevelDiffers},
		{nil, LevelUntested},
	} {
		if got := levelOf(settings, c.v, 3, true); got != c.want {
			t.Errorf("no configuration, %+v: %s, want %s", c.v, got, c.want)
		}
	}
}

// A model in memory is a form, unless it has entries: those are kept
// elsewhere by its own code (interface assignments).
func TestFormOnly(t *testing.T) {
	root := func(k model.Kind) *model.Node {
		return &model.Node{Kind: model.KindContainer, Children: []*model.Node{{Kind: model.KindContainer, Children: []*model.Node{{Kind: k}}}}}
	}
	for _, c := range []struct {
		m    model.Model
		want bool
	}{
		{model.Model{Mount: model.MountMemory, Root: root(model.KindField)}, true},
		{model.Model{Mount: model.MountMemory, Root: root(model.KindArray)}, false},
		{model.Model{Mount: "//OPNsense/demo", Root: root(model.KindField)}, false},
		{model.Model{Mount: model.MountMemory}, false},
	} {
		if got := c.m.FormOnly(); got != c.want {
			t.Errorf("%+v: %v, want %v", c.m, got, c.want)
		}
	}
}

// Only entries nothing can add or change are filled by the system: a save
// action of the controller may add some (captiveportal's templates), the
// generic set of the model cannot (os-nginx's bans).
func TestFilledBySystem(t *testing.T) {
	act := []*Action{{In: []string{"h"}}}
	list := func(ops ...string) *Resource {
		m := map[string]*Operation{"search": {}, "del": {}}
		for _, o := range ops {
			m[o] = &Operation{}
		}
		return &Resource{Kind: "entries", API: []*API{{In: All, Operations: m}}}
	}
	for _, c := range []struct {
		name    string
		res     *Resource
		actions map[string][]*Action
		want    bool
	}{
		{"bans", list(), map[string][]*Action{"/api/demo/bans/set": act, "/api/demo/other/addBan": act}, true},
		{"own save action", list(), map[string][]*Action{"/api/demo/bans/saveBan": act}, false},
		{"add", list("add"), nil, false},
		{"set", list("set"), nil, false},
		{"settings", &Resource{Kind: "settings"}, nil, false},
	} {
		if got := filledBySystem(&Doc{Actions: c.actions}, "demo/bans#ban", c.res, "h"); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// Text from the firewall must not act as Markdown in public notes: no
// broken table, no HTML, no notification of a GitHub user.
func TestOverviewCode(t *testing.T) {
	if got, want := code("a|b `c`\n<b> @user"), "`a\\|b 'c' <b> @user`"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if got := code(strings.Repeat("ä", 500)); len([]rune(got)) != 162 {
		t.Errorf("not cut: %d characters", len([]rune(got)))
	}
}

// The overview of a release shows its own series' result, names a result
// that comes from another release, and says what was not tested.
func TestOverview(t *testing.T) {
	d, _, v2, c2 := buildDemo(t)
	core := coreFragment()
	frags := map[string]*fragment.Fragment{"opnsense": core, "os-demo": v2}
	c3 := d.compose("26.7.1", "26.7.1", fw2, frags, map[string]string{"opnsense": "26.7.1", "os-demo": "1.1"})
	d.compose("26.7.2", "26.7.2", fw2, frags, map[string]string{"opnsense": "26.7.2", "os-demo": "1.1"})
	report := func(rel, comp, write string, findings ...string) {
		d.write(filepath.Join(rel, "opnsense-"+rel+".verified.json"), &verify.Report{Release: rel, Composition: comp,
			Instance: rel, Generator: ir.GeneratorVersion, Date: "2026-12-01T10:00:00Z", Packages: []string{"opnsense", "os-demo"},
			Results: []*verify.Result{
				{Path: "/api/demo/settings/getNetwork", Check: verify.CheckShape, Status: verify.StatusOK},
				{Path: "/api/demo/settings/addNetwork", Check: verify.CheckWriteCycle, Status: verify.Status(write), Findings: findings, Steps: []string{"add", "read-back", "del"}},
				{Path: "/api/demo/settings/set", Check: verify.CheckFieldProbe, Status: verify.StatusOK, Probes: []verify.Probe{
					{Field: "general.enabled", Value: "1", Accept: true, Outcome: verify.OutcomeAgreed}}},
			}})
	}
	report("26.1.2", c2.ID(), "skipped", "no accepted value for: area | x")
	report("26.7.1", c3.ID(), "ok")
	cat, docs, err := Build(d.dir)
	if err != nil {
		t.Fatal(err)
	}
	const id = "| `demo/settings#networks.network` | entries | "
	for rel, want := range map[string][]string{
		"26.1.1": {"| **not tested** | 2 |", id + "not tested | **not tested** | 0 of 2 |  |", "<b>os-demo</b>: 0 of 3 written"},
		"26.1.2": {"| **write not confirmed** | 1 |", id + "yes | **write not confirmed** | 0 of 2 | `no accepted value for: area \\| x` |"},
		// 26.1.2 ships the same fragment and failed: that is not 26.7's result
		"26.7.1": {"held a value that was read back: 1 of 3 in this release", "| **written** | 1 |", id + "yes | **written** | 0 of 2 | changing an entry not tested |", "<b>os-demo</b>: 1 of 3 written"},
		"26.7.2": {id + "yes | **written** | 0 of 2 | changing an entry not tested; tested on 26.7.1 |"},
	} {
		md, err := Overview(cat, docs, rel)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, "**3 resources** in 1 packages", "without resources: opnsense.", "6 further endpoints")
		for _, w := range want {
			if !strings.Contains(md, w) {
				t.Errorf("%s: missing %q in\n%s", rel, w, md)
			}
		}
		if !strings.HasPrefix(md, OverviewBegin+"\n") || !strings.HasSuffix(md, OverviewEnd+"\n") {
			t.Errorf("%s: not enclosed in the markers", rel)
		}
	}
	if _, err := Overview(cat, docs, "99.1"); err == nil {
		t.Error("an unknown release must be an error")
	}
}

// A list of the configuration no endpoint names has no resource; it is kept
// for the overview to mention. One that is only read is a resource.
func TestUndescribedLists(t *testing.T) {
	list := func(name string) *model.Node { return &model.Node{Name: name, Kind: model.KindArray} }
	f := &fragment.Fragment{Models: []*model.Model{{Class: "M", Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{list("seen"), list("read"), list("hidden")}}}},
		Endpoints: []*ir.Endpoint{{Kind: ir.KindItemSet, Model: "M", ModelPath: "seen"}, {Kind: ir.KindItemSearch, Model: "M", ModelPath: "read"}}}
	d := &Doc{}
	d.noteMissing("h", f)
	if got := d.Missing["h"]; len(got) != 1 || got["list M hidden"] != reasonNone {
		t.Errorf("got %v, want only the list nothing names", got)
	}
}

// What only shows what the firewall determines is no setting, and no setting
// that is missing a confirmation.
func TestReadOnlyFields(t *testing.T) {
	res := &Resource{API: []*API{{In: All, Operations: map[string]*Operation{"set": {Computed: []string{"made"}, Forced: map[string]string{"kind": "x"}, Key: "name"}}}}}
	for name, c := range map[string]struct {
		f    Field
		want bool
	}{
		"descr": {Field{}, false}, "id": {Field{ServerSet: true}, true}, "hits": {Field{Volatile: true}, true},
		"key_type": {Field{Volatile: true, Input: true}, false}, "made": {Field{}, true}, "kind": {Field{}, true}, "name": {Field{}, true},
	} {
		if got := readOnly(res, name, &c.f, "h"); got != c.want {
			t.Errorf("%s: read only %v, want %v", name, got, c.want)
		}
	}
}
