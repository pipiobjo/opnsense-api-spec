// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

func ptr(s string) *string { return &s }

func i64(v int64) *int64 { return &v }

func probeList(ps []Probe) []string {
	var out []string
	for _, p := range ps {
		out = append(out, fmt.Sprintf("%s %q %v", p.Claim, p.Value, p.Accept))
	}
	return out
}

func TestProbesFromClaims(t *testing.T) {
	opts := []model.Option{{Value: ""}, {Value: "a"}, {Value: "b"}}
	cases := []struct {
		name     string
		n        *model.Node
		offered  []string
		want     []string
		unprobed []string
	}{
		{"boolean, required",
			&model.Node{Type: "BooleanField", BaseType: "BooleanField", Required: true},
			nil, []string{`required "" false`, `boolean "0" true`, `boolean "1" true`, `boolean "2" false`}, nil},
		{"integer with limits",
			&model.Node{Type: "IntegerField", BaseType: "IntegerField", Props: map[string]string{"MinimumValue": "1", "MaximumValue": "65535", "ValidationMessage": "x"},
				Rules: &model.Limits{Minimum: i64(1), Maximum: i64(65535)}},
			nil, []string{`optional "" true`, `integer "contract-test" false`, `minimum "1" true`, `minimum "0" false`, `maximum "65535" true`, `maximum "65536" false`},
			nil}, // a text for the web UI is no claim
		{"single option field, complete list",
			&model.Node{Type: "OptionField", BaseType: "BaseListField", Shape: model.ShapeSelect, Options: opts},
			nil, []string{`optional "" true`, `option "a" true`, `option "b" true`, `complete "` + notAnOption + `" false`, `single "a,b" false`}, nil},
		{"multiple option field",
			&model.Node{Type: "OptionField", BaseType: "BaseListField", Shape: model.ShapeSelect, Options: opts, Multiple: true, List: &model.List{Separator: ","}},
			nil, []string{`optional "" true`, `option "a" true`, `option "b" true`, `complete "` + notAnOption + `" false`, `multiple "a,b" true`}, nil},
		{"options decided at run time: only the offered ones for single/multiple",
			&model.Node{Type: ".\\ServiceField", BaseType: "BaseListField", Shape: model.ShapeSelect, Options: opts,
				Gaps: []gap.Gap{{Code: gap.OptionsDynamic}}},
			[]string{"", "x", "y"}, []string{`optional "" true`, `single "x,y" false`}, nil},
		{"subclass with options: listed ones, but no completeness",
			&model.Node{Type: ".\\OwnField", BaseType: "BaseListField", Shape: model.ShapeSelect, Options: opts},
			nil, []string{`optional "" true`, `option "a" true`, `option "b" true`, `single "a,b" false`}, nil},
		{"mask on a text field",
			&model.Node{Type: "TextField", BaseType: "TextField", Props: map[string]string{"Mask": `/^[a-z0-9]{1,8}$/`},
				Rules: &model.Limits{Pattern: `^[a-z0-9]{1,8}$`, Bytes: true}},
			nil, []string{`optional "" true`, `mask "ct1" true`, `mask "!" false`}, nil},
		{"a field's own pattern: a value too long is the miss",
			&model.Node{Type: "DescriptionField", BaseType: "TextField", Rules: &model.Limits{Pattern: `^(.){1,255}\n?$`, Bytes: true}},
			nil, []string{`optional "" true`, `mask "contracttest1" true`, `mask "` + strings.Repeat("x", 256) + `" false`}, nil},
		{"mask Go cannot run stays unprobed",
			&model.Node{Type: "TextField", BaseType: "TextField", Props: map[string]string{"Mask": `/^(?!any$)[a-z]+$/`}},
			nil, []string{`optional "" true`}, []string{"Mask"}},
		{"forbidden characters, the allowed group accepted",
			&model.Node{Type: "TextField", BaseType: "TextField", Props: map[string]string{"AllowSpaces": "N", "AllowNewlines": "Y"},
				Checked: []string{"AllowNewlines", "AllowSpaces"}, Rules: &model.Limits{Forbidden: " \t\x00\v\f"}},
			nil, []string{`optional "" true`, `forbidden "ct x" false`, `forbidden "ct\nx" true`, `forbidden "ct\vx" false`}, nil},
		{"network format: every rule, settings counted as probed",
			&model.Node{Type: "NetworkField", BaseType: "BaseSetField", Props: map[string]string{"NetMaskAllowed": "N", "AddressFamily": "ipv4"},
				Checked: []string{"AddressFamily", "NetMaskAllowed"},
				Rules:   &model.Limits{Format: &model.Format{Kind: model.FormatNetwork, Family: "ipv4", Netmask: model.NetmaskForbidden}}},
			nil, []string{`optional "" true`, `family "192.0.2.10" true`, `family "2001:db8::10" false`, `netmask "192.0.2.0/24" false`,
				`wildcard "any" false`, `format "192.0.2.256" false`, `format "192.0.2.010" false`, `format "contract-test" false`}, nil},
		{"values the firewall offers (interfaces): an offered key accepted, another rejected, settings tried through them",
			&model.Node{Type: "InterfaceField", BaseType: "BaseListField", Shape: model.ShapeSelect, Props: map[string]string{"filters": "(structured)", "Constraints": "(structured)"},
				Rules: &model.Limits{Offered: true}},
			[]string{"", "lan", "wan"}, []string{`optional "" true`, `single "lan,wan" false`, `offered "lan" true`, `not-offered "` + notAnOption + `" false`},
			[]string{"Constraints"}},
		{"offered, but own checks may refuse an offered key; nothing offered",
			&model.Node{Type: ".\\OwnRelationField", BaseType: "BaseListField", Shape: model.ShapeSelect, Rules: &model.Limits{Offered: true},
				Gaps: []gap.Gap{{Code: gap.ValidationUnknown}}},
			[]string{"x"}, []string{`optional "" true`, `not-offered "` + notAnOption + `" false`}, nil},
		{"empty value ignored",
			&model.Node{Type: ".\\SecretField", BaseType: "TextField", Required: true, EmptyIgnored: true},
			nil, []string{`empty-kept "" true`, `plain "contracttest1" true`}, nil},
		{"empty value filled by the firewall",
			&model.Node{Type: ".\\VPNIdField", BaseType: "IntegerField", Required: true, EmptyFilled: true, Gaps: []gap.Gap{{Code: gap.CustomWrite}}},
			nil, []string{`empty-filled "" true`, `plain "77" true`}, nil},
		{"text without limits: an ordinary value",
			&model.Node{Type: "TextField", BaseType: "TextField", Required: true, Props: map[string]string{"Constraints": "(structured)"}},
			nil, []string{`required "" false`, `plain "contracttest1" true`}, []string{"Constraints"}},
		{"number without limits: an ordinary value",
			&model.Node{Type: "IntegerField", BaseType: "IntegerField"},
			nil, []string{`optional "" true`, `integer "contract-test" false`, `plain "1" true`}, nil},
		{"own checks the data does not describe: nothing predicted",
			&model.Node{Type: ".\\OwnField", BaseType: "TextField", Gaps: []gap.Gap{{Code: gap.ValidationUnknown}}},
			nil, []string{`optional "" true`}, nil},
		{"own conversion the data does not describe: nothing predicted",
			&model.Node{Type: ".\\OwnField", BaseType: "TextField", Gaps: []gap.Gap{{Code: gap.CustomWrite}}},
			nil, []string{`optional "" true`}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.n.Type == "TextField" && tc.n.Props["Mask"] == `/^[a-z0-9]{1,8}$/` {
				// the match comes from the generated candidates: the first
				// one without spaces the mask takes
				yes, _ := maskValues(tc.n, tc.n.Rules)
				tc.want[1] = fmt.Sprintf("mask %q true", yes)
			}
			got, unprobed := probes("f", tc.n, tc.offered)
			if !slices.Equal(probeList(got), tc.want) {
				t.Errorf("probes\n got %q\nwant %q", probeList(got), tc.want)
			}
			// every probe of an offered field carries what was offered
			for _, p := range got {
				if l := tc.n.Limits(); l != nil && l.Offered && !slices.Equal(p.Offered, slices.DeleteFunc(slices.Clone(tc.offered), func(k string) bool { return k == "" })) {
					t.Errorf("%s %q: offered %q", p.Claim, p.Value, p.Offered)
				}
			}
			if !slices.Equal(unprobed, tc.unprobed) {
				t.Errorf("unprobed %q, want %q", unprobed, tc.unprobed)
			}
		})
	}
}

// fakeObject is a settings model in memory with OPNsense's validation:
// only the written fields are validated, all messages are collected, and
// nothing is saved if there is one.
type fakeObject struct {
	vals     map[string]string
	validate map[string]func(v string, all map[string]string) string // field -> message ("" = valid)
	// crossField: a message for "other" whenever the field is written with
	// a value (a rule over several fields, reported on the other field)
	crossField string
	// readAs: the value a field reads back as, whatever was written
	readAs map[string]string
	// ignores: fields a write never changes; clears: fields a write without them
	// empties
	ignores, clears []string
	writes          int
	// applied: a staged list's applied state (an interface assignment): a
	// write that returns the object to it is answered saved and changes
	// nothing, the earlier pending change stays
	applied map[string]string
}

func (o *fakeObject) target() target {
	return target{
		write: func(vals map[string]string) answer {
			o.writes++
			next := maps.Clone(o.vals)
			for f, v := range vals {
				if !slices.Contains(o.ignores, f) {
					next[f] = v
				}
			}
			for _, f := range o.clears {
				if _, sent := vals[f]; !sent {
					next[f] = ""
				}
			}
			a := answer{own: map[string]bool{}}
			for f, v := range vals {
				if fn := o.validate[f]; fn != nil && v != o.vals[f] {
					if msg := fn(v, next); msg != "" {
						a.own[f] = true
					}
				}
				if f == o.crossField && v != "" && v != o.vals[f] {
					a.others = append(a.others, "other")
				}
			}
			if len(a.own) == 0 && len(a.others) == 0 {
				a.saved = true
				if o.applied != nil && maps.Equal(next, o.applied) {
					return a
				}
				o.vals = next
			}
			return a
		},
		read: func() (map[string]any, error) {
			out := map[string]any{}
			for k, v := range o.vals {
				if r, ok := o.readAs[k]; ok {
					v = r
				}
				assign(out, k, v)
			}
			return out, nil
		},
	}
}

func intRange(lo, hi int64) func(string, map[string]string) string {
	return func(v string, _ map[string]string) string {
		if v == "" {
			return ""
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < lo || n > hi {
			return "Invalid integer value."
		}
		return ""
	}
}

func oneOf(keys ...string) func(string, map[string]string) string {
	return func(v string, _ map[string]string) string {
		if v == "" || slices.Contains(keys, v) {
			return ""
		}
		return "Option not in list."
	}
}

func boolean(v string, _ map[string]string) string {
	if v == "" || v == "0" || v == "1" {
		return ""
	}
	return "Value should be a boolean (0,1)."
}

func probeModel() *model.Node {
	return &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "general", Kind: model.KindContainer, Children: []*model.Node{
			{Name: "enabled", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField", Default: ptr("0")},
			{Name: "port", Kind: model.KindField, Type: "IntegerField", BaseType: "IntegerField",
				Props: map[string]string{"MinimumValue": "1", "MaximumValue": "65535"}, Rules: &model.Limits{Minimum: i64(1), Maximum: i64(65535)}},
			{Name: "mode", Kind: model.KindField, Type: "OptionField", BaseType: "BaseListField", Shape: model.ShapeSelect,
				Options: []model.Option{{Value: "a"}, {Value: "b"}}},
		}},
		{Name: "uid", Kind: model.KindField, Type: "UniqueIdField", BaseType: "UniqueIdField"},
	}}
}

// honest: a firewall that does what probeModel says.
func honest() *fakeObject {
	return &fakeObject{ignores: []string{"uid"},
		vals: map[string]string{"general.enabled": "0", "general.port": "53", "general.mode": "a"},
		validate: map[string]func(string, map[string]string) string{
			"general.enabled": boolean,
			"general.port":    intRange(1, 65535),
			"general.mode":    oneOf("a", "b"),
		},
	}
}

var setEP = &ir.Endpoint{Path: "/api/x/settings/set", Wrapper: "x"}

func run(t *testing.T, o *fakeObject, root *model.Node) *Result {
	t.Helper()
	return probeResult(setEP, o.target(), root)
}

func TestProbeRunAgrees(t *testing.T) {
	o := honest()
	r := run(t, o, probeModel())
	if r.Status != StatusOK || len(r.Findings) > 0 || len(r.Notes) > 0 {
		t.Fatalf("status %s, findings %q, notes %q", r.Status, r.Findings, r.Notes)
	}
	claims := map[Claim]int{}
	for _, p := range r.Probes {
		if p.Outcome != OutcomeAgreed {
			t.Errorf("%+v: outcome %s", p, p.Outcome)
		}
		claims[p.Claim]++
	}
	// the server-set uid is not probed
	for _, p := range r.Probes {
		if p.Field == "uid" {
			t.Errorf("server-set field probed: %+v", p)
		}
	}
	want := map[Claim]int{ClaimOptional: 3, ClaimBoolean: 3, ClaimInteger: 1, ClaimMinimum: 2, ClaimMaximum: 2, ClaimOption: 2, ClaimComplete: 1, ClaimSingle: 1}
	if !maps.Equal(claims, want) {
		t.Errorf("claims %v, want %v", claims, want)
	}
	if o.vals["general.port"] != "53" || o.vals["general.mode"] != "a" || o.vals["general.enabled"] != "0" {
		t.Errorf("original values not written back: %v", o.vals)
	}
	// rounds: one write per round and verdict, not one per probe
	if o.writes >= len(r.Probes) {
		t.Errorf("%d writes for %d probes: the rounds do not batch fields", o.writes, len(r.Probes))
	}
}

func TestProbeRunContradictions(t *testing.T) {
	t.Run("a listed option the firewall rejects", func(t *testing.T) {
		o := honest()
		o.validate["general.mode"] = oneOf("a")
		r := run(t, o, probeModel())
		if r.Status != StatusMismatch || !slices.ContainsFunc(r.Findings, func(f string) bool {
			return strings.Contains(f, `general.mode="b"`) && strings.Contains(f, "the data predicts accepted (option), the firewall rejected it")
		}) {
			t.Errorf("status %s, findings %q", r.Status, r.Findings)
		}
		// the other fields of the spoiled round still have their verdicts
		for _, p := range r.Probes {
			if p.Field != "general.mode" && p.Outcome != OutcomeAgreed {
				t.Errorf("%+v: a rejected field must not spoil the others", p)
			}
		}
	})
	t.Run("a maximum one too low in the data", func(t *testing.T) {
		o := honest()
		o.validate["general.port"] = intRange(1, 65536)
		r := run(t, o, probeModel())
		if r.Status != StatusMismatch || len(r.Findings) != 1 || !strings.Contains(r.Findings[0], `general.port="65536": the data predicts rejected (maximum), the firewall accepted it`) {
			t.Errorf("status %s, findings %q", r.Status, r.Findings)
		}
		if o.vals["general.port"] != "53" {
			t.Errorf("port not written back after an accepted rejection probe: %v", o.vals)
		}
	})
	t.Run("a value that reads back differently", func(t *testing.T) {
		o := honest()
		o.readAs = map[string]string{"general.mode": "a"}
		r := run(t, o, probeModel())
		if r.Status != StatusMismatch || !slices.ContainsFunc(r.Findings, func(f string) bool {
			return strings.Contains(f, `general.mode="b" (option) was accepted but reads back as "a"`)
		}) {
			t.Errorf("status %s, findings %q", r.Status, r.Findings)
		}
	})
	t.Run("a rule over several fields is a note, not a verdict", func(t *testing.T) {
		o := honest()
		o.crossField = "general.port"
		r := run(t, o, probeModel())
		if r.Status != StatusOK {
			t.Errorf("status %s, findings %q", r.Status, r.Findings)
		}
		var other int
		for _, p := range r.Probes {
			if p.Outcome == OutcomeOtherFields {
				other++
				if p.Field != "general.port" {
					t.Errorf("%+v: only the port's probes meet the rule", p)
				}
			}
		}
		rules := slices.DeleteFunc(slices.Clone(r.Notes), func(n string) bool { return !strings.Contains(n, "a rule over several fields") })
		if other == 0 || len(rules) != other {
			t.Errorf("%d other-fields probes, notes %q", other, r.Notes)
		}
	})
	t.Run("a custom save explains the difference", func(t *testing.T) {
		o := honest()
		o.validate["general.mode"] = oneOf("a")
		r := probeResult(setEP, o.target(), probeModel(), []gap.Gap{{Code: gap.CustomSave, Detail: "toLegacy"}})
		if r.Status != StatusKnownGap {
			t.Errorf("status %s, findings %q", r.Status, r.Findings)
		}
	})
}

// TestProbeOddAnswer: an answer that is neither "saved" nor standard
// validations stops the probing and is a mismatch; on a set marked
// custom-logic (own code, the answer may differ: os-zerotier's
// hand-written set answers its messages under "validation") it is the
// known gap (spec ADR 0025).
func TestProbeOddAnswer(t *testing.T) {
	for _, c := range []struct {
		gaps []gap.Gap
		want Status
	}{
		{nil, StatusMismatch},
		{[]gap.Gap{{Code: gap.PostProcessed, Detail: "wrapped"}}, StatusMismatch},
		{[]gap.Gap{{Code: gap.CustomLogic, Detail: "hand-written"}}, StatusKnownGap},
	} {
		o := honest()
		tg := o.target()
		write := tg.write
		calls := 0
		tg.write = func(vals map[string]string) answer {
			if calls++; calls == 1 {
				return write(vals) // the current values save
			}
			return answer{err: `answers {"result":"failed","validation":{}}`}
		}
		if r := probeResult(setEP, tg, probeModel(), c.gaps); r.Status != c.want {
			t.Errorf("gaps %v: status %s, findings %q", c.gaps, r.Status, r.Findings)
		}
	}
}

func TestProbeRunNotProbed(t *testing.T) {
	// a model the firewall does not take back as it is (a plugin that
	// needs settings first): nothing is probed, and the result says why
	o := honest()
	tg := o.target()
	tg.write = func(vals map[string]string) answer {
		return answer{own: map[string]bool{"general.port": true}}
	}
	r := probeResult(setEP, tg, probeModel())
	if r.Status != StatusSkipped || len(r.Probes) > 0 || !strings.Contains(r.Findings[0], "current values are rejected for: general.port") {
		t.Errorf("status %s, findings %q, %d probes", r.Status, r.Findings, len(r.Probes))
	}
	if r := probeResult(setEP, o.target(), nil); r.Status != StatusSkipped {
		t.Errorf("unknown model: status %s", r.Status)
	}
}

// TestProbeRunInvalidDefault: a stored default that is no option (an
// upstream model error, os-tor's log levels) reads as nothing selected.
// The current values are written back without it, so the model is
// probed, not skipped because "" is refused for a required field.
func TestProbeRunInvalidDefault(t *testing.T) {
	root := probeModel()
	mode := root.Children[0].Children[2]
	mode.Required, mode.Default = true, ptr("c")
	mode.Gaps = []gap.Gap{gap.New(gap.InvalidDefault, "default %q", "c")}
	o := honest()
	o.vals["general.mode"] = "c"
	o.validate["general.mode"] = func(v string, _ map[string]string) string {
		if v != "a" && v != "b" {
			return "not an option"
		}
		return ""
	}
	tg := o.target()
	read := tg.read
	tg.read = func() (map[string]any, error) {
		v, err := read()
		if lookup(v, "general.mode") == "c" {
			assign(v, "general.mode", "")
		}
		return v, err
	}
	r := probeResult(setEP, tg, root)
	if r.Status != StatusOK || len(r.Probes) == 0 {
		t.Fatalf("status %s, findings %q, %d probes", r.Status, r.Findings, len(r.Probes))
	}
	probed := false
	for _, p := range r.Probes {
		if p.Outcome != OutcomeAgreed {
			t.Errorf("%+v: outcome %s", p, p.Outcome)
		}
		probed = probed || p.Field == "general.mode"
	}
	if !probed {
		t.Error("general.mode not probed")
	}
}

func TestSummarize(t *testing.T) {
	rs := []*Result{
		{Check: CheckFieldProbe, Status: StatusOK, Probes: []Probe{
			{Claim: ClaimOption, Outcome: OutcomeAgreed}, {Claim: ClaimOption, Outcome: OutcomeContradicted}, {Claim: ClaimMask, Outcome: OutcomeOtherFields}},
			Unprobed: map[string]int{"AddressFamily": 2}},
		{Check: CheckFieldProbe, Status: StatusSkipped, Unprobed: map[string]int{"AddressFamily": 1}},
		{Check: CheckWriteCycle, Status: StatusSkipped, Probes: []Probe{{Claim: ClaimOption, Outcome: OutcomeAgreed}}},
	}
	s := Summarize(rs)
	if s.Probes[ClaimOption][OutcomeAgreed] != 1 || s.Probes[ClaimOption][OutcomeContradicted] != 1 || s.Probes[ClaimMask][OutcomeOtherFields] != 1 {
		t.Errorf("probes %v", s.Probes)
	}
	if s.NotProbed != 1 || s.Unprobed["AddressFamily"] != 3 {
		t.Errorf("not probed %d (a skipped write cycle is not a probe result), unprobed %v", s.NotProbed, s.Unprobed)
	}
	if l := s.Lines(); len(l) != 4 || l[3] != "constraints no probe tries (fields): AddressFamily 3" {
		t.Errorf("lines %q", l)
	}
}

func TestProbeRunModelValidationAndOverlay(t *testing.T) {
	t.Run("a rule of the model explains its fields only", func(t *testing.T) {
		o := honest()
		o.validate["general.mode"] = oneOf("a") // refused by a rule over several fields
		root := probeModel()
		mode := root.Children[0].Children[2]
		mode.Gaps = []gap.Gap{{Code: gap.ModelValidation, Detail: "performValidation of X"}}
		r := run(t, o, root)
		if r.Status != StatusKnownGap || len(r.Findings) != 2 || !strings.Contains(r.Findings[1], "expected (model-validation)") {
			t.Errorf("status %s, findings %q", r.Status, r.Findings)
		}
		o = honest()
		o.validate["general.mode"] = oneOf("a")
		o.validate["general.port"] = intRange(1, 100) // not explained
		r = run(t, o, root)
		if r.Status != StatusMismatch || !slices.ContainsFunc(r.Findings, func(f string) bool { return strings.HasPrefix(f, "general.port=") }) ||
			slices.ContainsFunc(r.Findings, func(f string) bool { return strings.HasPrefix(f, "general.mode=") }) {
			t.Errorf("status %s, findings %q", r.Status, r.Findings)
		}
	})
	t.Run("fields the endpoint sets itself are not probed", func(t *testing.T) {
		o := honest()
		o.readAs = map[string]string{"general.mode": "a"}
		o.ignores = append(o.ignores, "general.port", "general.mode")
		set := &ir.Endpoint{Path: "/api/x/settings/set", Computed: []string{"general.mode"}, Forced: map[string]string{"general.port": "53"}}
		r := probeResult(set, o.target(), probeModel())
		if r.Status != StatusOK {
			t.Errorf("status %s, findings %q", r.Status, r.Findings)
		}
		for _, p := range r.Probes {
			if p.Field == "general.mode" || p.Field == "general.port" {
				t.Errorf("probed %+v", p)
			}
		}
	})
}

// a field that a rule over several fields refuses in the object's current
// state (a firewall rule's port with protocol "any") is probed again with
// another value of a select that lets its own values decide
func TestProbeRunContext(t *testing.T) {
	o := honest()
	o.validate["general.port"] = func(v string, all map[string]string) string {
		if v != "" && v != "53" && all["general.mode"] != "b" { // the stored value is valid as it is
			return "a port only with mode b"
		}
		return intRange(1, 65535)(v, all)
	}
	root := probeModel()
	port := root.Children[0].Children[1]
	port.Gaps = []gap.Gap{{Code: gap.ModelValidation, Detail: "performValidation of X"}}
	// options decided at run time: mode's own probes do not set "b", the
	// search takes the listed options
	mode := root.Children[0].Children[2]
	mode.Gaps = []gap.Gap{{Code: gap.OptionsDynamic}, {Code: gap.ModelValidation}}
	r := run(t, o, root)
	if r.Status != StatusOK || len(r.Findings) > 0 {
		t.Fatalf("status %s, findings %q, notes %q", r.Status, r.Findings, r.Notes)
	}
	n := 0
	for _, p := range r.Probes {
		if p.Field != "general.port" {
			continue
		}
		n++
		if p.Context["general.mode"] != "b" || p.Outcome != OutcomeAgreed {
			t.Errorf("%+v: want agreed in the context mode=b", p)
		}
	}
	if n == 0 {
		t.Fatal("port not probed")
	}
	if o.vals["general.port"] != "53" || o.vals["general.mode"] != "a" {
		t.Errorf("not restored: %v", o.vals)
	}
	// no context helps: the verdicts are no verdicts about the field
	o = honest()
	o.validate["general.port"] = func(v string, _ map[string]string) string {
		if v != "" {
			return "never"
		}
		return ""
	}
	r = run(t, o, root)
	if r.Status != StatusKnownGap || !slices.ContainsFunc(r.Notes, func(s string) bool { return strings.Contains(s, "no context") }) {
		t.Errorf("status %s, notes %q", r.Status, r.Notes)
	}
	for _, p := range r.Probes {
		if p.Field == "general.port" && p.Accept && p.Value != "" && p.Outcome != OutcomeExplained {
			t.Errorf("%+v: want explained", p)
		}
	}
}

// a context that worked for one field, extended by a boolean, lets a
// second field decide (a redirect port: protocol TCP and no "no rdr")
func TestProbeRunContextOnTopOfAnother(t *testing.T) {
	o := honest()
	o.vals["general.other"] = ""
	o.vals["general.enabled"] = "1" // its probes leave it at 1; the port needs 0
	o.validate["general.other"] = func(v string, all map[string]string) string {
		if v != "" && all["general.mode"] != "b" {
			return "only with mode b"
		}
		return ""
	}
	o.validate["general.port"] = func(v string, all map[string]string) string {
		if v != "" && v != "53" && (all["general.mode"] != "b" || all["general.enabled"] != "0") {
			return "only with mode b and enabled"
		}
		return intRange(1, 65535)(v, all)
	}
	root := probeModel()
	g := root.Children[0]
	mv := gap.Gap{Code: gap.ModelValidation, Detail: "performValidation of X"}
	g.Children[0].Gaps = []gap.Gap{mv}                             // enabled
	g.Children[1].Gaps = []gap.Gap{mv}                             // port
	g.Children[2].Gaps = []gap.Gap{{Code: gap.OptionsDynamic}, mv} // mode
	g.Children = append([]*model.Node{{Name: "other", Kind: model.KindField, Type: "TextField", BaseType: "TextField", Gaps: []gap.Gap{mv},
		Rules: &model.Limits{Pattern: `^[a-z0-9]+$`}}}, g.Children...)
	r := run(t, o, root)
	var port map[string]string
	for _, p := range r.Probes {
		if p.Field == "general.port" && p.Value == "1" {
			port = p.Context
			if p.Outcome != OutcomeAgreed {
				t.Errorf("%+v", p)
			}
		}
	}
	if port["general.mode"] != "b" || port["general.enabled"] != "0" {
		t.Errorf("context %v, notes %q", port, r.Notes)
	}
}

// a get that is the controller's own code (netbird 25.7 masks the setup
// key): verdicts count, what it shows is not compared
func TestProbeRunOpaqueRead(t *testing.T) {
	o := honest()
	o.readAs = map[string]string{"general.mode": "b"} // valid, but not what was stored
	tg := o.target()
	tg.opaqueRead = true
	if r := probeResult(setEP, tg, probeModel()); r.Status != StatusOK {
		t.Errorf("status %s, findings %q", r.Status, r.Findings)
	}
	if r := probeResult(setEP, o.target(), probeModel()); r.Status != StatusMismatch {
		t.Errorf("a derived get is compared: status %s", r.Status)
	}
}

func TestFieldWire(t *testing.T) {
	sel := func(keys ...string) map[string]any {
		m := map[string]any{"": map[string]any{"value": "none", "selected": float64(0)}, "0": map[string]any{"value": "0", "selected": float64(0)}, "1": map[string]any{"value": "1", "selected": float64(0)}}
		for _, k := range keys {
			m[k] = map[string]any{"value": k, "selected": float64(1)}
		}
		return m
	}
	single := &model.Node{Shape: model.ShapeSelect}
	multiple := &model.Node{Shape: model.ShapeSelect, Multiple: true}
	for _, c := range []struct {
		n    *model.Node
		v    any
		want string
	}{
		{single, sel("", "0"), "0"}, // 25.7: "0" also marks the empty choice
		{single, sel(""), ""},
		{single, sel("1"), "1"},
		{multiple, sel("0", "1"), "0,1"},
		{multiple, sel("", "0"), ",0"}, // a list keeps what it reads
		{single, "x", "x"},
	} {
		if got := fieldWire(c.n, c.v); got != c.want {
			t.Errorf("%+v: %q, want %q", c.v, got, c.want)
		}
	}
}

// ADR 0018: a contradiction on a field whose limits assume an unreviewed
// form refutes the form; it is not a mismatch of the run. The same
// contradiction on a reviewed form is one.
func TestProbeRunRefutesUnreviewedForm(t *testing.T) {
	unreviewed := func() *model.Node {
		m := probeModel()
		m.Children[0].Children[1].Rules.Unreviewed = []string{"IntegerField 0123456789abcdef"}
		return m
	}
	o := honest()
	o.validate["general.port"] = intRange(1, 65536)
	r := run(t, o, unreviewed())
	if r.Status != StatusKnownGap || len(r.Findings) == 0 || !strings.Contains(strings.Join(r.Findings, " "), "unreviewed form refuted (ADR 0018): IntegerField 0123456789abcdef") {
		t.Errorf("status %s, findings %q", r.Status, r.Findings)
	}
	var refutes int
	for _, p := range r.Probes {
		if p.Field == "general.port" && !slices.Equal(p.Forms, []string{"IntegerField 0123456789abcdef"}) {
			t.Errorf("%+v: a probe of the field must name the form", p)
		}
		if p.Outcome == OutcomeRefutes {
			refutes++
		}
	}
	if refutes != 1 {
		t.Errorf("%d refuting probes, want 1: %+v", refutes, r.Probes)
	}
	ev := Forms(nil, []*Result{r})
	if e := ev["IntegerField 0123456789abcdef"]; e.Confirmed() || len(e.Refuted) != 1 {
		t.Errorf("evidence: %+v", e)
	}
	// the firewall as the data says: confirmed
	r = run(t, honest(), unreviewed())
	if r.Status != StatusOK || !Forms(nil, []*Result{r})["IntegerField 0123456789abcdef"].Confirmed() {
		t.Errorf("status %s, findings %q", r.Status, r.Findings)
	}
}

// A value accepted as predicted but read back otherwise says nothing about
// what a field class accepts (the setup wizard does not store what it
// accepts): it neither refutes nor confirms an unreviewed form, and the run
// judges it as on a reviewed form.
func TestProbeRunNotReadBackDoesNotRefuteForm(t *testing.T) {
	const form = "IntegerField 0123456789abcdef"
	unreviewed := probeModel()
	unreviewed.Children[0].Children[1].Rules.Unreviewed = []string{form}
	o := honest()
	o.readAs = map[string]string{"general.port": "7"}
	r := run(t, o, unreviewed)
	notRead := 0
	for _, p := range r.Probes {
		if p.Outcome == OutcomeRefutes {
			t.Errorf("%+v: not read back must not refute the form", p)
		}
		if p.Field == "general.port" && p.Outcome == OutcomeNotReadBack {
			notRead++
		}
	}
	if notRead == 0 {
		t.Fatalf("no probe of general.port read back otherwise: %+v", r.Probes)
	}
	if e := Forms(nil, []*Result{r})[form]; len(e.Refuted) != 0 {
		t.Errorf("evidence: %+v", e)
	}
	o = honest()
	o.readAs = map[string]string{"general.port": "7"}
	reviewed := run(t, o, probeModel())
	if r.Status != reviewed.Status || strings.Contains(strings.Join(r.Findings, " "), "unreviewed form refuted") {
		t.Errorf("status %s (reviewed form: %s), findings %q", r.Status, reviewed.Status, r.Findings)
	}
}

func TestFormEvidenceConfirmed(t *testing.T) {
	probe := func(c Claim, o Outcome) Probe { return Probe{Field: "f", Claim: c, Outcome: o, Forms: []string{"X 1"}} }
	for name, c := range map[string]struct {
		ps   []Probe
		want bool
	}{
		"every claim agreed once":         {[]Probe{probe(ClaimFormat, OutcomeAgreed), probe(ClaimRange, OutcomeAgreed), probe(ClaimRange, OutcomeOtherFields)}, true},
		"a claim only explained":          {[]Probe{probe(ClaimFormat, OutcomeAgreed), probe(ClaimRange, OutcomeExplained)}, false},
		"a claim only for other fields":   {[]Probe{probe(ClaimFormat, OutcomeAgreed), probe(ClaimRange, OutcomeOtherFields)}, false},
		"refuted once, agreed many times": {[]Probe{probe(ClaimFormat, OutcomeAgreed), probe(ClaimFormat, OutcomeAgreed), probe(ClaimFormat, OutcomeRefutes)}, false},
		"no probe":                        {nil, false},
	} {
		e := Forms(nil, []*Result{{Path: "/p", Probes: c.ps}})["X 1"]
		if got := e.Confirmed(); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// TestCaseProbe: a field the firewall stores in lower case gets a value in
// upper case, predicted accepted, and agrees only when it reads back
// changed (limits.case).
func TestCaseProbe(t *testing.T) {
	n := &model.Node{Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString,
		Props: map[string]string{"ChangeCase": "lower", "Mask": "/^[a-z0-9]+$/"},
		Rules: &model.Limits{Pattern: "^[a-z0-9]+$", Case: model.CaseLower}}
	ps, unprobed := probes("f", n, nil)
	var c *Probe
	for i := range ps {
		if ps[i].Claim == ClaimCase {
			c = &ps[i]
		}
	}
	if c == nil || !c.Accept || c.Value != strings.ToUpper(c.Value) || len(unprobed) != 0 {
		t.Fatalf("case probe %+v, unprobed %v", c, unprobed)
	}
	if p := readBackProbe(*c, n, map[string]any{"f": strings.ToLower(c.Value)}); p.Outcome != OutcomeAgreed {
		t.Errorf("read back in lower case: %s", p.Outcome)
	}
	if p := readBackProbe(*c, n, map[string]any{"f": c.Value}); p.Outcome != OutcomeNotReadBack {
		t.Errorf("read back unchanged: %s", p.Outcome)
	}
}

// TestWriteProbe: a field with limits.write is probed with a value its
// conversion changes, and the read-back is compared with the converted
// value.
func TestWriteProbe(t *testing.T) {
	n := &model.Node{Kind: model.KindField, Type: "NetworkField", BaseType: "BaseSetField", Shape: model.ShapeString,
		Rules: &model.Limits{Write: model.WriteLowerTrim, Format: &model.Format{Kind: model.FormatNetwork, Family: "ipv6", Netmask: model.NetmaskAllowed}}}
	ps, _ := probes("f", n, nil)
	var c *Probe
	for i := range ps {
		if ps[i].Claim == ClaimWrite {
			c = &ps[i]
		}
	}
	if c == nil || !c.Accept || c.Value[0] != ' ' || c.Value != strings.ToUpper(c.Value) {
		t.Fatalf("write probe %+v", c)
	}
	if p := readBackProbe(*c, n, map[string]any{"f": strings.ToLower(strings.TrimSpace(c.Value))}); p.Outcome != OutcomeAgreed {
		t.Errorf("read back converted: %s", p.Outcome)
	}
	if p := readBackProbe(*c, n, map[string]any{"f": strings.TrimSpace(c.Value)}); p.Outcome != OutcomeNotReadBack {
		t.Errorf("read back in upper case: %s", p.Outcome)
	}
	port := &model.Node{Kind: model.KindField, Type: "PortField", BaseType: "BaseListField", Shape: model.ShapeString,
		Rules: &model.Limits{Write: model.WritePort, Format: &model.Format{Kind: model.FormatPort}}}
	ps, _ = probes("f", port, nil)
	for _, p := range ps {
		if p.Claim == ClaimWrite {
			t.Errorf("a port field without service names converts nothing the probe can pick: %+v", p)
		}
	}
}

// TestRestoreCoupledFields: values are written back one field at a time
// together with the current values of the others, in passes, so a set
// that ties fields together (cron: a job not of origin "cron" takes only
// unchanged parameters) is restored completely; a value nothing accepts
// is returned.
func TestRestoreCoupledFields(t *testing.T) {
	cur := map[string]any{"origin": "probe", "parameters": "x", "description": "d"}
	tg := target{
		read: func() (map[string]any, error) { return maps.Clone(cur), nil },
		write: func(vals map[string]string) answer {
			if cur["origin"] != "cron" && vals["parameters"] != cur["parameters"] {
				return answer{own: map[string]bool{"parameters": true}}
			}
			if vals["description"] == "never" {
				return answer{own: map[string]bool{"description": true}}
			}
			for k, v := range vals {
				cur[k] = v
			}
			return answer{saved: true}
		},
	}
	left := restore(tg, map[string]string{"origin": "cron", "parameters": "", "description": "never"})
	if !slices.Equal(left, []string{"description"}) || cur["origin"] != "cron" || cur["parameters"] != "" {
		t.Errorf("left %v, entry %v", left, cur)
	}
}

// TestHostnameListVectors: a list of host names gets a probe that only
// each_element refuses (a later element no branch accepts).
func TestHostnameListVectors(t *testing.T) {
	verdict := func(each bool) (bool, bool) {
		for _, v := range formatVectors(&model.Format{Kind: model.FormatHostname, EachElement: each}, &model.List{Separator: ","}) {
			if v.value == host1+",ct..example.com" {
				return v.accept, true
			}
		}
		return false, false
	}
	if a, ok := verdict(false); !ok || !a {
		t.Errorf("up to 26.7.10 the result carries over: accepted %v, probed %v", a, ok)
	}
	if a, ok := verdict(true); !ok || a {
		t.Errorf("each_element: refused %v, probed %v", !a, ok)
	}
}

// TestEmptyFilledProbe: a field the firewall fills when it is left empty
// must read back with a value, although its own conversion is not described.
func TestEmptyFilledProbe(t *testing.T) {
	n := &model.Node{Kind: model.KindField, Type: ".\\VPNIdField", BaseType: "IntegerField", Shape: model.ShapeString,
		Required: true, EmptyFilled: true, Gaps: []gap.Gap{{Code: gap.CustomWrite}}}
	p := Probe{Field: "f", Claim: ClaimFillsEmpty, Accept: true}
	if got := readBackProbe(p, n, map[string]any{"f": "3"}); got.Outcome != OutcomeAgreed || got.Unread {
		t.Errorf("filled: %+v", got)
	}
	if got := readBackProbe(p, n, map[string]any{"f": ""}); got.Outcome != OutcomeNotReadBack {
		t.Errorf("left empty: %+v", got)
	}
}

// TestProbeWithoutAlwaysSent: a page has a content or a redirect, and the
// sample sends a content with every change. The redirect is judged without it,
// and put back, so that the next change is not refused for it.
func TestProbeWithoutAlwaysSent(t *testing.T) {
	text := func(n string) *model.Node {
		return &model.Node{Name: n, Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString}
	}
	run := func(always []string) ([]Probe, map[string]string) {
		stored := map[string]string{"content": "x", "redirect": "", "zone": ""}
		tg := target{always: always,
			read: func() (map[string]any, error) {
				out := map[string]any{}
				for k, v := range stored {
					out[k] = v
				}
				return out, nil
			},
			write: func(vals map[string]string) answer {
				next := maps.Clone(stored)
				next["content"] = "x"
				maps.Copy(next, vals)
				if next["redirect"] != "" && next["content"] != "" {
					return answer{own: map[string]bool{}, others: []string{"content"}}
				}
				stored = next
				return answer{saved: true}
			}}
		done, stop := tg.judge([]Probe{{Field: "redirect", Value: "r", Accept: true}, {Field: "zone", Value: "z", Accept: true}},
			map[string]*model.Node{"redirect": text("redirect"), "zone": text("zone")})
		if stop != "" {
			t.Fatal(stop)
		}
		return done, stored
	}
	done, stored := run([]string{"content"})
	if got := ConfirmedFields(done); !slices.Equal(got, []string{"redirect", "zone"}) || stored["redirect"] != "" || stored["content"] != "x" {
		t.Errorf("confirmed %v, stored %v", got, stored)
	}
	if done, _ := run(nil); slices.Equal(ConfirmedFields(done), []string{"redirect", "zone"}) {
		t.Error("the redirect is confirmed although the content was always sent")
	}
}

// TestProbeWithCompanions: a rule lets an id through only in one mode, and an
// earlier probe has left another field in the way. The value is judged on the
// object as it was, with the sample's companions; what no companion lets
// through keeps its outcome, and everything is put back.
func TestProbeWithCompanions(t *testing.T) {
	field := func(n string) *model.Node {
		return &model.Node{Name: n, Kind: model.KindField, Type: "TextField", BaseType: "TextField", Shape: model.ShapeString, Gaps: []gap.Gap{gap.New(gap.ModelValidation, "x")}}
	}
	run := func(ws map[string][]with) ([]Probe, map[string]string) {
		stored := map[string]string{"id": "", "mode": "alias", "block": "left over", "free": ""}
		orig := map[string]any{"id": "", "mode": "alias", "block": "", "free": ""}
		tg := target{with: ws,
			read: func() (map[string]any, error) {
				out := map[string]any{}
				for k, v := range stored {
					out[k] = v
				}
				return out, nil
			},
			write: func(vals map[string]string) answer {
				next := maps.Clone(stored)
				maps.Copy(next, vals)
				if next["id"] != "" && (next["mode"] != "carp" || next["block"] != "") || next["free"] == "made up" || next["id"] == "never" {
					own := map[string]bool{}
					for k := range vals {
						own[k] = k == "id" || k == "free"
					}
					return answer{own: own}
				}
				stored = next
				return answer{saved: true}
			}}
		done := []Probe{{Field: "id", Value: "1", Claim: ClaimMinimum, Accept: true, Outcome: OutcomeContradicted},
			{Field: "id", Value: "never", Claim: ClaimMaximum, Accept: true, Outcome: OutcomeContradicted},
			{Field: "free", Value: "made up", Claim: ClaimPlain, Accept: true, Outcome: OutcomeContradicted}}
		nodes := map[string]*model.Node{"id": field("id"), "mode": field("mode"), "block": field("block"), "free": field("free")}
		for _, f := range []string{"id", "free"} {
			if stop := tg.judgeWith(done, f, nodes[f], orig, originals([]string{"id", "mode", "block", "free"}, nodes, orig)); stop != "" {
				t.Fatal(stop)
			}
		}
		return done, stored
	}
	done, stored := run(map[string][]with{"id": {{Values: map[string]string{"mode": "carp"}}}, "free": {{Values: map[string]string{}, Value: "known"}}})
	if done[0].Outcome != OutcomeAgreed || done[0].Context["mode"] != "carp" || done[1].Outcome != OutcomeContradicted ||
		done[2].Outcome != OutcomeAgreed || done[2].Value != "known" {
		t.Errorf("%+v", done)
	}
	if stored["id"] != "" || stored["mode"] != "alias" || stored["block"] != "" || stored["free"] != "" {
		t.Errorf("not put back: %v", stored)
	}
	if done, _ := run(nil); done[0].Outcome != OutcomeContradicted || done[2].Value != "made up" {
		t.Errorf("without companions: %+v", done)
	}
}

// TestDrifted: a context starts from the fields the rounds left changed, at
// their original values (sent in the same request: an interface assignment
// written back to its applied state keeps the earlier pending change); the
// field searched for and write-only fields are left out.
func TestDrifted(t *testing.T) {
	field := func(name string) probeField {
		return probeField{path: name, node: &model.Node{Name: name, Kind: model.KindField, Type: "TextField", BaseType: "TextField"}}
	}
	secret := field("secret")
	secret.node.GetEmpty = true
	fields := []probeField{field("ipaddr"), field("gateway"), field("type4"), field("descr"), secret}
	orig := map[string]any{"ipaddr": "", "gateway": "", "type4": "", "descr": "a", "secret": ""}
	now := map[string]any{"ipaddr": "192.0.2.10/24", "gateway": "gw1", "type4": "dhcp", "descr": "a", "secret": "x"}
	want := map[string]string{}
	for _, f := range fields {
		if !f.node.WriteOnly() {
			want[f.path] = wireString(lookup(orig, f.path))
		}
	}
	if got := drifted("ipaddr", want, now); !maps.Equal(got, map[string]string{"gateway": "", "type4": ""}) {
		t.Errorf("got %v", got)
	}
}

// a field the rounds left changed is sent back in the context's own
// request: on its own, a write back to the applied state of an interface
// assignment keeps the earlier pending change (a gateway of another
// interface then refuses every static address)
func TestProbeRunContextFromDrifted(t *testing.T) {
	o := honest()
	o.vals["general.other"] = "kept"
	o.validate["general.port"] = func(v string, all map[string]string) string {
		if v != "" && v != "53" && (all["general.mode"] != "b" || all["general.other"] != "kept") {
			return "a port only with mode b and other as it was"
		}
		return intRange(1, 65535)(v, all)
	}
	o.applied = maps.Clone(o.vals)
	root := probeModel()
	g := root.Children[0]
	g.Children[1].Gaps = []gap.Gap{{Code: gap.ModelValidation, Detail: "performValidation of X"}} // port
	g.Children[2].Gaps = []gap.Gap{{Code: gap.OptionsDynamic}, {Code: gap.ModelValidation}}       // mode
	g.Children = append(g.Children, &model.Node{Name: "other", Kind: model.KindField, Type: "TextField", BaseType: "TextField",
		Rules: &model.Limits{Pattern: `^[a-z]+$`}})
	r := run(t, o, root)
	n := 0
	for _, p := range r.Probes {
		if p.Field == "general.port" && p.Value == "1" {
			n++
			if p.Outcome != OutcomeAgreed || p.Context["general.mode"] != "b" || p.Context["general.other"] != "kept" {
				t.Errorf("%+v, notes %q", p, r.Notes)
			}
		}
	}
	if n == 0 {
		t.Fatalf("port not probed with 1: notes %q", r.Notes)
	}
}

// the same for a context the sample gives (an assignment's address with
// type4 staticv4): what writing the originals back did not take back is
// sent along with it
func TestJudgeWithFromDrifted(t *testing.T) {
	o := honest()
	o.vals["general.other"] = "kept"
	o.validate["general.port"] = func(v string, all map[string]string) string {
		if v != "" && v != "53" && (all["general.mode"] != "b" || all["general.other"] != "kept") {
			return "a port only with mode b and other as it was"
		}
		return intRange(1, 65535)(v, all)
	}
	o.applied = maps.Clone(o.vals)
	root := probeModel()
	g := root.Children[0]
	g.Children = append(g.Children, &model.Node{Name: "other", Kind: model.KindField, Type: "TextField", BaseType: "TextField",
		Rules: &model.Limits{Pattern: `^[a-z]+$`}})
	tg := o.target()
	tg.with = map[string][]with{"general.port": {{Values: map[string]string{"general.mode": "b"}}}}
	r := probeResult(setEP, tg, root)
	n := 0
	for _, p := range r.Probes {
		if p.Field == "general.port" && p.Value == "1" {
			n++
			if p.Outcome != OutcomeAgreed || p.Context["general.mode"] != "b" || p.Context["general.other"] != "kept" {
				t.Errorf("%+v, notes %q", p, r.Notes)
			}
		}
	}
	if n == 0 {
		t.Fatalf("port not probed with 1: notes %q", r.Notes)
	}
}

// before a context the sample gives, the originals are written back on their
// own: sent along with the context, a field the rounds left changed wakes a
// rule over several fields (a tunnel's address families)
func TestJudgeWithWritesBackFirst(t *testing.T) {
	o := honest()
	o.vals["general.other"] = "kept"
	o.validate["general.port"] = func(v string, all map[string]string) string {
		if v != "" && v != "53" && (all["general.mode"] != "b" || all["general.other"] != "kept") {
			return "a port only with mode b and other as it was"
		}
		return intRange(1, 65535)(v, all)
	}
	o.validate["general.other"] = func(v string, all map[string]string) string {
		if all["general.mode"] == "b" {
			return "other is not changed together with mode b"
		}
		return ""
	}
	root := probeModel()
	g := root.Children[0]
	g.Children = append(g.Children, &model.Node{Name: "other", Kind: model.KindField, Type: "TextField", BaseType: "TextField",
		Rules: &model.Limits{Pattern: `^[a-z]+$`}})
	tg := o.target()
	tg.with = map[string][]with{"general.port": {{Values: map[string]string{"general.mode": "b"}}}}
	r := probeResult(setEP, tg, root)
	n := 0
	for _, p := range r.Probes {
		if p.Field == "general.port" && p.Value == "1" {
			n++
			if p.Outcome != OutcomeAgreed {
				t.Errorf("%+v, notes %q", p, r.Notes)
			}
		}
	}
	if n == 0 {
		t.Fatalf("port not probed with 1: notes %q", r.Notes)
	}
}

// TestWithLeft: each context is tried as it is first, then with the drifted
// rest sent along: brought back to its applied state in one request, an
// interface assignment is not changed for OPNsense and keeps an earlier
// pending description
func TestWithLeft(t *testing.T) {
	ws := []with{{Values: map[string]string{}}, {Values: map[string]string{"type4": "staticv4"}}}
	got := withLeft(ws, map[string]string{"gateway": "", "type4": ""})
	want := []map[string]string{{}, {"gateway": "", "type4": ""}, {"type4": "staticv4"}, {"gateway": "", "type4": "staticv4"}}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if !maps.Equal(got[i].ctx, want[i]) {
			t.Errorf("%d: %v, want %v", i, got[i].ctx, want[i])
		}
	}
	if got := withLeft(ws, nil); len(got) != 2 {
		t.Errorf("nothing left: %v", got)
	}
}
