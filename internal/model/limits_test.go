// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package model

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
)

func ptr(v int64) *int64 { return &v }

func str(p *int64) string {
	if p == nil {
		return "nil"
	}
	return strconv.FormatInt(*p, 10)
}

func TestTextAccepts(t *testing.T) {
	l, _ := GoPattern(`/[0-9]+[kKmMgG]?/`, false) // unanchored, as unbound's cache sizes
	for v, want := range map[string]bool{"4m": true, "100": true, "contracttest1": false, "1x": false, "": false} {
		if got := l.TextAccepts(v); got != want {
			t.Errorf("%q: %v, want %v (the first match must be the whole value)", v, got, want)
		}
	}
	f := &Limits{Forbidden: " \t"}
	if f.TextAccepts("a b") || !f.TextAccepts("ab") {
		t.Error("forbidden characters")
	}
	// ChangeCase: the firewall checks the stored value; PHP's strtolower
	// and strtoupper change ASCII letters only
	low := &Limits{Pattern: "^[a-z]+$", Case: CaseLower}
	if !low.TextAccepts("ABC") || low.Stored("ÄBC") != "Äbc" || (&Limits{Case: CaseUpper}).Stored("abc-1") != "ABC-1" {
		t.Errorf("case: %q %q", low.Stored("ABC"), low.Stored("ÄBC"))
	}
}

// TestStoredWrite: the write conversions of ADR 0022, as PHP's trim and
// strtolower do them, before the case.
func TestStoredWrite(t *testing.T) {
	port := &Limits{Write: WritePort, Format: &Format{Kind: FormatPort, Any: true, Services: []string{"http", "https"}}}
	for _, c := range []struct {
		l       *Limits
		in, out string
	}{
		{&Limits{Write: WriteTrim}, " \t\n\r\x00\x0Bhost-1 \n", "host-1"},
		{&Limits{Write: WriteTrim}, "Host 1", "Host 1"},
		{&Limits{Write: WriteLowerTrim}, " FE80::1/64 ", "fe80::1/64"},
		{&Limits{Write: WriteLowerTrim}, "ÄB", "Äb"},
		{&Limits{Write: WriteTrim, Case: CaseUpper}, " ab ", "AB"},
		{port, " HTTPS ", "https"},
		{port, " Any", "any"},
		{port, " 443 ", " 443 "},           // not a service name: as written
		{port, "HTTP,HTTPS", "HTTP,HTTPS"}, // a list is not a service name either
		{&Limits{Write: WritePort}, "HTTP", "HTTP"},
		{&Limits{Write: WriteTrim}, "", ""},
	} {
		if got := c.l.Stored(c.in); got != c.out {
			t.Errorf("%s %q: %q, want %q", c.l.Write, c.in, got, c.out)
		}
	}
}

func TestGoPattern(t *testing.T) {
	cases := []struct {
		in, want    string
		preg, bytes bool
		min, max    string
		ok          bool
	}{
		{`/^.{1,255}$/u`, `^.{1,255}$`, false, false, "nil", "nil", true},
		{`/^[a-z]+$/i`, `(?i)^[a-z]+$`, false, true, "nil", "nil", true},
		{`/^(?!any$)[a-z]+$/`, "", false, false, "nil", "nil", false}, // look-ahead
		{`/^[a-z]+$/x`, "", false, false, "nil", "nil", false},        // a modifier that changes the meaning
		{`/^ä$/`, "", false, false, "nil", "nil", false},              // a UTF-8 literal matched as bytes
		{`/^(.){1,255}$/`, `^(.){1,255}\n?$`, true, true, "nil", "nil", true},
		{`/^[a-z]+$/D`, `^[a-z]+$`, true, true, "nil", "nil", true},
		{`/[a-z]+/`, "", true, false, "nil", "nil", false}, // preg_match unanchored: any match counts
		// bounds over Go's 1000: a repeat of one character becomes a length
		{`/^.{1,4096}$/u`, `^.*$`, false, false, "1", "4096", true},
		{`/^([0-9a-z\.,_\-:]){0,1024}$/u`, `^([0-9a-z\.,_\-:])*$`, false, false, "nil", "1024", true},
		{`/^([^"]{0,1024})$/u`, `^[^"]*$`, false, false, "nil", "1024", true},
		{`/^(ab){1,2000}$/u`, "", false, false, "nil", "nil", false}, // not one character
	}
	for _, c := range cases {
		got, ok := GoPattern(c.in, c.preg)
		if got.Pattern != c.want || ok != c.ok || ok && (got.Bytes != c.bytes || str(got.MinLength) != c.min || str(got.MaxLength) != c.max) {
			t.Errorf("GoPattern(%q, %v) = %+v %v, want %q bytes=%v %s..%s %v", c.in, c.preg, got, ok, c.want, c.bytes, c.min, c.max, c.ok)
		}
	}
	// a byte pattern counts bytes, as PCRE without u
	l, _ := GoPattern(`/^.{1,3}$/`, false)
	if l.TextAccepts("ää") || !l.TextAccepts("äa") {
		t.Error("a pattern without u must count bytes")
	}
	// a length limit counts characters, or bytes without u
	l, _ = GoPattern(`/^.{1,1001}$/u`, false)
	if !l.TextAccepts(strings.Repeat("ä", 1001)) || l.TextAccepts(strings.Repeat("x", 1002)) {
		t.Error("length in characters")
	}
	// preg_match: "$" also before a final newline
	l, _ = GoPattern(`/^(.){1,3}$/`, true)
	if !l.TextAccepts("ab\n") {
		t.Error(`preg_match's "$" matches before a final newline`)
	}
}

// TestValidation: a described class adds its rules; a class without a
// description makes the gap validation-unknown; a class that does not call
// its parent's checks voids them; a setting without a setter has no effect;
// setting names are matched as PHP matches method names.
func TestValidation(t *testing.T) {
	const cls = baseNS + "demorangefield"
	idx, err := BuildTypeIndex("testdata/models")
	if err != nil {
		t.Fatal(err)
	}
	ck := &checker{apply: integerLimits}
	ck.forms = forms(idx.form(cls, ck), "test")
	checkers[cls] = ck
	defer delete(checkers, cls)
	ms, _, err := LoadAll("testdata")
	if err != nil {
		t.Fatal(err)
	}
	var demo *Model
	for _, m := range ms {
		if m.Class == `OPNsense\Demo\Demo` {
			demo = m
		}
	}
	field := func(name string) *Node {
		n := demo.Find("general." + name)
		if n == nil {
			t.Fatalf("no field %s", name)
		}
		return n
	}
	ranged := field("ranged")
	if l := ranged.Limits(); l == nil || str(l.Minimum) != "5" || gap.Has(ranged.Gaps, gap.ValidationUnknown) {
		t.Errorf("described class: %+v %+v", l, ranged.Gaps)
	}
	if _, ok := ranged.Props["Mask"]; ok || !slices.Equal(ranged.Checked, []string{"MinimumValue"}) {
		t.Errorf("a Mask without setter must be dropped: %v, checked %v", ranged.Props, ranged.Checked)
	}
	if l := field("cased").Limits(); l == nil || str(l.Minimum) != "7" {
		t.Errorf("minimumvalue reaches setMinimumValue: %+v", l)
	}
	adding := field("adding")
	if l := adding.Limits(); l == nil || str(l.Minimum) != "5" || !gap.Has(adding.Gaps, gap.ValidationUnknown) {
		t.Errorf("own checks on top: %+v %+v", l, adding.Gaps)
	}
	replacing := field("replacing")
	if replacing.Limits() != nil || !gap.Has(replacing.Gaps, gap.ValidationUnknown) {
		t.Errorf("checks replaced: %+v %+v", replacing.Limits(), replacing.Gaps)
	}
	// a form nobody reviewed: the reviewed description as an assumption,
	// marked with the form; no gap yet (the probes decide, capability)
	reviewed := ranged.Limits()
	ck.forms = forms()
	ms, _, _ = LoadAll("testdata")
	for _, m := range ms {
		if n := m.Find("general.ranged"); n != nil {
			l := n.Limits()
			if l == nil || str(l.Minimum) != str(reviewed.Minimum) || len(l.Unreviewed) != 1 ||
				!strings.HasPrefix(l.Unreviewed[0], "DemoRangeField ") || gap.Has(n.Gaps, gap.ValidationUnknown) {
				t.Errorf("unreviewed form: %+v %+v", l, n.Gaps)
			}
		}
	}
}

// TestChecksOther: BaseModel hands a field's checks the result of
// __toString (up to 26.1.7) or getValue (from 26.1.8); a class below
// BaseField that declares that method makes the checks see another value
// than the one written (UpdateOnlyTextField's __toString is ""), so its
// rules are no claim. In a form nobody reviewed, either method counts.
func TestChecksOther(t *testing.T) {
	const bm = `opnsense\base\basemodel`
	upd := baseNS + "updateonlytextfield"
	idx := &TypeIndex{code: map[string]string{bm: "performValidation"}, methodCode: map[string]map[string]string{
		bm:  {"performvalidation": "$validation_data[$key] = (string)$node;"},
		upd: {"__tostring": `return "";`, "setvalue": ""},
	}}
	chain := []string{upd, baseNS + "textfield", baseNS + "basefield"}
	if c, m, ok := idx.checksOther(chain); !ok || c != upd || m != "__toString()" {
		t.Errorf("unreviewed form: %q %q %v", c, m, ok)
	}
	f := idx.form(bm, validatedCode)
	validatedBy[f] = "getValue"
	defer delete(validatedBy, f)
	if _, _, ok := idx.checksOther(chain); ok {
		t.Error("a form that checks getValue: __toString does not matter")
	}
	validatedBy[f] = "__toString"
	if _, _, ok := idx.checksOther(chain); !ok {
		t.Error("a form that checks __toString: UpdateOnlyTextField's checks see \"\"")
	}
	if _, _, ok := idx.checksOther([]string{baseNS + "textfield", baseNS + "basefield"}); ok {
		t.Error("TextField declares neither")
	}
}

// TestWriteRule: a conversion is described only from reviewed forms of
// every class in the chain that declares setValue; anything else is the
// gap custom-write.
func TestWriteRule(t *testing.T) {
	net, mapped, b64 := baseNS+"networkfield", `opnsense\firewall\fieldtypes\networkmappedfield`, `opnsense\auth\fieldtypes\storeb64field`
	netCode := "parent::setValue(trim(strtolower($value)));"
	idx := &TypeIndex{
		writeOverride: map[string]map[string]bool{net: {"setValue": true}, mapped: {"setValue": true}, b64: {"setValue": true}},
		methodCode:    map[string]map[string]string{net: {"setvalue": netCode}, mapped: {"setvalue": "x"}, b64: {"setvalue": "base64_encode($value)"}},
		setKind:       map[string]string{},
		names:         map[string]string{net: "NetworkField", mapped: "NetworkMappedField", b64: "StoreB64Field"},
	}
	base := baseNS + "basefield"
	known := func(c, write string) func() {
		f := idx.form(c, writers[c].checker())
		old, had := writers[c].forms[f]
		writers[c].forms[f] = writeForm{write, "test"}
		return func() {
			if had {
				writers[c].forms[f] = old
			} else {
				delete(writers[c].forms, f)
			}
		}
	}
	defer known(net, WriteLowerTrim)()
	if w, g := idx.writeRule([]string{net, base}); w != WriteLowerTrim || g != nil {
		t.Errorf("reviewed form: %q %v", w, g)
	}
	idx.methodCode[net]["setvalue"] = "parent::setValue(trim($value));"
	if w, g := idx.writeRule([]string{net, base}); w != "" || g == nil || g.Code != gap.CustomWrite {
		t.Errorf("changed code: %q %v", w, g)
	}
	idx.methodCode[net]["setvalue"] = netCode
	if w, g := idx.writeRule([]string{b64, base}); w != "" || g == nil {
		t.Errorf("a class without reviewed forms: %q %v", w, g)
	}
	defer known(mapped, "")()
	if w, g := idx.writeRule([]string{mapped, net, base}); w != WriteLowerTrim || g != nil {
		t.Errorf("an identity class above a converting one: %q %v", w, g)
	}
	defer known(mapped, WriteTrim)()
	if w, g := idx.writeRule([]string{mapped, net, base}); w != "" || g == nil {
		t.Errorf("two conversions: %q %v", w, g)
	}
	idx.setKind[net] = setDiscard
	if w, g := idx.writeRule([]string{net, base}); w != "" || g != nil {
		t.Errorf("a class that stores nothing: %q %v", w, g)
	}
}

// TestGoSearch: a preg_match pattern as Go regexp for MatchString (any
// match counts); lookaround is refused.
func TestGoSearch(t *testing.T) {
	for _, c := range []struct {
		php, want string
		ok        bool
	}{
		{`/^[Ee]xternal.*/`, `^[Ee]xternal.*`, true},
		{`/^(host|network)$/i`, `(?i)^(host|network)\n?$`, true},
		{`/^(?!bogons$|sshlockout$).*/`, "", false},
		{`/x/x`, "", false},
		{"", "", false},
	} {
		got, ok := GoSearch(c.php)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: %q %v, want %q %v", c.php, got, ok, c.want, c.ok)
		}
	}
	re, _ := GoSearch(`/^[Ee]xternal.*/`)
	if !regexp.MustCompile(re).MatchString("external") || regexp.MustCompile(re).MatchString("host") {
		t.Error("the converted filter does not select as preg_match")
	}
}

// TestHostnameEachElement: HostnameField resets its result per list
// element from 26.7.11 (each_element); the loops of 26.7.10 and 26.7.11 as
// written upstream.
func TestHostnameEachElement(t *testing.T) {
	before := `$result = false;
                $response = [];

                foreach ($sender->iterateInput($data) as $value) {
                    $orig = $value;`
	after := `$response = [];

                foreach ($sender->iterateInput($data) as $value) {
                    $result = false;
                    $orig = $value;`
	if eachElement(before) {
		t.Error("26.7.10: the result carries over to the next element")
	}
	if !eachElement(after) {
		t.Error("26.7.11: every element is checked on its own")
	}
}
