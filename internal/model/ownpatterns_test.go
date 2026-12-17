// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package model

import (
	"os"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
)

// Claim: the patterns published for NumericField and Base64Field take what
// the PHP checks take, and nothing else.
func TestNumericAndBase64Pattern(t *testing.T) {
	for pattern, values := range map[string]map[string]bool{
		numericPattern: {"0": true, "-5": true, "1.5": true, "1.": true, ".5": true, "007": true,
			"": false, ".": false, "-": false, "+1": false, "1e3": false, "1,5": false, "1.2.3": false, " 1": false, "0x1": false},
		base64Pattern: {"YWJj": true, "YWI=": true, "YQ==": true, "YW\nJj\n": true, "Y+/=": false, "Y+8=": true,
			"YQ": false, "YWI": false, "YQ=": false, "YR==": false, "YWJ=": false, "YW Jj": false, "YWJj=": false, "YW-_": false},
	} {
		l := &Limits{Pattern: pattern, Bytes: true}
		for v, want := range values {
			if got := l.TextAccepts(v); got != want {
				t.Errorf("%q: %v, want %v", v, got, want)
			}
		}
	}
}

// Claim: on a real release these fields have limits instead of the gap
// validation-unknown: the class's own where the model names none.
func TestLiveNumericAndBase64(t *testing.T) {
	if _, err := os.Stat(liveApp); err != nil {
		if os.Getenv("GOLDEN_REQUIRED") == "1" {
			t.Fatalf("%s not extracted", liveApp)
		}
		t.Skip("no fetched release in .cache")
	}
	ms, _, err := LoadAll(liveApp)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		class, path, pattern string
		lo, hi               int64
	}{
		{`OPNsense\Unbound\Unbound`, "advanced.cacheminttl", numericPattern, -99999999999999, 99999999999999},
		{`OPNsense\Vnstat\General`, "month_rotate", numericPattern, 1, 28},
		{`OPNsense\Wireguard\Client`, "clients.client.psk", base64Pattern, 0, 0},
	} {
		var n *Node
		for _, m := range ms {
			if m.Class == c.class {
				n = m.Find(c.path)
			}
		}
		if n == nil {
			t.Fatalf("%s %s not found", c.class, c.path)
		}
		l := n.Limits()
		if l == nil || l.Pattern != c.pattern || gap.Has(n.Gaps, gap.ValidationUnknown) {
			t.Errorf("%s: %+v %+v", c.path, l, n.Gaps)
			continue
		}
		if c.hi != 0 && (l.Minimum == nil || l.Maximum == nil || *l.Minimum != c.lo || *l.Maximum != c.hi) {
			t.Errorf("%s: limits %+v", c.path, l)
		}
	}
}

// Claim: on a real release the order of the firewall's rules can be written,
// within the limits of the model; the firewall only fills what is left out.
func TestLiveNumbered(t *testing.T) {
	if _, err := os.Stat(liveApp); err != nil {
		if os.Getenv("GOLDEN_REQUIRED") == "1" {
			t.Fatalf("%s not extracted", liveApp)
		}
		t.Skip("no fetched release in .cache")
	}
	ms, _, err := LoadAll(liveApp)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, m := range ms {
		for path, hi := range map[string]int64{"rules.rule.sequence": 999999, "servers.server.instance": 0} {
			if m.Class != `OPNsense\Firewall\Filter` && m.Class != `OPNsense\Wireguard\Server` {
				continue
			}
			n := m.Find(path)
			if n == nil {
				continue
			}
			seen++
			l := n.Limits()
			if n.ServerSet() || !n.Numbered() || gap.Has(n.Gaps, gap.ValidationUnknown) || l == nil || l.Minimum == nil || *l.Minimum != map[bool]int64{true: 1}[hi != 0] ||
				(hi != 0) != (l.Maximum != nil) || hi != 0 && *l.Maximum != hi {
				t.Errorf("%s %s: server set %v, limits %+v, gaps %v", m.Class, path, n.ServerSet(), l, n.Gaps)
			}
		}
	}
	if seen != 2 {
		t.Errorf("%d of 2 fields found", seen)
	}
}
