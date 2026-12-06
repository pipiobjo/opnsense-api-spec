// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// a golden release: tools/ci/golden-fetch.sh extracts it before the tests
const goldenApp = "../../.cache/src/26.7.7/core+plugins"

// TestEveryClaimProbed: requirement Q8 on a whole release. Every rule the
// data publishes about a field the firewall stores (limits) gets probes
// that try it, and a field without any gap has no setting that no probe
// tries. A rule nothing tries would be a claim nobody checked.
func TestEveryClaimProbed(t *testing.T) {
	if _, err := os.Stat(goldenApp); err != nil {
		if os.Getenv("GOLDEN_REQUIRED") == "1" {
			t.Fatalf("%s not extracted (GOLDEN_REQUIRED=1; run tools/ci/golden-fetch.sh)", goldenApp)
		}
		t.Skip("no fetched release in .cache")
	}
	ms, _, err := model.LoadAll(goldenApp)
	if err != nil {
		t.Fatal(err)
	}
	var bad []string
	fields := 0
	var walk func(m *model.Model, n *model.Node, path string)
	walk = func(m *model.Model, n *model.Node, path string) {
		if n.Kind == model.KindField && !n.ServerSet() {
			fields++
			ps, unprobed := probes(path, n, []string{"", "k1", "k2"})
			claims := map[Claim]bool{}
			for _, p := range ps {
				claims[p.Claim] = true
			}
			var missing []string
			if l := n.Limits(); l != nil {
				need := map[string]bool{
					string(ClaimMask):       l.Pattern != "",
					string(ClaimMinimum):    l.Minimum != nil,
					string(ClaimMaximum):    l.Maximum != nil,
					string(ClaimCase):       l.Case != "",
					string(ClaimWrite):      l.Write != "" && (l.Write != model.WritePort || l.Format != nil && len(l.Format.Services) > 0),
					string(ClaimNotOffered): l.Offered && n.Shape == model.ShapeSelect,
				}
				for c, ok := range need {
					if ok && !claims[Claim(c)] {
						missing = append(missing, c)
					}
				}
			}
			if len(n.Gaps) == 0 && len(unprobed) > 0 {
				missing = append(missing, "settings "+strings.Join(unprobed, ","))
			}
			if len(missing) > 0 {
				slices.Sort(missing)
				bad = append(bad, m.Class+"#"+path+" ("+n.Type+"): "+strings.Join(missing, "; "))
			}
		}
		for _, c := range n.Children {
			p := c.Name
			if path != "" {
				p = path + "." + c.Name
			}
			walk(m, c, p)
		}
	}
	for _, m := range ms {
		walk(m, m.Root, "")
	}
	if fields < 3000 {
		t.Fatalf("only %d fields: the golden release is not complete", fields)
	}
	for _, b := range bad {
		t.Error("no probe tries: " + b)
	}
}
