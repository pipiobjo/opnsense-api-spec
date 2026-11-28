// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"fmt"
	"slices"
)

// FormEvidence is what the field probes say about one unreviewed code
// form of a field class (ADR 0018): the claims its fields' probes made,
// how many probes of each claim the firewall judged as predicted, and the
// probes that refuted it.
type FormEvidence struct {
	Tried   map[Claim]bool `json:"-"`
	Agreed  map[Claim]int  `json:"-"`
	Refuted []string       `json:"refuted,omitempty"` // "path field=value (claim)"
}

// Confirmed: no probe refuted the form, and every claim its probes made
// was judged as predicted at least once. A claim whose probes were all
// explained or rejected for other fields was not tried on the firewall;
// the form then stays unconfirmed (its limits are not published), without
// counting as refuted.
func (e *FormEvidence) Confirmed() bool {
	if e == nil || len(e.Refuted) > 0 || len(e.Tried) == 0 {
		return false
	}
	for c := range e.Tried {
		if e.Agreed[c] == 0 {
			return false
		}
	}
	return true
}

// Forms collects the evidence about unreviewed forms from the field
// probes of results into ev (created when nil) and returns it.
func Forms(ev map[string]*FormEvidence, results []*Result) map[string]*FormEvidence {
	if ev == nil {
		ev = map[string]*FormEvidence{}
	}
	for _, r := range results {
		for _, p := range r.Probes {
			for _, f := range p.Forms {
				e := ev[f]
				if e == nil {
					e = &FormEvidence{Tried: map[Claim]bool{}, Agreed: map[Claim]int{}}
					ev[f] = e
				}
				e.Tried[p.Claim] = true
				switch p.Outcome {
				case OutcomeAgreed:
					e.Agreed[p.Claim]++
				case OutcomeRefutes:
					e.Refuted = append(e.Refuted, fmt.Sprintf("%s %s=%q (%s)", r.Path, p.Field, p.Value, p.Claim))
				}
			}
		}
	}
	for _, e := range ev {
		slices.Sort(e.Refuted)
		e.Refuted = slices.Compact(e.Refuted)
	}
	return ev
}
