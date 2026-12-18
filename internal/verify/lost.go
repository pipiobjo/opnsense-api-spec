// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// What an earlier run confirmed and a later one of the same software does
// not. The firewall is the same, so the generator or the test lost it: a
// resource no longer written, a field no longer read back. Nothing else
// fails on that, because a check that does not run finds no fault.

package verify

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/pkgrepo"
)

// Loss is an endpoint whose write or activation is no longer confirmed, or (Fields) some
// fields of it.
type Loss struct {
	Path   string   `json:"path"`
	Fields []string `json:"fields,omitempty"`
}

func (l Loss) String() string {
	if len(l.Fields) == 0 {
		return l.Path + ": no longer confirmed"
	}
	return l.Path + ": no longer confirmed: " + strings.Join(l.Fields, ", ")
}

// Withdrawn is a loss that is meant: the earlier confirmation was wrong.
// It holds from its generator version until the compared report is of that
// version or later: several versions may come to main before one is published,
// and the report compared with stays the published one. So it ends by itself.
type Withdrawn struct {
	Path      string   `json:"path"`
	Fields    []string `json:"fields,omitempty"` // none: the write itself
	Generator string   `json:"generator"`
	Reason    string   `json:"reason"`
}

// LoadWithdrawn reads the list; every entry needs a path, a version and a
// reason.
func LoadWithdrawn(file string) ([]Withdrawn, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var out []Withdrawn
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for i, w := range out {
		if w.Path == "" || w.Generator == "" || w.Reason == "" {
			return nil, fmt.Errorf("%s: entry %d needs path, generator and reason", file, i+1)
		}
	}
	return out, nil
}

// confirmedByPath: the paths with a passed write cycle or activation, and the fields each
// path confirmed.
func confirmedByPath(r *Report) (written map[string]bool, fields map[string]map[string]bool) {
	written, fields = map[string]bool{}, map[string]map[string]bool{}
	for _, res := range r.Results {
		var fs []string
		switch res.Check {
		case CheckWriteCycle:
			if res.Status == StatusOK {
				written[res.Path] = true
			}
			fs = WrittenFields(res)
		case CheckFieldProbe:
			fs = ConfirmedFields(res.Probes)
		case CheckActivation:
			// a service known not to stop always (unsteady) cannot be lost
			if res.Status == StatusOK && unsteady[res.Path] == "" {
				written[res.Path] = true
			}
		}
		for _, f := range fs {
			if fields[res.Path] == nil {
				fields[res.Path] = map[string]bool{}
			}
			fields[res.Path][f] = true
		}
	}
	return written, fields
}

// Lost compares two reports. comparable is false when they are not about the
// same software, or the later one tested fewer packages: then nothing can be
// said.
func Lost(before, after *Report, withdrawn []Withdrawn) (lost []Loss, comparable bool) {
	if before.Composition == "" || before.Composition != after.Composition ||
		slices.ContainsFunc(before.Packages, func(p string) bool { return !slices.Contains(after.Packages, p) }) {
		return nil, false
	}
	meant := func(path, field string) bool {
		return slices.ContainsFunc(withdrawn, func(w Withdrawn) bool {
			return w.Path == path && pkgrepo.CompareVersions(before.Generator, w.Generator) < 0 &&
				pkgrepo.CompareVersions(w.Generator, after.Generator) <= 0 && (field == "" && len(w.Fields) == 0 || slices.Contains(w.Fields, field))
		})
	}
	wasWritten, hadFields := confirmedByPath(before)
	isWritten, hasFields := confirmedByPath(after)
	for _, p := range slices.Sorted(maps.Keys(wasWritten)) {
		if !isWritten[p] && !meant(p, "") {
			lost = append(lost, Loss{Path: p})
		}
	}
	for _, p := range slices.Sorted(maps.Keys(hadFields)) {
		var gone []string
		for _, f := range slices.Sorted(maps.Keys(hadFields[p])) {
			if !hasFields[p][f] && !meant(p, f) {
				gone = append(gone, f)
			}
		}
		if len(gone) > 0 {
			lost = append(lost, Loss{Path: p, Fields: gone})
		}
	}
	return lost, true
}
