// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package pkgrepo

import (
	"slices"
	"testing"
)

// TestFrozenSeries: every series but the two newest is frozen, in version
// order (26.10 after 26.7, not before), whatever order and repetition the
// input has.
func TestFrozenSeries(t *testing.T) {
	for _, tc := range []struct {
		in, want []string
	}{
		{nil, nil},
		{[]string{"26.1", "26.7"}, nil},
		{[]string{"26.7", "25.7", "26.1", "26.7", "25.7"}, []string{"25.7"}},
		{[]string{"26.10", "26.7", "26.1", "25.7"}, []string{"25.7", "26.1"}},
	} {
		if got := FrozenSeries(tc.in); !slices.Equal(got, tc.want) {
			t.Errorf("FrozenSeries(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
