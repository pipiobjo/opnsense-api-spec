// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package pkgrepo

import "slices"

// TestedSeries is how many of the newest series are rebuilt and
// contract-tested (ADR 0026). OPNsense supports only its newest series;
// the previous one covers firewalls during the upgrade and the Business
// Edition, which runs on a release of the previous series. Older series
// are frozen: their last build and test results stay published,
// unchanged, and are neither rebuilt nor tested again.
const TestedSeries = 2

// FrozenSeries returns the series of all (duplicates allowed) that are
// older than the TestedSeries newest ones, in version order.
func FrozenSeries(all []string) []string {
	uniq := slices.Clone(all)
	slices.SortFunc(uniq, CompareVersions)
	uniq = slices.Compact(uniq)
	if len(uniq) <= TestedSeries {
		return nil
	}
	return uniq[:len(uniq)-TestedSeries]
}
