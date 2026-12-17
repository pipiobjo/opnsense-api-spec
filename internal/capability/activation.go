// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	"slices"

	"github.com/pipiobjo/opnsense-api-spec/internal/verify"
)

// activation takes over what the contract test saw of the activations of api.
// With several, the weakest counts: the steps are those of the first that shows
// no effect, else the first's.
func (v *ResVerify) activation(api *API, byPath map[string][]*verify.Result) {
	if api.Apply == "" {
		return
	}
	var weakest *verify.Result
	for _, p := range append([]string{api.Apply}, api.ApplyMore...) {
		i := slices.IndexFunc(byPath[p], func(r *verify.Result) bool { return r.Check == verify.CheckActivation })
		if i < 0 {
			v.Activation, v.ActivationSteps = "", nil
			return // one of them was not called: nothing is known
		}
		r := byPath[p][i]
		v.Activation = verify.Worse(v.Activation, r.Status)
		if weakest == nil || verify.ShowsEffect(weakest.Steps) && !verify.ShowsEffect(r.Steps) {
			weakest = r
		}
	}
	v.ActivationSteps = weakest.Steps
}
