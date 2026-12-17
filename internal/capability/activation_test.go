// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	"slices"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/verify"
)

// The weakest of several activations counts, and one that was not called
// leaves the resource without a result.
func TestActivationOfResource(t *testing.T) {
	res := func(s verify.Status, steps ...string) []*verify.Result {
		return []*verify.Result{{Check: verify.CheckReachable, Status: verify.StatusError}, {Check: verify.CheckActivation, Status: s, Steps: steps}}
	}
	byPath := map[string][]*verify.Result{
		"/on":   res(verify.StatusOK, "on", "off"),
		"/says": res(verify.StatusOK, "answered"),
		"/no":   res(verify.StatusSkipped),
	}
	for name, c := range map[string]struct {
		api    API
		status verify.Status
		steps  []string
		shown  activation
	}{
		"service":          {API{In: All, Apply: "/on"}, verify.StatusOK, []string{"on", "off"}, activationShown},
		"service and word": {API{In: All, Apply: "/on", ApplyMore: []string{"/says"}}, verify.StatusOK, []string{"answered"}, activationAnswered},
		"one skipped":      {API{In: All, Apply: "/on", ApplyMore: []string{"/no"}}, verify.StatusSkipped, nil, activationOpen},
		"one not called":   {API{In: All, Apply: "/on", ApplyMore: []string{"/other"}}, "", nil, activationOpen},
		"none":             {API{In: All}, "", nil, activationNone},
	} {
		v := &ResVerify{}
		v.activation(&c.api, byPath)
		if v.Activation != c.status || !slices.Equal(v.ActivationSteps, c.steps) {
			t.Errorf("%s: %s %v, want %s %v", name, v.Activation, v.ActivationSteps, c.status, c.steps)
		}
		if got := activationOf(&Resource{API: []*API{&c.api}}, v, "h"); got != c.shown {
			t.Errorf("%s: overview level %d, want %d", name, got, c.shown)
		}
	}
}
