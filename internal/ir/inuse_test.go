// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"reflect"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
)

// TestInUse: a delete through delBase refuses while its controller's
// delBase does or its own code checks first; the lists its own code handles get the controller's model
// where the code names none; a delete that does neither says nothing.
func TestInUse(t *testing.T) {
	c := &controller.Controller{ModelClass: `OPNsense\Unbound\Unbound`, DelRefuses: true}
	a := &controller.Action{Referrers: []controller.Referrer{
		{Items: "aliases.alias", Field: "host", Effect: controller.ReferrerDeleted},
		{Model: `OPNsense\Wireguard\Server`, Items: "servers.server", Field: "peers", Effect: controller.ReferrerCleared},
	}}
	got := inUse(c, a)
	want := &InUse{Refused: true, Referrers: []controller.Referrer{
		{Model: `OPNsense\Unbound\Unbound`, Items: "aliases.alias", Field: "host", Effect: controller.ReferrerDeleted},
		{Model: `OPNsense\Wireguard\Server`, Items: "servers.server", Field: "peers", Effect: controller.ReferrerCleared},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
	if e := got.Handles("opnsense.unbound.unbound", "aliases.alias", "host"); e != controller.ReferrerDeleted {
		t.Errorf("handles: %q", e)
	}
	if e := got.Handles(`OPNsense\Unbound\Unbound`, "aliases.alias", "other"); e != "" {
		t.Errorf("another field: %q", e)
	}
	if u := inUse(&controller.Controller{}, &controller.Action{}); u != nil {
		t.Errorf("nothing to say: %+v", u)
	}
	// the action's own check refuses, whether or not delBase does
	if u := inUse(&controller.Controller{}, &controller.Action{RefusesInUse: true}); u == nil || !u.Refused {
		t.Errorf("own check: %+v", u)
	}
}
