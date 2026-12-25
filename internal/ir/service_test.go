// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"reflect"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
)

// The switch is the field $internalServiceEnabled names, in the settings
// resource of the model; IPsec's is an endpoint of its own.
func TestServices(t *testing.T) {
	const demo, ipsec, hw = `OPNsense\Demo\Demo`, `OPNsense\IPsec\IPsec`, `OPNsense\Hwprobe\General`
	ep := func(path string, kind Kind, model, wrapper string) *Endpoint {
		e := &Endpoint{Path: path, Kind: kind, Model: model, Wrapper: wrapper}
		e.Controller = map[bool]string{true: "bans", false: "settings"}[path == "/api/demo/bans/set"]
		return e
	}
	eps := []*Endpoint{
		ep("/api/demo/bans/get", KindModelGet, demo, "demo"), ep("/api/demo/bans/set", KindModelSet, demo, "demo"),
		ep("/api/demo/settings/get", KindModelGet, demo, "demo"), ep("/api/demo/settings/set", KindModelSet, demo, "demo"),
		{Path: "/api/demo/service/reconfigure"}, {Path: "/api/demo/service/status"},
		ep("/api/ipsec/settings/get", KindModelGet, ipsec, "ipsec"), ep("/api/ipsec/settings/set", KindModelSet, ipsec, "ipsec"),
		{Path: "/api/ipsec/service/reconfigure"}, {Path: "/api/ipsec/service/status"},
		{Path: "/api/ipsec/connections/toggle"}, {Path: "/api/ipsec/connections/isEnabled"},
		{Path: "/api/hwprobe/service/reconfigure"}, {Path: "/api/hwprobe/service/status"},
	}
	addServices(eps, []*controller.Controller{
		{Module: "demo", Name: "service", ServiceClass: demo, ServiceEnabled: "general.enabled"},
		{Module: "ipsec", Name: "service", ServiceClass: ipsec, ServiceEnabled: "general.enabled"},
		{Module: "hwprobe", Name: "service", ServiceClass: hw, ServiceEnabled: "enabled"},
	})
	want := map[string]*Service{
		"/api/demo/service/reconfigure":  {Status: "/api/demo/service/status", Get: "/api/demo/settings/get", Set: "/api/demo/settings/set", Wrapper: "demo", Enabled: "general.enabled"},
		"/api/ipsec/service/reconfigure": {Status: "/api/ipsec/service/status", Switch: "/api/ipsec/connections/toggle", Switched: "/api/ipsec/connections/isEnabled"},
	}
	for _, e := range eps {
		if !reflect.DeepEqual(e.Service, want[e.Path]) {
			t.Errorf("%s: %+v, want %+v", e.Path, e.Service, want[e.Path])
		}
	}
}

// An action that can only fail activates nothing.
func TestNoActivation(t *testing.T) {
	ctl := &controller.Controller{Class: `OPNsense\Hwprobe\Api\ServiceController`, Module: "hwprobe", Name: "service", ServiceClass: `OPNsense\Hwprobe\General`,
		Actions: []*controller.Action{{Name: "reconfigure"}}}
	set := &controller.Controller{Class: `OPNsense\Hwprobe\Api\GeneralController`, Module: "hwprobe", Name: "general", ModelClass: `OPNsense\Hwprobe\General`,
		Actions: []*controller.Action{{Name: "addX", Calls: []controller.BaseCall{{Func: "addBase", Key: "x", Path: "x", Direct: true}}}}}
	for _, e := range Build(nil, []*controller.Controller{ctl, set}, nil) {
		if e.Apply != "" {
			t.Errorf("%s is activated by %s", e.Path, e.Apply)
		}
	}
}
