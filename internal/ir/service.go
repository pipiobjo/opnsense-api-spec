// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package ir

import (
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
)

// Service is what the reconfigure of a service controller starts and stops.
type Service struct {
	// Status answers with "running", "stopped", "disabled" or "unknown".
	Status string `json:"status"`
	// Get and Set read and write the settings that hold the switch, Enabled
	// is its field below Wrapper. Absent where no settings resource has it.
	Get     string `json:"get,omitempty"`
	Set     string `json:"set,omitempty"`
	Wrapper string `json:"wrapper,omitempty"`
	Enabled string `json:"enabled,omitempty"`
	// Switch and Switched: where no settings field switches the service.
	// Switch takes /1 or /0 behind its path, Switched answers {"enabled": bool}.
	Switch   string `json:"switch,omitempty"`
	Switched string `json:"switched,omitempty"`
}

// switches: services whose switch no settings resource writes. IPsec keeps it in
// the legacy configuration; its settings show the field, answer "saved" and
// store nothing.
var switches = map[string][2]string{
	"/api/ipsec/service/reconfigure": {"/api/ipsec/connections/toggle", "/api/ipsec/connections/isEnabled"},
}

// noActivation: reconfigure actions that can only fail. os-hw-probe names a
// configuration template it does not bring, so the base class stops with HTTP
// 500; the plugin has no service, and its page does not call the action.
var noActivation = map[string]bool{"/api/hwprobe/service/reconfigure": true}

// addServices describes the service behind every reconfigure whose controller
// names its model and the switch ($internalServiceClass, $internalServiceEnabled).
func addServices(eps []*Endpoint, ctls []*controller.Controller) {
	byPath := map[string]*Endpoint{}
	for _, e := range eps {
		byPath[e.Path] = e
	}
	for _, c := range ctls {
		base := "/api/" + c.Module + "/" + c.Name + "/"
		act, st := byPath[base+"reconfigure"], byPath[base+"status"]
		if c.ServiceClass == "" || act == nil || st == nil || noActivation[act.Path] {
			continue
		}
		act.Service = &Service{Status: st.Path}
		if sw, ok := switches[act.Path]; ok && byPath[sw[0]] != nil && byPath[sw[1]] != nil {
			act.Service.Switch, act.Service.Switched = sw[0], sw[1]
			continue
		}
		if c.ServiceEnabled == "" {
			continue
		}
		section, _, _ := strings.Cut(c.ServiceEnabled, ".")
		var sets []*Endpoint
		for _, e := range eps {
			if e.Kind == KindModelSet && strings.EqualFold(e.Model, c.ServiceClass) && e.Wrapper != "" &&
				(e.Section == "" || e.Section == section) && !slices.Contains(e.Computed, c.ServiceEnabled) {
				sets = append(sets, e)
			}
		}
		// several settings resources of one model (nginx: bans, settings)
		rank := func(e *Endpoint) int {
			return len(e.Path) - 1000*slices.Index([]string{"general", "settings"}, e.Controller)
		}
		slices.SortStableFunc(sets, func(a, b *Endpoint) int { return rank(a) - rank(b) })
		for _, e := range sets {
			g := byPath[strings.TrimSuffix(e.Path, "/set")+"/get"]
			if g == nil || g.Kind != KindModelGet || g.Wrapper != e.Wrapper || g.Section != "" && g.Section != section {
				continue
			}
			act.Service.Get, act.Service.Set, act.Service.Wrapper, act.Service.Enabled = g.Path, e.Path, e.Wrapper, c.ServiceEnabled
			break
		}
	}
}
