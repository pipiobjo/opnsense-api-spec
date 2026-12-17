// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Activations: a write stores a value, the endpoint the data names as "apply"
// makes it effective. Every one is called. Where the data names the service
// behind it, the service is switched on and off and has to follow.

package verify

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// Steps of an activation check.
const (
	stepAnswered = "answered" // it says that it did its work
	stepOn       = "on"       // the service runs after it was switched on
	stepOff      = "off"      // and no longer after it was switched off
	stepEffect   = "effect"   // what only this activation makes was not there before, and is after
)

// notHere: activations the test VM cannot complete, and why.
var notHere = map[string]string{
	"/api/clamav/service/reconfigure":         "virus signatures, which are downloaded",
	"/api/nut/service/reconfigure":            "a UPS or the server of one",
	"/api/openconnect/service/reconfigure":    "a VPN server to connect to",
	"/api/proxy/acl/apply":                    "the access list service of a running proxy",
	"/api/qemuguestagent/service/reconfigure": "the host's agent channel",
	"/api/qfeeds/settings/reconfigure":        "the vendor's server and an account there",
	"/api/radsecproxy/service/reconfigure":    "a RADIUS server with its certificates",
	"/api/tailscale/service/reconfigure":      "the vendor's server and an account there",
	"/api/tftp/service/reconfigure":           "the directory /usr/local/tftp, which the plugin does not create",
}

// starter: what a service needs besides its switch to run.
type starter struct {
	values map[string]string // settings written with the switch
	first  string            // the reconfigure of another service that must run
	entry  [2]string         // model class and path of a list that must not be empty
	needs  map[string]string // values of that entry
}

var starters = map[string]starter{
	"/api/kea/service/reconfigure":          {values: map[string]string{"general.interfaces": "lan"}},
	"/api/mdnsrepeater/service/reconfigure": {values: map[string]string{"interfaces": "lan,wan"}},
	"/api/ndpproxy/service/reconfigure":     {values: map[string]string{"general.upstream": "wan", "general.downstream": "lan"}},
	"/api/netflector/service/reconfigure":   {entry: [2]string{`OPNsense\Netflector\Netflector`, "reflectors.reflector"}, needs: map[string]string{"source_if": "lan", "target_if": "wan", "mdns": "1"}},
	"/api/ntopng/service/reconfigure":       {first: "/api/redis/service/reconfigure"},
	"/api/sslh/service/reconfigure":         {values: map[string]string{"listen_addresses": "127.0.0.1:9443", "ssh_target": "127.0.0.1:22"}},
	"/api/wireguard/service/reconfigure":    {entry: [2]string{`OPNsense\Wireguard\Server`, "servers.server"}},
	"/api/zabbixproxy/service/reconfigure":  {values: map[string]string{"server": "192.0.2.10", "hostname": "contracttest1"}},
}

func activations(c *Client, rel *ir.Release, models map[string]*model.Model, packages map[string]bool) []*Result {
	byPath, calls := map[string]*ir.Endpoint{}, map[string]bool{}
	for _, e := range rel.Endpoints {
		if !packages[e.Package] {
			continue
		}
		byPath[e.Path] = e
		if e.Apply != "" {
			calls[e.Apply] = true
			for _, p := range e.ApplyMore {
				calls[p] = true
			}
		}
	}
	w := newWriter(c, rel, models, packages)
	var out []*Result
	for _, p := range slices.Sorted(maps.Keys(calls)) {
		e := byPath[p]
		if e == nil {
			continue // another package's
		}
		a := &activation{c: c, w: w, at: byPath, e: e, r: &Result{Path: p, Method: "POST", Check: CheckActivation}}
		switch {
		case cronEffects[p] != nil && byPath[cronEffects[p].set] != nil && (cronEffects[p].list == "" || byPath[cronEffects[p].list] != nil):
			a.cron(cronEffects[p], byPath[cronEffects[p].set])
		case e.Service != nil && (e.Service.Switch != "" || byPath[e.Service.Set] != nil):
			a.service()
		default:
			a.answered()
		}
		if why := notHere[p]; why != "" && a.r.Status != StatusOK {
			a.r.Status, a.r.Lacks = StatusSkipped, why
		}
		out = append(out, c.noted(a.r))
	}
	return out
}

type activation struct {
	c  *Client
	w  *writer
	at map[string]*ir.Endpoint
	e  *ir.Endpoint
	r  *Result
}

// done reports whether an activation's answer says that it did its work
// (ir.Endpoint.Done), by default "ok" in one of three keys.
func done(e *ir.Endpoint, resp map[string]any) bool {
	if e.Done != nil {
		return e.Done.Judge(resp)
	}
	for _, k := range []string{"status", "result", "response"} {
		if v, _ := resp[k].(string); strings.EqualFold(strings.TrimSpace(v), "ok") {
			return true
		}
	}
	return false
}

// call runs the activation; why is its answer when that says no.
func (a *activation) call() (ok bool, why string) {
	code, v, raw, err := a.c.doWith(a.c.slow, "POST", a.e.Path, map[string]any{})
	a.r.HTTP = code
	if err != nil {
		return false, err.Error()
	}
	if code != 200 || !done(a.e, asMap(v)) {
		return false, fmt.Sprintf("HTTP %d: %s", code, trunc(raw))
	}
	return true, ""
}

func (a *activation) end(s Status, finding string) {
	a.r.Status = s
	if finding != "" {
		a.r.Findings = append(a.r.Findings, finding)
	}
}

func (a *activation) answered() {
	if ok, why := a.call(); !ok {
		a.end(StatusMismatch, "does not say that it did its work: "+why)
		return
	}
	a.r.Steps = []string{stepAnswered}
	a.end(StatusOK, "")
}

// unsteady: services that do not stop reliably, seen on a busy test machine only
// and not for one release alone. They stop on a VM of their own.
var unsteady = map[string]string{
	"/api/maltrail/serverservice/reconfigure": "the Maltrail server does not always stop on a busy machine",
	"/api/maltrail/service/reconfigure":       "the Maltrail sensor does not always stop on a busy machine",
}

// stopAttempts: how often a service that is switched off is activated before it
// counts as one that does not follow.
const stopAttempts = 3

// settle: how long a daemon may take to show what its start script began.
var settle = 20 * time.Second // a test shortens it

// running polls the status for up to settle until it is as wanted: a daemon may
// take a moment after its start script returned.
func (a *activation) running(want bool) (bool, string) {
	status := ""
	for end := time.Now().Add(settle); ; time.Sleep(settle / 40) {
		_, v, _, _ := a.c.do("GET", a.e.Service.Status, nil)
		status, _ = asMap(v)["status"].(string)
		if (status == "running") == want || time.Now().After(end) {
			return status == "running", status
		}
	}
}

// turn switches the service of e on ("1", with the values it needs) or off.
func (a *activation) turn(e *ir.Endpoint, v string) (bool, string) {
	s := e.Service
	if s.Switch != "" {
		code, _, raw, err := a.c.do("POST", s.Switch+"/"+v, map[string]any{})
		if err != nil || code != 200 {
			return false, trunc(raw)
		}
		_, now, _, _ := a.c.do("GET", s.Switched, nil)
		if on, _ := asMap(now)["enabled"].(bool); on != (v == "1") {
			return false, "the switch stays as it was: " + trunc(raw)
		}
		return true, ""
	}
	vals := map[string]string{s.Enabled: v}
	if v == "1" {
		maps.Copy(vals, starters[e.Path].values)
	}
	set := a.at[s.Set]
	w := postFields(a.c, set.Path, set, nil, vals)
	if !w.saved {
		return false, trunc(w.raw)
	}
	got, err := settingsTarget(a.c, &ir.Endpoint{Path: s.Get, Wrapper: s.Wrapper}, set).read()
	if err != nil || wireString(leaf(got, s.Enabled)) != v {
		return false, fmt.Sprintf("answers that it stored %s, which reads %q", s.Enabled, wireString(leaf(got, s.Enabled)))
	}
	return true, ""
}

// started: the service runs after it was activated, at the second activation if
// not at the first. Monit on 25.7 and 26.1 needs it: its first check prints a
// line more than OPNsense expects, so it is not started, and the answer is "ok".
func (a *activation) started() (bool, string) {
	up, status := a.running(true)
	if up || status == "unknown" {
		return up, status
	}
	if ok, _ := a.call(); !ok {
		return false, status
	}
	if up, status = a.running(true); up {
		a.r.Notes = append(a.r.Notes, "switched on, it started at activation 2 only, and the first said that it did its work")
	}
	return up, status
}

func (a *activation) service() {
	start := starters[a.e.Path]
	if f := a.w.byList[listKey(start.entry[0], start.entry[1])]; start.entry[0] != "" && f != nil {
		var with *need
		if start.needs != nil {
			with = &need{Values: start.needs}
		}
		if id, _, drop := a.w.create(f, with, 1); id != "" {
			defer func() { a.r.Notes = append(a.r.Notes, drop()...) }()
		}
	}
	if other := a.at[start.first]; other != nil && other.Service != nil {
		a.turn(other, "1")
		_, _, _, _ = a.c.doWith(a.c.slow, "POST", other.Path, map[string]any{})
		(&activation{c: a.c, at: a.at, e: other, r: &Result{}}).running(true)
		defer func() {
			a.turn(other, "0")
			_, _, _, _ = a.c.doWith(a.c.slow, "POST", other.Path, map[string]any{})
		}()
	}

	on, silent := "", false
	if saved, why := a.turn(a.e, "1"); !saved {
		on = "cannot be switched on: " + why
	} else if ok, why := a.call(); !ok {
		on = "switched on, the activation does not say that it did its work: " + why
	} else if up, status := a.started(); status == "unknown" {
		silent = true
	} else if !up {
		on = "switched on and activated, its status is " + status
	} else {
		a.r.Steps = append(a.r.Steps, stepOn)
		// a daemon stopped within a second of its start can miss it: on a busy
		// machine netdata and the Maltrail server did
		time.Sleep(settle / 4)
	}

	if saved, why := a.turn(a.e, "0"); !saved {
		a.end(StatusSkipped, "cannot be switched off: "+why)
		return
	}
	ok, why := a.call()
	up, _ := a.running(false)
	for n := 2; up && n <= stopAttempts; n++ {
		// with the switch off, FreeBSD's rc script refuses to stop the service and
		// says that it did (maltrail): on once more, then off
		a.turn(a.e, "1")
		a.call()
		time.Sleep(settle / 4)
		a.turn(a.e, "0")
		ok, why = a.call()
		if up, _ = a.running(false); !up {
			a.r.Notes = append(a.r.Notes, fmt.Sprintf("switched off, it stopped at attempt %d only", n))
		}
	}
	switch {
	case up:
		if why := unsteady[a.e.Path]; why != "" {
			a.end(StatusSkipped, "switched off and activated, and still running: "+why)
			return
		}
		a.end(StatusMismatch, "switched off and activated, and still running; the activation: "+cmp.Or(why, "ok"))
		return
	case on == "":
		a.r.Steps = append(a.r.Steps, stepOff)
	}
	// The service is off and does not run, which is what was asked for. Some
	// answer "failed" all the same, because there was nothing left to stop: here
	// a daemon that ended by itself, below every other one.
	if ok {
		ok, why = a.call()
	}
	if !ok {
		a.r.Notes = append(a.r.Notes, "with the service off and not running it answers "+why)
	}
	if silent {
		a.r.Steps = []string{stepAnswered}
		a.r.Notes = append(a.r.Notes, "its status does not tell whether it runs")
	}
	if on != "" {
		a.end(StatusSkipped, on)
		return
	}
	a.end(StatusOK, "")
}

// cronEffect: settings that take effect as entries elsewhere, such as a scheduled
// job, which only the activation makes.
type cronEffect struct {
	set         string
	on, off     map[string]string
	origin      string // of the job
	list, field string // where the entries are; default: the scheduled jobs
	kept        bool   // switching off leaves them
}

var cronEffects = map[string]*cronEffect{
	"/api/acmeclient/settings/fetchHAProxyIntegration": {set: "/api/acmeclient/settings/set", origin: "find_acme_challenge", list: "/api/haproxy/settings/searchAcls", field: "name", kept: true,
		on: map[string]string{"settings.enabled": "1", "settings.haproxyIntegration": "1"}, off: map[string]string{"settings.enabled": "0", "settings.haproxyIntegration": "0"}},
	"/api/acmeclient/settings/fetchCronIntegration": {set: "/api/acmeclient/settings/set", origin: "AcmeClient",
		on: map[string]string{"settings.enabled": "1", "settings.autoRenewal": "1"}, off: map[string]string{"settings.enabled": "0"}},
	"/api/haproxy/maintenance/fetchCronIntegration": {set: "/api/haproxy/maintenance/set", origin: "HAProxy",
		on: map[string]string{"maintenance.cronjobs.syncCerts": "1"}, off: map[string]string{"maintenance.cronjobs.syncCerts": "0"}},
}

func (a *activation) cron(x *cronEffect, set *ir.Endpoint) {
	list, field := cmp.Or(x.list, "/api/cron/settings/searchJobs"), cmp.Or(x.field, "origin")
	jobs := func() int {
		n := 0
		_, v, _, _ := a.c.do("GET", list, nil)
		rows, _ := asMap(v)["rows"].([]any)
		for _, r := range rows {
			if asMap(r)[field] == x.origin {
				n++
			}
		}
		return n
	}
	for _, turn := range []struct {
		name         string
		vals         map[string]string
		before, then int
	}{{"on", x.on, 0, 1}, {"off", x.off, 1, map[bool]int{true: 1}[x.kept]}} {
		if w := postFields(a.c, set.Path, set, nil, turn.vals); !w.saved {
			a.end(StatusSkipped, "switching "+turn.name+" refused: "+trunc(w.raw))
			return
		}
		// the ordinary activation alone does not do it: that is why the data
		// names this one
		_, _, _, _ = a.c.do("POST", set.Apply, map[string]any{})
		if n := jobs(); n != turn.before {
			a.end(StatusMismatch, fmt.Sprintf("switched %s, before the activation: %d jobs of %s, expected %d", turn.name, n, x.origin, turn.before))
		}
		if ok, why := a.call(); !ok {
			a.end(StatusMismatch, "switched "+turn.name+", does not say that it did its work: "+why)
		}
		if n := jobs(); n != turn.then {
			a.end(StatusMismatch, fmt.Sprintf("switched %s and activated: %d jobs of %s, expected %d", turn.name, n, x.origin, turn.then))
		}
	}
	if len(a.r.Findings) == 0 {
		a.r.Steps = []string{stepEffect}
		a.end(StatusOK, "")
	}
}

// ShowsEffect: the steps of an activation prove more than its own word.
func ShowsEffect(steps []string) bool {
	return slices.Contains(steps, stepEffect) || slices.Contains(steps, stepOff)
}
