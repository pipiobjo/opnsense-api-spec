// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// serviceInstance is a firewall with one service and one scheduled job.
type serviceInstance struct {
	enabled, running, job, want bool

	inert    bool // the settings answer "saved" and keep the switch
	dead     bool // the service never starts
	deaf     bool // it never stops
	late     bool // it stops at the second activation only
	slow     bool // it starts at the second activation only
	mute     bool // its status is unknown
	failIdle bool // "failed" with nothing left to stop
	refuses  bool // every activation answers "failed"
	eager    bool // the ordinary activation makes the job
	lazy     bool // nothing makes the job
	stops    int
	starts   int
}

func (f *serviceInstance) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(v map[string]any) { _ = json.NewEncoder(w).Encode(v) }
	num := map[bool]string{true: "1", false: "0"}
	var in struct {
		D struct{ Enabled, Renew string }
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	switch r.URL.Path {
	case "/api/demo/settings/get":
		reply(map[string]any{"d": map[string]any{"enabled": num[f.enabled], "renew": num[f.want]}})
	case "/api/demo/settings/set":
		if in.D.Renew != "" {
			f.want = in.D.Renew == "1"
		}
		if in.D.Enabled != "" && !f.inert {
			f.enabled = in.D.Enabled == "1"
		}
		reply(map[string]any{"result": "saved"})
	case "/api/demo/service/toggle/1", "/api/demo/service/toggle/0":
		f.enabled = strings.HasSuffix(r.URL.Path, "1")
		reply(map[string]any{"status": "ok"})
	case "/api/demo/service/isEnabled":
		reply(map[string]any{"enabled": f.enabled})
	case "/api/demo/service/reconfigure":
		idle := !f.enabled && !f.running
		switch {
		case f.enabled:
			f.starts++
			f.running = !f.dead && (!f.slow || f.starts > 1)
		case f.running && !f.deaf:
			if f.stops++; !f.late || f.stops > 1 {
				f.running = false
			}
		}
		if f.eager {
			f.job = f.want
		}
		if f.refuses || idle && f.failIdle {
			reply(map[string]any{"status": "failed"})
			return
		}
		reply(map[string]any{"status": "ok"})
	case "/api/demo/service/status":
		s := map[bool]string{true: "running", false: "stopped"}[f.running]
		if f.mute {
			s = "unknown"
		}
		reply(map[string]any{"status": s})
	case "/api/demo/settings/cron":
		ans := "no change"
		if f.job != f.want && !f.lazy {
			f.job, ans = f.want, "new"
		}
		reply(map[string]any{"result": ans})
	case "/api/cron/settings/searchJobs":
		rows := []any{map[string]any{"origin": "other"}}
		if f.job {
			rows = append(rows, map[string]any{"origin": "Demo"})
		}
		reply(map[string]any{"rows": rows})
	}
}

func TestActivation(t *testing.T) {
	settle = 20 * time.Millisecond
	defer func() { settle = 10 * time.Second }()
	const act, cron = "/api/demo/service/reconfigure", "/api/demo/settings/cron"
	cronEffects[cron] = &cronEffect{set: "/api/demo/settings/set", origin: "Demo", on: map[string]string{"renew": "1"}, off: map[string]string{"renew": "0"}}
	defer delete(cronEffects, cron)
	field := &ir.Service{Status: "/api/demo/service/status", Get: "/api/demo/settings/get", Set: "/api/demo/settings/set", Wrapper: "d", Enabled: "enabled"}
	toggle := &ir.Service{Status: field.Status, Switch: "/api/demo/service/toggle", Switched: "/api/demo/service/isEnabled"}

	for name, c := range map[string]struct {
		f       serviceInstance
		service *ir.Service
		path    string
		status  Status
		steps   string
		says    string // in the findings or notes
	}{
		"follows its switch":         {serviceInstance{}, field, act, StatusOK, "on off", ""},
		"follows its own toggle":     {serviceInstance{inert: true}, toggle, act, StatusOK, "on off", ""},
		"the settings store nothing": {serviceInstance{inert: true}, field, act, StatusSkipped, "", "answers that it stored"},
		"does not start":             {serviceInstance{dead: true}, field, act, StatusSkipped, "", "its status is stopped"},
		"does not stop":              {serviceInstance{deaf: true}, field, act, StatusMismatch, "on", "still running"},
		"starts a second time":       {serviceInstance{slow: true}, field, act, StatusOK, "on off", "started at activation 2 only"},
		"stops a second time":        {serviceInstance{late: true}, field, act, StatusOK, "on off", "activation 2 only"},
		"status says nothing":        {serviceInstance{mute: true}, field, act, StatusOK, "answered", "does not tell"},
		"failed with nothing to do":  {serviceInstance{failIdle: true}, field, act, StatusOK, "on off", "off and not running"},
		"refuses":                    {serviceInstance{refuses: true}, field, act, StatusSkipped, "", "does not say"},
		"no service, answers":        {serviceInstance{}, nil, act, StatusOK, "answered", ""},
		"no service, refuses":        {serviceInstance{refuses: true}, nil, act, StatusMismatch, "", "does not say"},
		"job":                        {serviceInstance{}, nil, cron, StatusOK, "effect", ""},
		"job without it":             {serviceInstance{eager: true}, nil, cron, StatusMismatch, "", "before the activation: 1 jobs"},
		"no job":                     {serviceInstance{lazy: true}, nil, cron, StatusMismatch, "", "0 jobs of Demo, expected 1"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(&c.f)
			defer srv.Close()
			client, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
			if err != nil {
				t.Fatal(err)
			}
			rel := &ir.Release{Endpoints: []*ir.Endpoint{
				{Path: act, Package: "p", Service: c.service},
				{Path: cron, Package: "p", Done: &ir.ApplyAnswer{Key: "result", Done: []string{"new", "no change"}}},
				{Path: "/api/demo/settings/set", Package: "p", Kind: ir.KindModelSet, Wrapper: "d", Apply: act, ApplyMore: []string{cron, "/api/other/service/x"}},
			}}
			var r *Result
			for _, x := range activations(client, rel, map[string]*model.Model{}, map[string]bool{"p": true}) {
				if x.Path == "/api/other/service/x" {
					t.Error("an action of another package was called")
				}
				if x.Path == c.path {
					r = x
				}
			}
			if r == nil {
				t.Fatal("not called")
			}
			all := strings.Join(slices.Concat(r.Findings, r.Notes), "; ")
			if r.Status != c.status || strings.Join(r.Steps, " ") != c.steps || !strings.Contains(all, c.says) || c.says == "" && all != "" {
				t.Errorf("%s %v %q, want %s %s %q", r.Status, r.Steps, all, c.status, c.steps, c.says)
			}
		})
	}
}
