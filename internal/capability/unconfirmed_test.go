// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package capability

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
)

// Every setting of a tested resource is confirmed, or the data says why not.
func TestUnconfirmed(t *testing.T) {
	field := func(f Field) []*Field { f.In = All; return []*Field{&f} }
	res := &Resource{Fields: map[string][]*Field{
		"name": field(Field{}), "mode": field(Field{}), "id": field(Field{ServerSet: true}), "secret": field(Field{WriteOnly: true}), "key_type": field(Field{Volatile: true, Input: true}),
	}}
	api := &API{In: All, Operations: map[string]*Operation{"set": {}}}
	v := &ResVerify{Release: "26.7.1", Generator: ir.GeneratorVersion, confirmed: map[string]bool{"name": true}}
	v.unconfirmed("demo/settings", res, api, "h")
	want := map[string]string{"mode": reasonNone, "secret": reasonWriteOnly, "key_type": reasonNone}
	if !reflect.DeepEqual(v.Unconfirmed, want) {
		t.Errorf("%v, want %v", v.Unconfirmed, want)
	}
	res.bySeries = map[string]map[string]*ResVerify{"h": {"26.7": v}}
	if got := WithoutReason(map[string]*Doc{"p": {Resources: map[string]*Resource{"demo/settings": res}}}); !reflect.DeepEqual(got, []string{"26.7.1 demo/settings key_type", "26.7.1 demo/settings mode"}) {
		t.Errorf("without a reason: %v", got)
	}
	v = &ResVerify{}
	if v.unconfirmed("demo/settings", res, &API{In: All, NotStored: true, Operations: api.Operations}, "h"); v.Unconfirmed != nil {
		t.Errorf("a form has no settings: %v", v.Unconfirmed)
	}
	if got := reasonFor("interfaces/wireless_settings#clone", "ssid", &Field{}, nil, ""); got == reasonNone {
		t.Error("the list is not read")
	}
}

// TestReasonSeesTheData: that a value goes by another field is a reason only when
// the data says so at that field; else a consumer cannot know (ADR 0033).
func TestReasonSeesTheData(t *testing.T) {
	const gif = "interfaces/gif_settings#gif"
	field := func(in string) *Resource {
		return &Resource{Fields: map[string][]*Field{"local-addr": {{In: All, StoredIn: in}}}}
	}
	if got := reasonFor(gif, "ipaddr", &Field{}, field("if or ipaddr"), "h"); got == reasonNone {
		t.Error("the data says it, and the reason does not count")
	}
	if got := reasonFor(gif, "ipaddr", &Field{}, field(""), "h"); got != reasonNone {
		t.Errorf("the data does not say it, and the reason counts: %s", got)
	}
}

// TestUnconfirmedList: an entry names a resource, a field and a reason, and one
// about another way names the field.
func TestUnconfirmedList(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range unconfirmedReasons {
		if e.Resource == "" || e.Field == "" || e.Reason == "" || seen[e.Resource+" "+e.Field] {
			t.Errorf("%+v: incomplete, or twice", e)
		}
		if strings.Contains(e.Reason, "shown as") && e.See == "" {
			t.Errorf("%+v: shown as what? see names the field", e)
		}
		seen[e.Resource+" "+e.Field] = true
	}
}

// The overview names them by reason.
func TestUnconfirmedInOverview(t *testing.T) {
	var out []string
	p := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	writeUnconfirmed(p, map[string][]row{"p": {{id: "a/b", unconfirmed: map[string]string{"x": "no card", "w": "no card", "y": "no account"}}, {id: "c/d"}}})
	text := strings.Join(out, "\n")
	for _, want := range []string{"3 settings", "- **no card**\n  - `a/b`: w, x", "- **no account**\n  - `a/b`: y"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	out = nil
	if writeUnconfirmed(p, map[string][]row{"p": {{id: "c/d"}}}); out != nil {
		t.Errorf("nothing to name: %q", out)
	}
}
