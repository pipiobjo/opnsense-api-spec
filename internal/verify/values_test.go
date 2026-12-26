// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package verify

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

func TestCandidates(t *testing.T) {
	sel := map[string]any{
		"":    map[string]any{"value": "none", "selected": float64(1)},
		"opt": map[string]any{"value": "OPT", "selected": float64(0)},
		"lan": map[string]any{"value": "LAN", "selected": float64(0)},
	}
	tests := []struct {
		name string
		n    *model.Node
		tmpl any
		want []string
	}{
		{"options offered by the instance", &model.Node{Type: "InterfaceField", BaseType: "BaseListField"}, sel, []string{"lan", "opt"}},
		{"list without offered options uses static options", &model.Node{Type: "OptionField", BaseType: "BaseListField", Options: []model.Option{{Value: ""}, {Value: "a"}}}, "", []string{"a"}},
		{"relation without objects has no value", &model.Node{Type: "ModelRelationField", BaseType: "BaseListField"}, "", nil},
		{"integer within bounds", &model.Node{BaseType: "IntegerField", Props: map[string]string{"MinimumValue": "5", "MaximumValue": "50"}}, "", []string{"5", "10", "50"}},
		{"network with mask required", &model.Node{Type: "NetworkField", BaseType: "BaseSetField", Props: map[string]string{"NetMaskRequired": "Y", "AddressFamily": "ipv4"}}, "", []string{"192.0.2.0/24"}},
		{"address without mask, v6", &model.Node{Type: "NetworkField", BaseType: "BaseSetField", Props: map[string]string{"NetMaskAllowed": "N", "AddressFamily": "ipv6"}}, "", []string{"2001:db8::10"}},
		{"text filtered by mask", &model.Node{Type: "TextField", BaseType: "TextField", Props: map[string]string{"Mask": `/^([\-\+\~\=]){1,2}$/`}, Rules: &model.Limits{Pattern: `^([\-\+\~\=]){1,2}$`}}, "", []string{"=", "-"}},
		{"hostname without IP", &model.Node{Type: "HostnameField", BaseType: "BaseSetField", Props: map[string]string{"IpAllowed": "N"}}, "", []string{"ct1.example.com", "ct1"}},
	}
	for _, tc := range tests {
		if got := candidates(tc.n, tc.tmpl); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCandidatesUseDocumentationAddressesOnly(t *testing.T) {
	ip := regexp.MustCompile(`\b\d+\.\d+\.\d+\.\d+\b`)
	for _, typ := range []string{"TextField", "NetworkField", "HostnameField", "CSVListField"} {
		for _, c := range candidates(&model.Node{Type: typ, BaseType: "BaseSetField"}, nil) {
			for _, a := range ip.FindAllString(c, -1) {
				if !strings.HasPrefix(a, "192.0.2.") {
					t.Errorf("%s candidate %q uses %s outside 192.0.2.0/24", typ, c, a)
				}
			}
			if strings.Contains(c, ":") && strings.Count(c, ":") > 1 && !strings.HasPrefix(c, "2001:db8:") && !strings.HasPrefix(c, "02:00:") {
				t.Errorf("%s candidate %q: IPv6 outside 2001:db8::/32", typ, c)
			}
		}
	}
}

func TestFilterRules(t *testing.T) {
	if got := filterRules([]string{"a", "b"}, nil); len(got) != 2 {
		t.Error("no rules must not filter anything out")
	}
	l := &model.Limits{Pattern: `(?i)^[a-z]$`, Bytes: true, Forbidden: "b"}
	if got := filterRules([]string{"A", "b", "1"}, l); len(got) != 1 || got[0] != "A" {
		t.Errorf("pattern (case-insensitive) and forbidden characters: %q", got)
	}
}

func TestSameValue(t *testing.T) {
	if !sameValue("b,a", "a,b") || sameValue("a", "b") || !sameValue("", "") {
		t.Error("lists compare as sets, scalars exactly")
	}
	if sameValue(`[{"a":"1"},{"a":"2"},{"a":"3"},{"a":"4"}]`, `[{"a":"1"},{"a":"3"},{"a":"2"},{"a":"4"}]`) {
		t.Error("objects keep their order")
	}
}

// fakeInstance behaves like an OPNsense entry controller for one entry
// list ("host"): required fields are validated, unknown keys are ignored
// silently, and list fields are read back as select maps.
type fakeInstance struct {
	noID bool // the add answers without the uuid (gap id-not-returned)
	// pinDel: delete is refused while the entry differs from what was
	// added (cron: a job whose origin changed counts as another
	// service's)
	pinDel     bool
	added      map[string]string
	mu         sync.Mutex
	entries    map[string]map[string]string
	options    map[string]string // offered interface options; empty = none
	dropOnSet  string            // field the server silently ignores on set
	setError   bool              // every set is refused by own code, HTTP 500 with a message
	setGaps    []gap.Gap         // gaps of the set endpoint
	rejectSet  bool              // every set fails with a cross-field validation
	rejectOnly string            // a set of this field fails with a cross-field validation
	needOnSet  string            // a set without this field is refused
	setSent    []map[string]string
	needZone   bool            // hosts must refer to an existing zone
	lockable   bool            // entries have lock=1 by default and refuse deletion while locked
	zoneLocks  map[string]bool // zones locked when added (zoneLock): their delete refuses until set lock=0
	zoneLock   bool
	// zoneSlow: a new zone is offered only this long after it was made, as
	// a configd action that keeps its answer; the host's relation says Cache 1
	zoneSlow time.Duration
	// zone2: hosts have a second zone field that takes only the zone of
	// zone (as a bridge's stp only its members); the data says kept for it
	zone2 bool
	// zoneKeeps: deleting a zone answers HTTP 200 without deleting it
	zoneKeeps bool
	// zoneOnce: a zone can be named by one host only
	zoneOnce bool
	// zoneReuse: a new zone gets the lowest key free, one a deleted zone had
	// (as OPNsense names interface assignments)
	zoneReuse bool
	// ifaceAssign: iface names interface assignments and defaults to "lan"
	// (a captive portal zone's interfaces); ifacesStored: every iface an
	// add or set stored
	// checksAll: a set checks every field of the entry, not only those it
	// changes (an interface assignment: a deleted gateway it still names
	// refuses any change)
	checksAll    bool
	ifaceAssign  bool
	ifacesStored []string
	// hostStaged: hosts are kept elsewhere until applied (a model in memory,
	// as interface assignments): a zone a host names refuses its delete only
	// once the host is applied (/api/x/settings/reconfigure)
	hostStaged   bool
	delPending   bool // a host deleted and not applied since
	appliedHosts map[string]bool
	zoneMade     map[string]time.Time
	zones        map[string]string // uuid -> name
	// zoneDel: what deleting a zone a host names does: "" deletes the zone
	// and leaves the host naming it; refused, deleted (the host too), cleared
	// (the host no longer names it), on-apply (the zones' reconfigure deletes
	// the host; applied counts the applies). inUse: what the data says of it
	zoneDel  string
	inUse    *ir.InUse
	zoneGaps []gap.Gap // the gaps the data gives the zone's delete
	applied  int
	dropped  []string // zones deleted, whose hosts the apply deletes
	// byRefid: a host may name a zone, by its refid only, as a certificate
	// field names a certificate (the field is optional then)
	byRefid bool
	// zoneKey: the key the host's relation names a zone by (model.Relation.Key)
	zoneKey string
	// zoneOnOpt1: a host may name a zone only on interface opt1 (a rule over
	// several fields: iface carries model-validation, unless ruleUnsaid)
	zoneOnOpt1, ruleUnsaid bool
	// refuseZone: a host naming this zone is refused for another field (the
	// zone took a name that must be unique)
	refuseZone string
	// sharedNames: a host and a zone must not have the same name (as a monit
	// service and the one it depends on, of the same list)
	sharedNames bool
	zoneN       int
	readGone    int                       // gets of a zone that is gone
	sends       map[string]string         // what the data says goes with every set
	requires    map[string][]ir.Condition // by operation (add, del)
	// a settings model with the fields enabled and ifaces: a delete needs the
	// first to be 1, an entry an interface the second names
	general               map[string]string
	needEnabled, needPick bool
	// props: the entries also have a write-only "secret" and an ordered
	// list "servers" (separator ","); the flags break what the data says
	props       bool
	leakGet     bool // get returns the secret
	searchShows bool // search returns the secret (OPNsense 26.1.8 and later)
	sortList    bool // the list is read back sorted
	// the configuration (configPath) keeps the hosts without their uuid, as
	// OPNsense keeps interface assignments; search rows leave out the zone
	configByName, searchNoZone bool
}

// orderedSelect encodes a select map with its members in this order
// (encoding/json sorts map keys).
type orderedSelect []string

func (o orderedSelect) MarshalJSON() ([]byte, error) {
	var b strings.Builder
	b.WriteString("{")
	for i, k := range o {
		if i > 0 {
			b.WriteString(",")
		}
		kj, _ := json.Marshal(k)
		fmt.Fprintf(&b, `%s:{"value":%s,"selected":1}`, kj, kj)
	}
	b.WriteString("}")
	return []byte(b.String()), nil
}

func (f *fakeInstance) template() map[string]any {
	iface := map[string]any{"": map[string]any{"value": "none", "selected": float64(1)}}
	for k, v := range f.options {
		iface[k] = map[string]any{"value": v, "selected": float64(0)}
	}
	t := map[string]any{"enabled": "1", "hostname": "", "server": "", "iface": iface, "description": ""}
	if f.props {
		t["secret"], t["servers"] = "", orderedSelect{""}
	}
	if f.lockable {
		t["lock"] = "1"
	}
	if f.needZone || f.byRefid {
		zone := map[string]any{"": map[string]any{"value": "none", "selected": float64(1)}}
		for k, v := range f.zones {
			if !f.offered(k) {
				continue
			}
			if f.byRefid {
				// offered by refid only, as a certificate field; a uuid is taken too
				k = "ref-" + k
			}
			zone[k] = map[string]any{"value": v, "selected": float64(0)}
		}
		t["zone"] = zone
		if f.zone2 {
			t["zone2"] = maps.Clone(zone)
		}
	}
	return t
}

func (f *fakeInstance) read(e map[string]string) map[string]any {
	t := f.template()
	for k, v := range e {
		if k == "iface" || k == "zone" {
			m, ok := t[k].(map[string]any)
			if !ok {
				continue // the instance has no such field
			}
			for key, o := range m {
				o.(map[string]any)["selected"] = float64(0)
				if key == v {
					o.(map[string]any)["selected"] = float64(1)
				}
			}
			continue
		}
		if k == "servers" {
			l := orderedSelect(strings.Split(v, ","))
			if f.sortList {
				slices.Sort(l)
			}
			t[k] = l
			continue
		}
		if k == "secret" && !f.leakGet {
			continue
		}
		t[k] = v
	}
	return t
}

func (f *fakeInstance) validate(e map[string]string) map[string]any {
	v := map[string]any{}
	if !regexp.MustCompile(`^[a-z0-9]{1,32}$`).MatchString(e["hostname"]) {
		v["host.hostname"] = "invalid hostname"
	}
	if !strings.HasPrefix(e["server"], "192.0.2.") || strings.Contains(e["server"], "/") {
		v["host.server"] = "need an address"
	}
	if _, ok := f.options[e["iface"]]; !ok {
		v["host.iface"] = "pick an interface"
	}
	if f.needPick && !slices.Contains(strings.Split(f.general["ifaces"], ","), e["iface"]) {
		v["host.iface"] = "Interface is not selected in the general settings."
	}
	zid := strings.TrimPrefix(e["zone"], "ref-")
	if _, ok := f.zones[zid]; f.needZone && ok && !f.offered(zid) {
		v["host.zone"] = "Option not in list."
	} else if f.needZone && !ok {
		v["host.zone"] = "A value is required."
	}
	if f.zone2 && e["zone2"] != "" && e["zone2"] != e["zone"] {
		v["host.zone2"] = "Contains non zone members."
	}
	if f.byRefid && e["zone"] != "" && (zid == e["zone"] || f.zones[zid] == "") {
		v["host.zone"] = "Option not in list."
	}
	if zs := slices.Collect(maps.Values(f.zones)); f.sharedNames && (slices.Contains(zs, e["hostname"]) || slices.Contains(zs, e["description"])) {
		v["host.hostname"] = "Name must be unique."
	}
	if f.refuseZone != "" && e["zone"] == f.refuseZone {
		v["host.hostname"] = "Name must be unique."
	}
	if f.zoneOnOpt1 && e["zone"] != "" && e["iface"] != "opt1" {
		v["host.zone"] = "A zone needs interface opt1."
	}
	return v
}

func (f *fakeInstance) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	body := func() map[string]string {
		var in map[string]map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		out := map[string]string{}
		for k, v := range in["host"] {
			if s, ok := v.(string); ok && k != "unknown" {
				out[k] = s
			}
		}
		return out
	}
	p := r.URL.Path
	zone := func() map[string]any {
		var in map[string]map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		return in["zone"]
	}
	switch {
	case p == "/api/x/service/get":
		reply(map[string]any{"general": f.general})
	case p == "/api/x/service/set":
		var in map[string]map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		maps.Copy(f.general, in["general"])
		reply(map[string]any{"result": "saved"})
	case strings.HasPrefix(p, "/api/x/settings/delHost/") && f.needEnabled && f.general["enabled"] != "1":
		reply(map[string]any{"result": "service_not_enabled"})
	case p == "/api/x/zones/getZone":
		reply(map[string]any{"zone": map[string]any{"name": ""}})
	case p == "/api/x/zones/addZone":
		z := zone()
		name, _ := z["name"].(string)
		if name == "" {
			reply(map[string]any{"result": "failed", "validations": map[string]any{"zone.name": "required"}})
			return
		}
		if f.sharedNames && slices.ContainsFunc(slices.Collect(maps.Values(f.entries)), func(e map[string]string) bool { return e["hostname"] == name || e["description"] == name }) {
			reply(map[string]any{"result": "failed", "validations": map[string]any{"zone.name": "Name must be unique."}})
			return
		}
		f.zoneN++
		id := fmt.Sprintf("z%d", f.zoneN)
		if f.zoneReuse {
			for n := 1; ; n++ {
				if _, used := f.zones[fmt.Sprintf("z%d", n)]; !used {
					id = fmt.Sprintf("z%d", n)
					break
				}
			}
		}
		f.zones[id] = name
		if f.zoneMade == nil {
			f.zoneMade = map[string]time.Time{}
		}
		f.zoneMade[id] = time.Now()
		if f.zoneLock {
			if f.zoneLocks == nil {
				f.zoneLocks = map[string]bool{}
			}
			f.zoneLocks[id] = true
		}
		reply(map[string]any{"result": "saved", "uuid": id})
	case p == "/api/x/zones/searchZone":
		var rows []any
		for id, name := range f.zones {
			rows = append(rows, map[string]any{"uuid": id, "name": name})
		}
		reply(map[string]any{"rows": rows, "total": len(rows), "rowCount": len(rows), "current": 1})
	case strings.HasPrefix(p, "/api/x/zones/getZone/"):
		if name, ok := f.zones[strings.TrimPrefix(p, "/api/x/zones/getZone/")]; ok {
			z := map[string]any{"name": name}
			if f.byRefid {
				z["refid"] = "ref-" + strings.TrimPrefix(p, "/api/x/zones/getZone/")
			}
			if f.zoneLock {
				z["lock"] = map[bool]string{true: "1", false: "0"}[f.zoneLocks[strings.TrimPrefix(p, "/api/x/zones/getZone/")]]
			}
			reply(map[string]any{"zone": z})
		} else {
			f.readGone++
			reply([]any{})
		}
	case strings.HasPrefix(p, "/api/x/zones/setZone/"):
		id := strings.TrimPrefix(p, "/api/x/zones/setZone/")
		if l, ok := zone()["lock"].(string); ok {
			f.zoneLocks[id] = l == "1"
		}
		reply(map[string]any{"result": "saved"})
	case strings.HasPrefix(p, "/api/x/zones/delZone/") && f.zoneKeeps:
		reply(map[string]any{"result": "failed"})
	case strings.HasPrefix(p, "/api/x/zones/delZone/") && f.zoneLocks[strings.TrimPrefix(p, "/api/x/zones/delZone/")]:
		w.WriteHeader(http.StatusInternalServerError)
		reply(map[string]any{"errorMessage": "Interface locked, unset lock first before removal", "errorTitle": "locked"})
	case strings.HasPrefix(p, "/api/x/zones/delZone/"):
		id := strings.TrimPrefix(p, "/api/x/zones/delZone/")
		key := id
		if f.byRefid {
			key = "ref-" + id
		}
		if _, ok := f.zones[id]; !ok {
			reply(map[string]any{"result": "not found"})
			return
		}
		for hid, e := range f.entries {
			if e["zone"] != key {
				continue
			}
			switch f.zoneDel {
			case "refused":
				if f.hostStaged && !f.appliedHosts[hid] {
					continue
				}
				w.WriteHeader(http.StatusInternalServerError)
				reply(map[string]any{"errorMessage": "x - " + hid, "errorTitle": "Item zones.zone {" + f.zones[id] + "} in use by:"})
				return
			case "deleted":
				delete(f.entries, hid)
			case "cleared":
				e["zone"] = ""
			}
		}
		if f.zoneDel == "on-apply" {
			f.dropped = append(f.dropped, key)
		}
		delete(f.zones, id)
		reply(map[string]any{"result": "deleted"})
	case p == "/api/x/settings/reconfigure":
		f.delPending = false
		f.appliedHosts = map[string]bool{}
		for id := range f.entries {
			f.appliedHosts[id] = true
		}
		reply(map[string]any{"status": "ok"})
	case p == "/api/x/zones/reconfigure":
		f.applied++
		for hid, e := range f.entries {
			if slices.Contains(f.dropped, e["zone"]) {
				delete(f.entries, hid)
			}
		}
		reply(map[string]any{"status": "ok"})
	case p == configPath:
		var b strings.Builder
		b.WriteString("<?xml version=\"1.0\"?>\n<opnsense><x><hosts>")
		for id, e := range f.entries {
			attr := fmt.Sprintf(" uuid=\"%s\"", id)
			if f.configByName {
				attr = ""
			}
			fmt.Fprintf(&b, "<host%s><hostname>%s</hostname><zone>%s</zone></host>", attr, e["hostname"], e["zone"])
		}
		b.WriteString("</hosts></x></opnsense>\n")
		w.Header().Set("Content-Type", "application/x-download")
		_, _ = w.Write([]byte(b.String()))
	case p == "/api/x/settings/searchHost":
		var rows []any
		for id, e := range f.entries {
			row := map[string]any{"uuid": id, "hostname": e["hostname"]}
			if !f.searchNoZone {
				row["zone"] = e["zone"]
			}
			if f.searchShows {
				row["secret"] = e["secret"]
			}
			rows = append(rows, row)
		}
		reply(map[string]any{"rows": rows, "total": len(rows), "rowCount": len(rows), "current": 1})
	case p == "/api/x/settings/getHost":
		reply(map[string]any{"host": f.template()})
	case p == "/api/x/settings/addHost":
		e := body()
		if f.ifaceAssign && e["iface"] == "" {
			e["iface"] = "lan"
		}
		if f.zoneOnce && slices.ContainsFunc(slices.Collect(maps.Values(f.entries)), func(o map[string]string) bool { return o["zone"] == e["zone"] }) {
			reply(map[string]any{"result": "failed", "validations": map[string]any{"host.zone": "Zone already used."}})
			return
		}
		if v := f.validate(e); len(v) > 0 {
			reply(map[string]any{"result": "failed", "validations": v})
			return
		}
		if f.lockable && e["lock"] == "" {
			e["lock"] = "1"
		}
		f.entries["u1"] = e
		f.added = maps.Clone(e)
		f.ifacesStored = append(f.ifacesStored, e["iface"])
		if f.noID {
			reply(map[string]any{"result": "saved"})
			return
		}
		reply(map[string]any{"result": "saved", "uuid": "u1"})
	case strings.HasPrefix(p, "/api/x/settings/getHost/"):
		e, ok := f.entries[strings.TrimPrefix(p, "/api/x/settings/getHost/")]
		if !ok {
			reply([]any{}) // as OPNsense answers an unknown uuid
			return
		}
		reply(map[string]any{"host": f.read(e)})
	case strings.HasPrefix(p, "/api/x/settings/setHost/") && f.setError:
		w.WriteHeader(http.StatusInternalServerError)
		reply(map[string]any{"errorMessage": "missing CA key", "errorTitle": "Certificate error"})
	case strings.HasPrefix(p, "/api/x/settings/setHost/") && f.rejectSet:
		reply(map[string]any{"result": "failed", "validations": map[string]any{"host.server": "does not match the other field"}})
	case strings.HasPrefix(p, "/api/x/settings/setHost/"):
		e := f.entries[strings.TrimPrefix(p, "/api/x/settings/setHost/")]
		in := body()
		f.setSent = append(f.setSent, in)
		if v, ok := in["iface"]; ok {
			f.ifacesStored = append(f.ifacesStored, v)
		}
		if merged := maps.Clone(e); f.zoneOnOpt1 || f.refuseZone != "" || f.zone2 || f.checksAll {
			// the rules over several fields hold for a change too
			maps.Copy(merged, in)
			v := f.validate(merged)
			for _, k := range []string{"host.zone", "host.zone2", "host.hostname"} {
				if v[k] != nil {
					reply(map[string]any{"result": "failed", "validations": map[string]any{k: v[k]}})
					return
				}
			}
		}
		_, bad := in[f.rejectOnly]
		if _, ok := in[f.needOnSet]; bad || f.needOnSet != "" && !ok {
			reply(map[string]any{"result": "failed", "validations": map[string]any{"host.server": "does not match the other field"}})
			return
		}
		for k, v := range in {
			if k != f.dropOnSet {
				e[k] = v
			}
		}
		reply(map[string]any{"result": "saved"})
	case strings.HasPrefix(p, "/api/x/settings/delHost/") && f.lockable && f.entries[strings.TrimPrefix(p, "/api/x/settings/delHost/")]["lock"] == "1":
		w.WriteHeader(500)
		reply(map[string]any{"errorMessage": "Interface locked, unset lock first before removal", "errorTitle": "locked"})
	case strings.HasPrefix(p, "/api/x/settings/delHost/") && f.pinDel && f.changed(strings.TrimPrefix(p, "/api/x/settings/delHost/")):
		w.WriteHeader(500)
		reply(map[string]any{"errorMessage": "Cannot delete this automatically registered cron job."})
	case strings.HasPrefix(p, "/api/x/settings/delHost/"):
		delete(f.entries, strings.TrimPrefix(p, "/api/x/settings/delHost/"))
		f.delPending = f.hostStaged
		reply(map[string]any{"result": "deleted"})
	default:
		http.NotFound(w, r)
	}
}

func hostCycle(t *testing.T, f *fakeInstance) *Result {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	w, hosts := hostWriter(t, srv, f)
	return w.cycle(hosts)
}

// hostWriter: a writer against the fake, and its list of hosts.
func hostWriter(t *testing.T, srv *httptest.Server, f *fakeInstance) (*writer, *family) {
	t.Helper()
	c, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	ep := func(action string, kind ir.Kind) *ir.Endpoint {
		return &ir.Endpoint{Path: "/api/x/settings/" + action, Module: "x", Controller: "settings", Kind: kind, Wrapper: "host", ModelPath: "hosts.host"}
	}
	entry := &model.Node{Kind: model.KindArray, Children: []*model.Node{
		{Name: "enabled", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField"},
		{Name: "hostname", Kind: model.KindField, Type: "HostnameField", BaseType: "BaseSetField", Props: map[string]string{"IpAllowed": "N"}},
		{Name: "server", Kind: model.KindField, Type: "NetworkField", BaseType: "BaseSetField", Required: true},
		ifaceNode(f),
		{Name: "description", Kind: model.KindField, Type: "DescriptionField", BaseType: "DescriptionField"},
		{Name: "zone", Kind: model.KindField, Type: "ModelRelationField", BaseType: "BaseListField", Shape: model.ShapeSelect,
			Relations: []model.Relation{{Source: "test.zones", Items: "zones.zone", Key: f.zoneKey, Cache: map[bool]int{true: 1}[f.zoneSlow > 0]}}}, // case as in real models
	}}
	if f.zone2 {
		entry.Children = append(entry.Children, &model.Node{Name: "zone2", Kind: model.KindField, Type: "ModelRelationField", BaseType: "BaseListField", Shape: model.ShapeSelect,
			Relations: []model.Relation{{Source: "test.zones", Items: "zones.zone"}}})
	}
	if f.props {
		entry.Children = append(entry.Children,
			&model.Node{Name: "secret", Kind: model.KindField, Type: "UpdateOnlyTextField", BaseType: "TextField", GetEmpty: true},
			&model.Node{Name: "servers", Kind: model.KindField, Type: "NetworkField", BaseType: "BaseSetField", Shape: model.ShapeSelect,
				List: &model.List{Separator: ",", Ordered: true}})
	}
	add := ep("addHost", ir.KindItemAdd)
	if f.hostStaged {
		add.Apply = "/api/x/settings/reconfigure"
	}
	if f.noID {
		add.Gaps = []gap.Gap{gap.New(gap.IDNotReturned, "test")}
	}
	set := ep("setHost", ir.KindItemSet)
	set.Gaps, set.Sends = f.setGaps, f.sends
	del := ep("delHost", ir.KindItemDel)
	if f.hostStaged {
		del.Apply = add.Apply
	}
	add.Requires, del.Requires = f.requires["add"], f.requires["del"]
	f2 := &family{get: ep("getHost", ir.KindItemGet), add: add, set: set, del: del,
		search: ep("searchHost", ir.KindItemSearch), entry: entry}
	zep := func(action string, kind ir.Kind) *ir.Endpoint {
		return &ir.Endpoint{Path: "/api/x/zones/" + action, Kind: kind, Wrapper: "zone", ModelPath: "zones.zone"}
	}
	zdel := zep("delZone", ir.KindItemDel)
	zdel.InUse = f.inUse
	zdel.Gaps = f.zoneGaps
	var zset *ir.Endpoint
	zentry := &model.Node{Kind: model.KindArray, Children: []*model.Node{{Name: "name", Kind: model.KindField, Type: "TextField", BaseType: "TextField"}}}
	if f.zoneLock {
		zset = zep("setZone", ir.KindItemSet)
		zdel.Requires = []ir.Condition{{Field: "lock", Value: "0"}}
		zentry.Children = append(zentry.Children, &model.Node{Name: "lock", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField"})
	}
	if f.zoneDel == "on-apply" {
		zdel.Apply = "/api/x/zones/reconfigure"
	}
	if f.byRefid {
		entry.Children[5].Type = "CertificateField"
	}
	if f.zoneOnOpt1 && !f.ruleUnsaid {
		entry.Children[3].Gaps = []gap.Gap{gap.New(gap.ModelValidation, "test")}
	}
	zones := &family{get: zep("getZone", ir.KindItemGet), add: zep("addZone", ir.KindItemAdd), set: zset, del: zdel, search: zep("searchZone", ir.KindItemSearch),
		entry: zentry}
	if f.lockable {
		entry.Children = append(entry.Children, &model.Node{Name: "lock", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField"})
	}
	w := &writer{c: c, byList: map[string]*family{listKey(`Test\Zones`, "zones.zone"): zones},
		settings: map[string]settingsPair{"x/service": {&ir.Endpoint{Path: "/api/x/service/get", Wrapper: "general"}, &ir.Endpoint{Path: "/api/x/service/set", Wrapper: "general"}}}}
	if f.hostStaged {
		w.models = map[string]*model.Model{"": {Mount: ":memory:", Staged: &model.Staged{}}} // the hosts' model (its endpoints name none)
	}
	return w, f2
}

func TestWriteCycleGeneratesValues(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN", "opt1": "OPT1"}}
	r := hostCycle(t, f)
	if r.Status != "ok" {
		t.Fatalf("status %s, findings %v", r.Status, r.Findings)
	}
	if want := []string{"hostname", "iface", "server"}; !reflect.DeepEqual(r.Generated, want) {
		t.Errorf("generated %v, want %v", r.Generated, want)
	}
	if want := []string{"hostname", "iface", "server"}; !reflect.DeepEqual(r.RuntimeRequired, want) {
		t.Errorf("runtime-required %v, want %v", r.RuntimeRequired, want)
	}
	if r.Sample["hostname"] != "ct1" || r.Sample["server"] != "192.0.2.10" || r.Sample["iface"] != "lan" {
		t.Errorf("sample %v", r.Sample)
	}
	if len(f.entries) != 0 {
		t.Errorf("entry not deleted: %v", f.entries)
	}
	if want := []string{"add", "read-back", "set", "read-back-set", "del"}; !reflect.DeepEqual(r.Steps, want) {
		t.Errorf("steps %v, want %v", r.Steps, want)
	}
	// hostname and iface are not marked Required in the model: a note,
	// which must not fail the check. The instance has no zone and offers none
	if len(r.Findings) != 0 || len(r.Notes) != 3 || !strings.Contains(r.Notes[0], "hostname, iface") || !strings.Contains(r.Notes[1], "zone: no entry") ||
		r.Notes[2] != "deleting an entry of zones.zone that zone names: not tested (the entry added does not keep it; added first: the entry added does not keep it)" {
		t.Errorf("findings %v, notes %v", r.Findings, r.Notes)
	}
}

// Claim (DEV-1, GEN-3 of the review of 2026-11-24): the write cycle
// writes an ordered list field with two elements out of sorted order and
// reads them back in that order, gives a write-only field a value and
// checks that get returns it empty, and records whether search shows it.
// Breaking each makes the cycle say so.
func TestWriteCycleListOrderAndWriteOnly(t *testing.T) {
	newF := func() *fakeInstance {
		return &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}, props: true}
	}
	f := newF()
	r := hostCycle(t, f)
	if r.Status != "ok" || !slices.Contains(r.Steps, "list-order") || len(r.ReturnedBySearch) != 0 {
		t.Fatalf("status %s, steps %v, findings %v, search %v", r.Status, r.Steps, r.Findings, r.ReturnedBySearch)
	}
	if slices.Contains(r.Generated, "secret") || slices.Contains(r.RuntimeRequired, "secret") {
		t.Errorf("the write-only value is ours, not a generated or required one: %v %v", r.Generated, r.RuntimeRequired)
	}
	f = newF()
	f.sortList = true
	if r := hostCycle(t, f); r.Status != "mismatch" || !strings.Contains(strings.Join(r.Findings, " "), "list order of servers") {
		t.Errorf("sorted list: status %s, findings %v", r.Status, r.Findings)
	}
	f = newF()
	f.leakGet = true
	if r := hostCycle(t, f); r.Status != "mismatch" || !strings.Contains(strings.Join(r.Findings, " "), "write-only field secret returned by get") {
		t.Errorf("get shows the secret: status %s, findings %v", r.Status, r.Findings)
	}
	f = newF()
	f.searchShows = true
	if r := hostCycle(t, f); r.Status != "ok" || !reflect.DeepEqual(r.ReturnedBySearch, []string{"secret"}) {
		t.Errorf("search shows the secret: status %s, returned by search %v", r.Status, r.ReturnedBySearch)
	}
}

func TestWriteCycleDetectsIgnoredField(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}, dropOnSet: "description"}
	r := hostCycle(t, f)
	if r.Status != "mismatch" {
		t.Fatalf("a field the server ignored must be a mismatch, got %s %v", r.Status, r.Findings)
	}
	found := false
	for _, s := range r.Findings {
		found = found || strings.HasPrefix(s, "read-back after set: description")
	}
	if !found {
		t.Errorf("findings %v", r.Findings)
	}
}

func TestWriteCycleWithoutPrerequisiteIsSkipped(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{}}
	r := hostCycle(t, f)
	if r.Status != "skipped" || !strings.Contains(strings.Join(r.Findings, " "), "no accepted value for: iface") {
		t.Errorf("status %s, findings %v", r.Status, r.Findings)
	}
	if r.Sample != nil {
		t.Error("a skipped cycle has no sample")
	}
}

func TestWriteCycleUpdateRejectedIsNotVerified(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}, rejectSet: true}
	r := hostCycle(t, f)
	if r.Status != "ok" {
		t.Fatalf("a rejected changed value is not a failure of the endpoint: %s %v", r.Status, r.Findings)
	}
	for _, s := range r.Steps {
		if s == "set" {
			t.Fatalf("update must not count as tested: steps %v", r.Steps)
		}
	}
	if !strings.Contains(strings.Join(r.Notes, " "), "update not tested") {
		t.Errorf("notes %v", r.Notes)
	}
}

func TestEntryGet(t *testing.T) {
	add := &ir.Endpoint{Path: "/api/wol/wol/addHost", Wrapper: "host"}
	wake := &ir.Endpoint{Path: "/api/wol/wol/getwake", Wrapper: "wake"}
	host := &ir.Endpoint{Path: "/api/wol/wol/getHost", Wrapper: "host", Params: []controller.Param{{Name: "uuid", Optional: true}}}
	if got := entryGet([]*ir.Endpoint{host, wake}, add); got != host {
		t.Errorf("got %v", got.Path)
	}
	if got := entryGet([]*ir.Endpoint{wake, host}, add); got != host {
		t.Errorf("order must not matter, got %v", got.Path)
	}
}

func TestWriteCycleCreatesPrerequisite(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}, needZone: true,
		inUse: zoneUse(model.EffectKept)}
	r := hostCycle(t, f)
	if r.Status != "ok" {
		t.Fatalf("status %s, findings %v", r.Status, r.Findings)
	}
	if r.Sample["zone"] != "z1" {
		t.Errorf("relation not filled with the prerequisite: %v", r.Sample)
	}
	if !strings.Contains(strings.Join(r.Notes, " "), "prerequisite entry created via /api/x/zones/addZone") {
		t.Errorf("prerequisite must be visible: %v", r.Notes)
	}
	if len(f.zones) != 0 || len(f.entries) != 0 {
		t.Errorf("left behind: zones %v, entries %v", f.zones, f.entries)
	}
}

// Claim: a prerequisite entry is named by the key the relation says, not
// by its uuid: a field naming zones by refid gets the new zone's refid.
// Before, the uuid was written and refused ("Option not in list").
func TestWriteCyclePrerequisiteByKey(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}, needZone: true,
		byRefid: true, zoneKey: "refid", inUse: zoneUse(model.EffectKept)}
	r := hostCycle(t, f)
	if r.Status != "ok" || r.Sample["zone"] != "ref-z1" {
		t.Errorf("status %s, sample %v, findings %v: the zone's refid must be written", r.Status, r.Sample, r.Findings)
	}
	if len(f.zones) != 0 || len(f.entries) != 0 {
		t.Errorf("left behind: zones %v, entries %v", f.zones, f.entries)
	}
}

// Claim: a plugin's write cycle gets its prerequisite entry from a core
// list also when the run does not test the core (one plugin group of a
// parallel run): the core is on every instance. Seen on 25.7.11: without
// it, os-ndp-proxy-go's alias field found no firewall alias to point at
// and its cycle was skipped instead of passing.
func TestWriteCyclePrerequisiteFromTheCoreWhenItIsNotTested(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}, needZone: true}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	c, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	var eps []*ir.Endpoint
	ep := func(pkg, ctl, action, model, path, wrapper string, kind ir.Kind) {
		eps = append(eps, &ir.Endpoint{Path: "/api/x/" + ctl + "/" + action, Module: "x", Controller: ctl, Action: action, Kind: kind,
			Source: ir.SourceBaseCall, Package: pkg, Model: model, ModelPath: path, Wrapper: wrapper})
	}
	for a, k := range map[string]ir.Kind{"getHost": ir.KindItemGet, "addHost": ir.KindItemAdd, "setHost": ir.KindItemSet, "delHost": ir.KindItemDel} {
		ep("os-x", "settings", a, `Test\Host`, "hosts.host", "host", k)
	}
	for a, k := range map[string]ir.Kind{"getZone": ir.KindItemGet, "addZone": ir.KindItemAdd, "delZone": ir.KindItemDel} {
		ep(ir.CorePackage, "zones", a, `Test\Zones`, "zones.zone", "zone", k)
	}
	for _, e := range eps {
		if e.Action == "delZone" {
			// as delBase without its check
			e.InUse = &ir.InUse{Fields: []ir.FieldEffect{{Model: `Test\Host`, Items: "hosts.host", Field: "zone", Effect: model.EffectKept}}}
		}
	}
	list := func(name, item string, children ...*model.Node) *model.Node {
		return &model.Node{Kind: model.KindContainer, Children: []*model.Node{{Name: name, Kind: model.KindContainer,
			Children: []*model.Node{{Name: item, Kind: model.KindArray, Children: children}}}}}
	}
	models := map[string]*model.Model{
		`Test\Host`: {Class: `Test\Host`, Root: list("hosts", "host",
			&model.Node{Name: "hostname", Kind: model.KindField, Type: "HostnameField", BaseType: "BaseSetField", Props: map[string]string{"IpAllowed": "N"}},
			&model.Node{Name: "iface", Kind: model.KindField, Type: "InterfaceField", BaseType: "BaseListField", Shape: model.ShapeSelect},
			&model.Node{Name: "server", Kind: model.KindField, Type: "NetworkField", BaseType: "BaseSetField", Required: true},
			&model.Node{Name: "zone", Kind: model.KindField, Type: "ModelRelationField", BaseType: "BaseListField", Shape: model.ShapeSelect,
				Relations: []model.Relation{{Source: "test.zones", Items: "zones.zone"}}})},
		`Test\Zones`: {Class: `Test\Zones`, Root: list("zones", "zone",
			&model.Node{Name: "name", Kind: model.KindField, Type: "TextField", BaseType: "TextField"})},
	}
	rs := slices.DeleteFunc(writeCycles(c, &ir.Release{Endpoints: eps}, models, map[string]bool{"os-x": true}),
		func(r *Result) bool { return r.Check != CheckWriteCycle })
	if len(rs) != 1 || rs[0].Path != "/api/x/settings/addHost" {
		t.Fatalf("only the plugin's list is tested: %+v", rs)
	}
	if rs[0].Status != StatusOK || rs[0].Sample["zone"] != "z1" {
		t.Errorf("status %s, sample %v, findings %v: the core's zone list must serve as prerequisite", rs[0].Status, rs[0].Sample, rs[0].Findings)
	}
}

func TestWriteCycleUnlocksBeforeDelete(t *testing.T) {
	f := &fakeInstance{entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}, lockable: true, requires: map[string][]ir.Condition{"del": {{Field: "lock", Value: "0"}}}}
	r := hostCycle(t, f)
	if r.Status != "ok" || len(f.entries) != 0 {
		t.Fatalf("status %s, left %v, findings %v", r.Status, f.entries, r.Findings)
	}
	if !strings.Contains(strings.Join(r.Notes, " "), "refused until lock = 0") {
		t.Errorf("the unlock must be visible: %v", r.Notes)
	}
}

// The four outcomes of writing a settings field back unchanged.
func TestSettingsWriteBack(t *testing.T) {
	m := &model.Model{Class: `OPNsense\X\X`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "general", Kind: model.KindContainer, Children: []*model.Node{
			{Name: "name", Kind: model.KindField, Type: "TextField", BaseType: "TextField"},
			{Name: "enabled", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField"},
		}},
	}}}
	get := &ir.Endpoint{Path: "/api/x/settings/get", Kind: ir.KindModelGet, Wrapper: "x"}
	set := &ir.Endpoint{Path: "/api/x/settings/set", Kind: ir.KindModelSet, Wrapper: "x"}
	type store = map[string]string
	// handlers: what the set endpoint does with the stored values and the
	// request; nil answer = store and say "saved"
	for _, c := range []struct {
		name    string
		handle  func(st store, sent store) map[string]any
		status  Status
		finding string
		steps   int
	}{
		{"stores", nil, "ok", "", 4},
		// the case writing the current value back could not detect
		{"saved but payload ignored", func(st, sent store) map[string]any { return map[string]any{"result": "saved"} }, "mismatch", "read-back after set: general.enabled", 0},
		{"saved but another value stored", func(st, sent store) map[string]any {
			for k := range sent {
				st[k] = "x"
			}
			return map[string]any{"result": "saved"}
		}, "mismatch", "read-back after set", 0},
		{"own field refused, next field written", func(st, sent store) map[string]any {
			if v, ok := sent["enabled"]; ok && v != st["enabled"] {
				return map[string]any{"result": "failed", "validations": map[string]any{"x.general.enabled": "no"}}
			}
			maps.Copy(st, sent)
			return nil
		}, "ok", "", 4},
		{"model invalid by default", func(st, sent store) map[string]any {
			return map[string]any{"result": "failed", "validations": map[string]any{"x.general.other": "A value is required."}}
		}, "skipped", "not valid in its default state, set rejected for: general.other", 0},
		{"restore refused", func(st, sent store) map[string]any {
			if sent["enabled"] == "1" && st["enabled"] == "0" {
				return map[string]any{"result": "failed", "validations": map[string]any{"x.general.enabled": "no"}}
			}
			maps.Copy(st, sent)
			return nil
		}, "mismatch", "original value of general.enabled was rejected", 0},
		// cloudflared: the token is required; setting it would make the
		// model valid and the restore of "" fail, so nothing is changed
		{"model valid only with a value we would set", func(st, sent store) map[string]any {
			if v, ok := sent["name"]; !ok || v == "" {
				if st["name"] == "" && v == "" {
					return map[string]any{"result": "failed", "validations": map[string]any{"x.general.name": "A value is required."}}
				}
			}
			maps.Copy(st, sent)
			return nil
		}, "skipped", "not valid in its default state, set rejected for: general.name", 0},
		{"not a configuration save", func(st, sent store) map[string]any { return map[string]any{"status": "ok"} }, "skipped", "does not save configuration", 0},
		{"stores, but answers something else", func(st, sent store) map[string]any {
			maps.Copy(st, sent)
			return map[string]any{"result": "OK"}
		}, "skipped", "set stores the values but does not answer", 0},
		{"answers a file", func(st, sent store) map[string]any { return map[string]any{"file": true} }, "skipped", "does not save configuration", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := store{"name": "", "enabled": "1"}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case get.Path:
					_ = json.NewEncoder(w).Encode(map[string]any{"x": map[string]any{"general": map[string]any{"name": st["name"], "enabled": st["enabled"]}}})
				case set.Path:
					var body map[string]map[string]store
					_ = json.NewDecoder(r.Body).Decode(&body)
					sent := body["x"]["general"]
					var ans map[string]any
					if c.handle != nil {
						ans = c.handle(st, sent)
					} else {
						maps.Copy(st, sent)
					}
					if ans == nil {
						ans = map[string]any{"result": "saved"}
					}
					if ans["file"] == true {
						w.Header().Set("Content-Type", "application/octet-stream")
						_, _ = w.Write([]byte("PK\x03\x04"))
						return
					}
					_ = json.NewEncoder(w).Encode(ans)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			cl, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
			if err != nil {
				t.Fatal(err)
			}
			cl.HTTP = srv.Client()
			r := settingsWriteBack(cl, get, set, m)
			if r.Status != c.status || (c.finding != "" && !strings.Contains(strings.Join(r.Findings, " "), c.finding)) {
				t.Errorf("status %s, findings %v", r.Status, r.Findings)
			}
			if c.steps > 0 && (len(r.Steps) != c.steps || st["enabled"] != "1" || st["name"] != "") {
				t.Errorf("steps %v, store after the check %v (want the original values back)", r.Steps, st)
			}
			// the change made, as a sample a consumer can repeat; none
			// unless it passed
			gen, _ := r.Sample["general"].(map[string]any)
			switch {
			case c.status == StatusOK && (len(gen) != 1 || gen["enabled"] == nil && gen["name"] == nil):
				t.Errorf("sample %v, want the one field changed", r.Sample)
			case c.status != StatusOK && r.Sample != nil:
				t.Errorf("sample %v of a check that did not pass", r.Sample)
			}
			if r.Check != "write-cycle" || r.Path != set.Path {
				t.Errorf("result recorded as %s on %s", r.Check, r.Path)
			}
		})
	}
}

// checkModelGet compares a settings answer with the model: a field
// missing, a field in another shape (a list returned as a plain string)
// and a key the model does not have are findings; a matching answer is ok.
func TestCheckModelGetShape(t *testing.T) {
	m := &model.Model{Class: `OPNsense\X\X`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "general", Kind: model.KindContainer, Children: []*model.Node{
			{Name: "enabled", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField", Shape: model.ShapeString},
			{Name: "iface", Kind: model.KindField, Type: "InterfaceField", BaseType: "BaseListField", Shape: model.ShapeSelect},
		}},
	}}}
	get := &ir.Endpoint{Path: "/api/x/settings/get", Kind: ir.KindModelGet, Wrapper: "x"}
	good := map[string]any{"enabled": "1", "iface": map[string]any{"lan": map[string]any{"value": "LAN", "selected": 1}}}
	for _, c := range []struct {
		name    string
		general map[string]any
		status  Status
		finding string
	}{
		{"matches", good, "ok", ""},
		{"field missing", map[string]any{"iface": good["iface"]}, "mismatch", "general.enabled: missing"},
		{"list as plain string", map[string]any{"enabled": "1", "iface": "lan"}, "mismatch", "general.iface"},
		{"unknown key", map[string]any{"enabled": "1", "iface": good["iface"], "extra": "x"}, "mismatch", "general.extra"},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"x": map[string]any{"general": c.general}})
			}))
			defer srv.Close()
			cl, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
			if err != nil {
				t.Fatal(err)
			}
			cl.HTTP = srv.Client()
			r := checkModelGet(cl, get, m)
			if r.Status != c.status || (c.finding != "" && !strings.Contains(strings.Join(r.Findings, " "), c.finding)) {
				t.Errorf("status %s, findings %v", r.Status, r.Findings)
			}
		})
	}
}

// Claim (TST-7): on an endpoint whose only mark is a Subset gap (the
// action calls the generic get and leaves sections out, as kea/dhcpv4/get
// does with subnets and reservations), a shape difference is known-gap only
// when the gap explains it: a whole entry list or container missing, a key
// added. A missing field (a rename), a type error or a missing root key is
// a mismatch. Marks that explain any difference (custom-logic) keep the
// broad tolerance, also when combined with a Subset gap.
func TestKnownGapSubsetOnlyExplainsSections(t *testing.T) {
	m := &model.Model{Class: `OPNsense\Kea\KeaDhcpv4`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "general", Kind: model.KindContainer, Children: []*model.Node{
			{Name: "enabled", Kind: model.KindField, Shape: model.ShapeString},
		}},
		{Name: "subnets", Kind: model.KindContainer, Children: []*model.Node{{Name: "subnet4", Kind: model.KindArray}}},
		{Name: "reservations", Kind: model.KindArray},
	}}}
	subset := []gap.Gap{gap.New(gap.OverrideCallsParent, "overrides getAction and calls the parent")}
	broad := []gap.Gap{gap.New(gap.CustomLogic, "custom logic")}
	for _, c := range []struct {
		name   string
		answer any
		gaps   []gap.Gap
		status Status
	}{
		{"sections left out, key added", map[string]any{"dhcpv4": map[string]any{"general": map[string]any{"enabled": "1", "this_hostname": "fw"}}}, subset, StatusKnownGap},
		// Kea on 26.x: the entry lists are resources of their own, so
		// leaving them out is no difference of the settings resource
		{"only entry lists left out", map[string]any{"dhcpv4": map[string]any{"general": map[string]any{"enabled": "1"}}}, subset, StatusOK},
		{"only entry lists left out, no mark", map[string]any{"dhcpv4": map[string]any{"general": map[string]any{"enabled": "1"}}}, nil, StatusOK},
		{"section with fields left out", map[string]any{"dhcpv4": map[string]any{"subnets": map[string]any{}}}, nil, StatusMismatch},
		{"field missing", map[string]any{"dhcpv4": map[string]any{"general": map[string]any{"enable": "1"}}}, subset, StatusMismatch},
		{"type error", map[string]any{"dhcpv4": map[string]any{"general": map[string]any{"enabled": 1}}}, subset, StatusMismatch},
		{"section with another type", map[string]any{"dhcpv4": map[string]any{"general": map[string]any{"enabled": "1"}, "reservations": "x"}}, subset, StatusMismatch},
		{"root key missing", map[string]any{"result": "x"}, subset, StatusMismatch},
		{"field missing, broad mark", map[string]any{"dhcpv4": map[string]any{"general": map[string]any{}}}, broad, StatusKnownGap},
		{"field missing, both marks", map[string]any{"dhcpv4": map[string]any{"general": map[string]any{}}}, append(append([]gap.Gap{}, subset...), broad...), StatusKnownGap},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(c.answer)
			}))
			defer srv.Close()
			cl, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
			if err != nil {
				t.Fatal(err)
			}
			cl.HTTP = srv.Client()
			e := &ir.Endpoint{Path: "/api/kea/dhcpv4/get", Kind: ir.KindModelGet, Wrapper: "dhcpv4", Gaps: c.gaps}
			r := knownGap(checkModelGet(cl, e, m), e)
			if r.Status != c.status {
				t.Errorf("status %s, want %s; findings %v", r.Status, c.status, r.Findings)
			}
		})
	}
}

// Claim: the root key the data names is checked as data. No gap explains
// an answer without it (os-freeradius client/get answered {"client": ...}
// while the data said "Client", and override-not-derived turned that into
// known-gap on 25.7.11, 26.1.11 and 26.7.9), while a gap still explains
// differences inside it. Without a derived key nothing is compared
// (skipped), and a settings write-back whose get lacks the key is a
// mismatch, not "no plain field to write back".
func TestRootKeyIsData(t *testing.T) {
	m := &model.Model{Class: `OPNsense\Freeradius\Client`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "general", Kind: model.KindContainer, Children: []*model.Node{
			{Name: "enabled", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField", Shape: model.ShapeString},
		}},
	}}}
	broad := []gap.Gap{gap.New(gap.OverrideNotDerived, "own get action")}
	serve := func(t *testing.T, answer any) *Client {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if answer == nil {
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write([]byte("PK\x03\x04"))
				return
			}
			_ = json.NewEncoder(w).Encode(answer)
		}))
		t.Cleanup(srv.Close)
		cl, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
		if err != nil {
			t.Fatal(err)
		}
		cl.HTTP = srv.Client()
		return cl
	}
	good := map[string]any{"client": map[string]any{"general": map[string]any{"enabled": "1"}}}
	for _, c := range []struct {
		name    string
		wrapper string
		answer  any
		status  Status
	}{
		{"named key missing, broad gap", "Client", good, StatusMismatch},
		{"named key, answer not JSON, broad gap", "Client", nil, StatusMismatch},
		{"named key present, content differs, broad gap", "client", map[string]any{"client": map[string]any{}}, StatusKnownGap},
		{"named key present, content matches", "client", good, StatusOK},
		{"no key derived", "", good, StatusSkipped},
		{"no key derived, answer not JSON", "", nil, StatusKnownGap},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := &ir.Endpoint{Path: "/api/freeradius/client/get", Kind: ir.KindModelGet, Wrapper: c.wrapper, Gaps: broad}
			r := knownGap(checkModelGet(serve(t, c.answer), e, m), e)
			if r.Status != c.status {
				t.Errorf("status %s, want %s; findings %v", r.Status, c.status, r.Findings)
			}
		})
	}
	for _, c := range []struct {
		name   string
		answer any
		status Status
	}{
		{"get lacks the key", good, StatusMismatch},
		{"model without fields arrives as []", map[string]any{"Client": []any{}}, StatusSkipped},
	} {
		t.Run("write-back: "+c.name, func(t *testing.T) {
			get := &ir.Endpoint{Path: "/api/freeradius/client/get", Kind: ir.KindModelGet, Wrapper: "Client"}
			set := &ir.Endpoint{Path: "/api/freeradius/client/set", Kind: ir.KindModelSet, Wrapper: "Client"}
			r := settingsWriteBack(serve(t, c.answer), get, set, m)
			if r.Status != c.status {
				t.Errorf("status %s, want %s; findings %v", r.Status, c.status, r.Findings)
			}
		})
	}
}

// Claim: a settings write that does not read back is known-gap, not ok
// and not a failure, when the data already says the writes go through own
// code (custom-save on the set endpoint, as os-stunnel's save override, or
// on the model, as the setup wizard's init); otherwise a mismatch.
func TestSettingsWriteCustomSaveIsKnownGap(t *testing.T) {
	m := &model.Model{Class: `OPNsense\X\X`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "general", Kind: model.KindContainer, Children: []*model.Node{
			{Name: "enabled", Kind: model.KindField, Type: "BooleanField", BaseType: "BooleanField"},
		}},
	}}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/x/settings/get" {
			_ = json.NewEncoder(w).Encode(map[string]any{"x": map[string]any{"general": map[string]any{"enabled": "0"}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": "saved"}) // computes enabled itself
	}))
	defer srv.Close()
	cl, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	cl.HTTP = srv.Client()
	get := &ir.Endpoint{Path: "/api/x/settings/get", Kind: ir.KindModelGet, Wrapper: "x"}
	plain := &ir.Endpoint{Path: "/api/x/settings/set", Kind: ir.KindModelSet, Wrapper: "x"}
	own := *plain
	own.Gaps = []gap.Gap{gap.New(gap.CustomSave, "overrides save")}
	if r := settingsWriteBack(cl, get, plain, m); r.Status != StatusMismatch {
		t.Errorf("without a gap: %s %v", r.Status, r.Findings)
	}
	if r := settingsWriteBack(cl, get, &own, m); r.Status != StatusKnownGap {
		t.Errorf("custom-save on set: %s %v", r.Status, r.Findings)
	}
	mg := *m
	mg.Gaps = []gap.Gap{gap.New(gap.CustomSave, "overrides init")}
	if r := settingsWriteBack(cl, get, plain, &mg); r.Status != StatusKnownGap {
		t.Errorf("custom-save on the model: %s %v", r.Status, r.Findings)
	}
}

// beats: the first plain field is required and still empty; writing its
// own empty value is refused. The model needs settings first: skipped,
// not a mismatch.
func TestSettingsWriteBackRequiredEmpty(t *testing.T) {
	m := &model.Model{Class: `OPNsense\X\X`, Root: &model.Node{Kind: model.KindContainer, Children: []*model.Node{
		{Name: "hosts", Kind: model.KindField, Type: "UrlField", BaseType: "UrlField", Required: true},
	}}}
	get := &ir.Endpoint{Path: "/api/x/settings/get", Kind: ir.KindModelGet, Wrapper: "x"}
	set := &ir.Endpoint{Path: "/api/x/settings/set", Kind: ir.KindModelSet, Wrapper: "x"}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == get.Path {
			_ = json.NewEncoder(w).Encode(map[string]any{"x": map[string]any{"hosts": ""}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": "failed", "validations": map[string]any{"x.hosts": "A value is required."}})
	}))
	defer srv.Close()
	cl, err := NewClient(srv.URL, "k", "s", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	cl.HTTP = srv.Client()
	if r := settingsWriteBack(cl, get, set, m); r.Status != StatusSkipped || !strings.Contains(r.Findings[0], "hosts (required, empty)") {
		t.Errorf("status %s, findings %q", r.Status, r.Findings)
	}
}

// Claim: an add that answers without the new uuid (gap id-not-returned,
// the hand-written adds of older controllers) still gets its cycle: the
// new entry is the one the search lists after the add and not before.
func TestWriteCycleAddWithoutID(t *testing.T) {
	f := &fakeInstance{noID: true, entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}}
	r := hostCycle(t, f)
	if r.Status != "ok" || len(f.entries) != 0 {
		t.Fatalf("status %s, findings %v, entries left %v", r.Status, r.Findings, f.entries)
	}
}

// Claim: a set whose own code refuses the change with a message (trust/cert)
// is a known gap where the data names own code, and a failure elsewhere.
func TestWriteCycleSetRefusedByOwnCode(t *testing.T) {
	for _, c := range []struct {
		gaps []gap.Gap
		want Status
	}{
		{[]gap.Gap{gap.New(gap.CustomLogic, "setBaseHook")}, StatusKnownGap},
		{[]gap.Gap{gap.New(gap.NoApplyEndpoint, "none")}, StatusMismatch},
	} {
		f := &fakeInstance{setError: true, setGaps: c.gaps, entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}}
		if r := hostCycle(t, f); r.Status != c.want || len(f.entries) != 0 || !strings.Contains(r.Findings[0], "missing CA key") {
			t.Errorf("%v: status %s, findings %v, entries %v", c.gaps, r.Status, r.Findings, f.entries)
		}
	}
}

// Claim: a delete the firewall refuses after the update step changed a
// field (cron: a job whose origin changed cannot be deleted) is tried
// again after writing the field back, which tells the cause; the cycle fails with
// it, because a client must know it and reads the data, not this test (ADR 0033).
func TestWriteCycleDeleteAfterWriteBack(t *testing.T) {
	f := &fakeInstance{pinDel: true, entries: map[string]map[string]string{}, zones: map[string]string{}, options: map[string]string{"lan": "LAN"}}
	r := hostCycle(t, f)
	if r.Status != "mismatch" || len(f.entries) != 0 || !slices.ContainsFunc(r.Findings, func(n string) bool { return strings.Contains(n, "delete refused after") }) {
		t.Fatalf("status %s, findings %v, notes %v, entries %v", r.Status, r.Findings, r.Notes, f.entries)
	}
}

// changed: a field the add stored differs now.
func (f *fakeInstance) changed(id string) bool {
	for k, v := range f.added {
		if f.entries[id][k] != v {
			return true
		}
	}
	return false
}

// offered: the template offers zone id (zoneSlow).
func (f *fakeInstance) offered(id string) bool {
	return f.zoneSlow == 0 || time.Since(f.zoneMade[id]) >= f.zoneSlow
}

// ifaceNode: the hosts' field iface; with ifaceAssign it names interface
// assignments and defaults to "lan".
func ifaceNode(f *fakeInstance) *model.Node {
	n := &model.Node{Name: "iface", Kind: model.KindField, Type: "InterfaceField", BaseType: "BaseListField", Shape: model.ShapeSelect}
	if f.ifaceAssign {
		lan := "lan"
		n.Default = &lan
		n.Relations = []model.Relation{{Source: "OPNsense.Interfaces.NetworkInterface", Items: "interface"}}
	}
	return n
}
