// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Package ir builds the language-neutral intermediate representation of one
// OPNsense release: models, endpoints and how each endpoint was derived.
package ir

import (
	"slices"
	"sort"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/controller"
	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// GeneratorName and GeneratorVersion identify this generator in all output.
// Bump GeneratorVersion with every change that alters the output: a new
// version rebuilds every release and marks them unverified until tested
// again. The publish job tags the first commit that publishes a version as
// v<GeneratorVersion> (tools/ci/publish.sh).
const (
	GeneratorName    = "opnsense-api-spec"
	GeneratorVersion = "0.47.0"
)

// Source says how an endpoint description was derived.
type Source string

const (
	// SourceBase: behaviour of a generic base-class action (getAction,
	// setAction, service actions) applied to the bound model.
	SourceBase Source = "base"
	// SourceBaseCall: a thin wrapper around searchBase/getBase/addBase/
	// setBase/delBase/toggleBase with literal arguments.
	SourceBaseCall Source = "base-call"
	// SourceSignature: only the action name and parameters are known.
	SourceSignature Source = "signature-only"
)

// Kind classifies an endpoint.
type Kind string

const (
	KindModelGet      Kind = "model.get"
	KindModelSet      Kind = "model.set"
	KindItemSearch    Kind = "item.search"
	KindItemGet       Kind = "item.get"
	KindItemAdd       Kind = "item.add"
	KindItemSet       Kind = "item.set"
	KindItemDel       Kind = "item.del"
	KindItemToggle    Kind = "item.toggle"
	KindServiceAction Kind = "service.action"
	KindServiceStatus Kind = "service.status"
	KindCustom        Kind = "custom"
)

// Endpoint is one API action with its classification.
type Endpoint struct {
	Path       string             `json:"path"` // /api/module/controller/action
	Package    string             `json:"package,omitempty"`
	AlsoIn     []string           `json:"also_in,omitempty"`
	Module     string             `json:"module"`
	Controller string             `json:"controller"`
	Action     string             `json:"action"`
	Params     []controller.Param `json:"params,omitempty"`
	Methods    []string           `json:"methods"`
	Kind       Kind               `json:"kind"`
	Source     Source             `json:"source"`
	Model      string             `json:"model,omitempty"`      // model class
	Wrapper    string             `json:"wrapper,omitempty"`    // JSON root key of request/response
	Outer      string             `json:"outer,omitempty"`      // extra key around the wrapper: in the response of a get, in the request of an add or set
	ModelPath  string             `json:"model_path,omitempty"` // item path for item.* kinds
	// Section: a settings get that answers with this section of the model only,
	// or a set that takes only it
	Section string `json:"section,omitempty"`
	Apply   string `json:"apply,omitempty"` // endpoint that activates changes
	// ApplyMore: further actions of the module's service controller that
	// activate changes of this model, called after Apply in this order: one
	// named after the model ("dnsbl" for Bind's Dnsbl model) or after the
	// first segment of the model path ("dnsbl" for dnsbl.blocklist,
	// "reconfigureGeneral" for general.*)
	ApplyMore []string `json:"apply_more,omitempty"`
	// PageCalls: what the web page that edits this calls besides, when it saves
	// or applies, and the data does not link (pagecalls.go)
	PageCalls []string `json:"page_calls,omitempty"`
	// Done: how an activation answers that it did its work, where not "ok"
	Done *ApplyAnswer `json:"done,omitempty"`
	// Service: what an activation starts and stops
	Service *Service `json:"service,omitempty"`
	// Forced: fields the endpoint sets to a fixed value whatever the request
	// says; Computed: fields it sets to a value of its own (both from the
	// overlay argument of addBase/setBase).
	Forced   map[string]string `json:"forced,omitempty"`
	Computed []string          `json:"computed,omitempty"`
	// MayCompute: fields it sets itself under a condition only, depending on
	// the other values; a value sent for them is taken otherwise.
	MayCompute []string `json:"may_compute,omitempty"`
	// Sends: values every change must send unless the caller has others
	// (requests.go).
	Sends map[string]string `json:"sends,omitempty"`
	// Transformed: fields stored in another form than sent (derived from
	// the request, e.g. base64-encoded); writable, but they read back
	// differently.
	Transformed []string `json:"transformed,omitempty"`
	// Adds: keys an item get answers with in addition to the model's
	// fields, which the action writes into the result itself (IPsec
	// connections: uuid, org_uuid); read only, not stored. A field the
	// action overwrites (a copy's sequence) is a field, not an add.
	Adds []string `json:"adds,omitempty"`
	// Key: the field whose value the path takes instead of a uuid. Without
	// a wrapper the object is the whole body
	Key string `json:"key,omitempty"`
	// Map: the answer (of a search) or the body (of a set) is an object, under
	// the wrapper if there is one: key of an entry -> the entry, or -> the
	// value of its field MapField. Such a set writes several entries and
	// takes no key in the path
	Map      bool   `json:"map,omitempty"`
	MapField string `json:"map_field,omitempty"`
	// Creates: called without the uuid, this item set adds a new entry and
	// serves as the list's add (WithAdds)
	Creates bool `json:"creates,omitempty"`
	// IDField: this item set takes the id as a key of its body, not in the path;
	// Needs: keys such a body must have, also when their value stays
	IDField string   `json:"id_field,omitempty"`
	Needs   []string `json:"needs,omitempty"`
	// Requires: what must be true before it is called (conditions.go).
	Requires []Condition `json:"requires,omitempty"`
	// Joins: fields the endpoint takes and shows as one value (joins.go).
	Joins []Join `json:"joins,omitempty"`
	// Replaces: adding an entry whose value of this field exists updates that
	// entry instead
	Replaces string `json:"replaces,omitempty"`
	// Takes: the fields whose values the parameters of this add are, in their
	// order; there is no body. Returns: fields of the new entry in its answer;
	// Once: values only this answer shows
	Takes   []string `json:"takes,omitempty"`
	Returns []string `json:"returns,omitempty"`
	Once    []string `json:"once,omitempty"`
	// Answer: how a write says that it stored when it does not answer
	// {"result": "saved"}
	Answer *controller.Answer `json:"answer,omitempty"`
	// InUse: for a delete, what becomes of the entries that refer to the
	// deleted one (inuse.go)
	InUse      *InUse    `json:"in_use,omitempty"`
	DeclaredIn string    `json:"declared_in"`
	reads      []string  // what the action reads from the request itself (requests.go)
	del        *deletion // a delete's code, for completeInUse (inuse.go)
	Gaps       []gap.Gap `json:"gaps,omitempty"`
}

// CorePackage is the package name of the OPNsense core, which every
// firewall has.
const CorePackage = "opnsense"

// Package is provenance of one input package.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Commit  string `json:"commit,omitempty"`
	Sum     string `json:"sum"`
}

// Release is the complete IR of one release.
type Release struct {
	Generator struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"generator"`
	Version string `json:"version"`
	Series  string `json:"series"`
	// CoreVersion is the core package version including the hotfix
	// revision (26.7.8_2); CatalogSHA256 identifies the catalog state
	// (SHA-256 of the signed packagesite.yaml).
	CoreVersion   string `json:"core_version,omitempty"`
	CatalogSHA256 string `json:"catalog_sha256,omitempty"`
	// Framework: normalized hashes of the framework files the derivation
	// relies on (quality.FrameworkFiles); FrameworkHash combines them.
	Framework     map[string]string `json:"framework,omitempty"`
	FrameworkHash string            `json:"framework_hash,omitempty"`
	ABI           string            `json:"abi"`
	SignedBy      string            `json:"catalog_signed_by"`
	Packages      []Package         `json:"packages"`
	Conflicts     []string          `json:"file_conflicts,omitempty"`
	Models        []*model.Model    `json:"models"`
	Endpoints     []*Endpoint       `json:"endpoints"`
}

const (
	baseModelCtl   = `OPNsense\Base\ApiMutableModelControllerBase`
	baseServiceCtl = `OPNsense\Base\ApiMutableServiceControllerBase`
)

var itemKinds = map[string]Kind{
	"searchBase": KindItemSearch, "getBase": KindItemGet, "addBase": KindItemAdd,
	"setBase": KindItemSet, "delBase": KindItemDel, "toggleBase": KindItemToggle,
}

// thin wrappers: a base call plus at most a few lines of glue
const thinLines = 4

// Build classifies all endpoints of the given controllers against models.
// types: the code index of the release, for what a delete does (nil: none
// is described)
func Build(models []*model.Model, ctls []*controller.Controller, types *model.TypeIndex) []*Endpoint {
	byClass := map[string]*model.Model{}
	for _, m := range models {
		byClass[strings.ToLower(m.Class)] = m
	}
	// apply endpoints: the controller's own apply/reconfigure action wins,
	// then the reconfigure of the service controller whose
	// $internalServiceClass is the model (maltrail's serverservice for its
	// Server), then the module's service/reconfigure
	apply := map[string]string{}       // module -> service reconfigure
	ownApply := map[string]string{}    // controller class -> own endpoint
	serviceOf := map[string][]string{} // model class (lower case) -> service reconfigures
	more := map[string][]serviceAction{}
	for _, c := range ctls {
		for _, a := range c.Actions {
			switch {
			case noActivation["/api/"+c.Module+"/"+c.Name+"/"+a.Name]:
			case c.Name == "service" && a.Name == "reconfigure":
				apply[c.Module] = "/api/" + c.Module + "/service/reconfigure"
			case a.Name == "apply":
				ownApply[c.Class] = "/api/" + c.Module + "/" + c.Name + "/apply"
			case a.Name == "reconfigure" && ownApply[c.Class] == "" && c.ServiceClass == "":
				ownApply[c.Class] = "/api/" + c.Module + "/" + c.Name + "/reconfigure"
			}
			if c.ServiceClass == "" {
				continue
			}
			p := "/api/" + c.Module + "/" + c.Name + "/" + a.Name
			switch {
			case noActivation[p]:
			case a.Name == "reconfigure":
				k := strings.ToLower(c.ServiceClass)
				serviceOf[k] = append(serviceOf[k], p)
			case !genericServiceAction[a.Name] && !strings.HasPrefix(a.DeclaredIn, `OPNsense\Base\`):
				more[c.Module] = append(more[c.Module], serviceAction{path: p, name: a.Name})
			}
		}
	}
	var out []*Endpoint
	for _, c := range ctls {
		var mdl *model.Model
		if c.ModelClass != "" {
			mdl = byClass[strings.ToLower(c.ModelClass)]
		}
		// primary path per action suffix (e.g. "HostOverride" -> hosts.host),
		// voted by the non-delete item actions
		primary := map[string]string{}
		for _, a := range c.Actions {
			if sfx, ok := itemSuffix(a.Name); ok {
				for _, bc := range a.Calls {
					if bc.Func != "delBase" && bc.Path != "" && primary[sfx] == "" {
						primary[sfx] = bc.Path
					}
				}
			}
		}
		for _, a := range c.Actions {
			if c.ModelBroken && a.DeclaredIn == baseModelCtl {
				continue // it cannot create the model: HTTP 500, whatever is sent
			}
			if a.Generic || a.Moved {
				continue // read once per list instead (controller/lists.go)
			}
			path, name := "/api/"+c.Module+"/"+c.Name+"/"+a.Name, a.Name
			if a.Sub != "" {
				path, name = path+"/"+a.Sub, name+"_"+a.Sub
			}
			if a.At != "" {
				path = a.At
			}
			e := &Endpoint{
				Path:       path,
				Module:     c.Module,
				Controller: c.Name,
				Action:     name,
				Params:     a.Params,
				DeclaredIn: a.DeclaredIn,
				Package:    c.Package,
				AlsoIn:     c.AlsoIn,
				reads:      a.Reads,
			}
			e.Gaps = append(e.Gaps, c.Gaps...)
			classify(e, c, a, mdl, primary)
			if e.Kind == KindItemDel && e.Model != "" && e.ModelPath != "" {
				e.del = deletionOf(c, a, types)
			}
			if isMutation(e.Kind) && slices.Contains(c.Hooks, "save") {
				// e.g. os-stunnel: save() sets general.enabled from the
				// services, whatever the request said
				e.Gaps = append(e.Gaps, gap.New(gap.CustomSave, "%s overrides save; values may be changed or computed before they are stored", c.Class))
				if e.Kind == KindModelSet {
					e.Computed = append(e.Computed, c.SaveSets...)
				}
			}
			if e.Model != "" && isMutation(e.Kind) {
				e.Apply = ownApply[c.Class]
				if svc := serviceOf[strings.ToLower(e.Model)]; e.Apply == "" && len(svc) == 1 {
					e.Apply = svc[0]
				}
				if e.Apply == "" {
					e.Apply = apply[c.Module]
				}
				if e.Apply != "" {
					e.ApplyMore = applyMore(more[c.Module], e.Model, e.ModelPath, mdl)
				}
				if e.Apply == "" {
					e.Gaps = append(e.Gaps, gap.New(gap.NoApplyEndpoint, "no apply endpoint found (controller apply/reconfigure or %s/service/reconfigure); how changes take effect is unknown", c.Module))
				}
			}
			out = append(out, e)
		}
	}
	dropBrokenToggles(out, byClass)
	markTaken(out, byClass)
	addFollowUps(out)
	addRequestNeeds(out)
	addJoins(out)
	addConditions(out, byClass)
	completeInUse(out, byClass)
	addReads(out, byClass)
	addServices(out, ctls)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// ownKey is the JSON key of an own settings get or set action, as its code
// shows it (controller.Action.RespKey, ReqKey), or "". An action taking
// parameters (getAction($uuid), os-zerotier networks) does not answer
// with the settings and has no settings key; a set action must hand the
// request to the bound model, not another one.
func ownKey(a *controller.Action, c *controller.Controller) string {
	if len(a.Params) > 0 {
		return ""
	}
	k := a.RespKey
	if a.Name == "set" {
		k = a.ReqKey
		short := c.ModelClass[strings.LastIndex(c.ModelClass, `\`)+1:]
		if n := a.ReqNew; n != "" && n[strings.LastIndex(n, `\`)+1:] != short {
			return ""
		}
	}
	if k == controller.ModelNameRef {
		k = c.ModelName
	}
	return k
}

// Shown is the part of the model a settings endpoint answers with or takes.
func (e *Endpoint) Shown(m *model.Model) *model.Node {
	if m == nil {
		return nil
	}
	if e.Section == "" || m.Root == nil {
		return m.Root
	}
	root := *m.Root
	root.Children = nil
	for _, c := range m.Root.Children {
		if c.Name == e.Section {
			root.Children = append(root.Children, c)
		}
	}
	return &root
}

// markFilled notes on the entry fields of the list at path that the
// firewall stores a value of its own for "": the controller does it, not
// the field type, but for whoever writes the list it is the same.
func markFilled(mdl *model.Model, path string, fields []string) {
	if mdl == nil || len(fields) == 0 {
		return
	}
	if n := mdl.Find(path); n != nil {
		for _, c := range n.Children {
			if slices.Contains(fields, c.Name) {
				c.EmptyFilled = true
			}
		}
	}
}

// markStored notes on the fields what the code of an action with the id in the
// body does with them: an empty value leaves the stored one, and a value it
// converts first is refused where that fails.
func markStored(mdl *model.Model, bc *controller.BaseCall) {
	if mdl == nil || bc.IDField == "" {
		return
	}
	n := mdl.Find(bc.Path)
	if n == nil {
		return
	}
	for _, c := range n.Children {
		if slices.Contains(bc.Keeps, c.Name) {
			c.EmptyIgnored = true
		}
		if slices.ContainsFunc(bc.Overlay, func(o controller.Overlay) bool { return o.FromRequest && o.Field == c.Name }) {
			c.Gaps = append(c.Gaps, gap.New(gap.ValidationUnknown, "the controller converts the value before it stores it and refuses one it cannot convert"))
		}
	}
}

// markPlain: the controller builds the entries of the list at path itself, as
// text, whatever the field type would show (a host name list is no select).
func markPlain(mdl *model.Model, path string) {
	if mdl == nil {
		return
	}
	if n := mdl.Find(path); n != nil {
		for _, c := range n.Children {
			if c.Kind == model.KindField {
				c.Shape = model.ShapeString
			}
		}
	}
}

// markRows gives the field of the list at path the shape its controller
// reads and writes it in, with the members as the list of the rows defines
// them.
func markRows(mdl *model.Model, path string, r *controller.Rows) (marked bool) {
	if mdl == nil || r == nil {
		return false
	}
	list, items := mdl.Find(path), mdl.Find(r.Items)
	if list == nil || items == nil {
		return false
	}
	rows := &model.Rows{Items: r.Items}
	for _, c := range items.Children {
		if c.Kind == model.KindField && slices.Contains(r.Fields, c.Name) {
			rows.Fields = append(rows.Fields, c)
		}
	}
	if len(rows.Fields) != len(r.Fields) {
		return false // a member the model does not know
	}
	for _, c := range list.Children {
		if c.Kind == model.KindField && c.Name == r.Field {
			c.Shape, c.Rows, marked = model.ShapeRows, rows, true
		}
	}
	return marked
}

func isMutation(k Kind) bool {
	switch k {
	case KindModelSet, KindItemAdd, KindItemSet, KindItemDel, KindItemToggle:
		return true
	}
	return false
}

var itemPrefixes = []string{"search", "get", "add", "set", "del", "toggle"}

func itemSuffix(name string) (string, bool) {
	for _, p := range itemPrefixes {
		if strings.HasPrefix(name, p) && len(name) > len(p) {
			return name[len(p):], true
		}
	}
	return "", false
}

// genericServiceAction: the actions ApiMutableServiceControllerBase gives
// every service controller; only the others are candidates for ApplyMore
var genericServiceAction = map[string]bool{"start": true, "stop": true, "restart": true, "reconfigure": true, "status": true}

// serviceAction is a further action of a service controller.
type serviceAction struct{ path, name string }

// applyMore: the further service actions that activate changes of model
// class at path, sorted by path: one named after the model class ("dnsbl"
// for OPNsense\Bind\Dnsbl), after the first segment of the path, or after
// a top-level section of the model when the path is the whole model
// (settings), as is or prefixed with "reconfigure" ("dnsbl",
// "reconfigureGeneral"). The rule follows OPNsense's naming; the code does
// not say which page calls which action, and an action that only reads
// the model (wireguard's show) or does something else with it (proxysso's
// createkeytab) is no activation (docs/capabilities.md).
func applyMore(acts []serviceAction, class, path string, mdl *model.Model) []string {
	roots := map[string]bool{strings.ToLower(class[strings.LastIndex(class, `\`)+1:]): true}
	if first, _, _ := strings.Cut(path, "."); first != "" {
		roots[strings.ToLower(first)] = true
	} else if mdl != nil && mdl.Root != nil {
		for _, ch := range mdl.Root.Children {
			if ch.Kind == model.KindContainer {
				roots[strings.ToLower(ch.Name)] = true
			}
		}
	}
	var out []string
	for _, a := range acts {
		name := strings.ToLower(a.name)
		if roots[name] || strings.HasPrefix(name, "reconfigure") && roots[strings.TrimPrefix(name, "reconfigure")] {
			if !slices.Contains(out, a.path) {
				out = append(out, a.path)
			}
		}
	}
	slices.Sort(out)
	return out
}

// notFields: the keys of adds that are not fields of the entries at path
// in mdl (all of them when the model or the path is unknown: the contract
// test then still counts only keys not in the model).
func notFields(mdl *model.Model, path string, adds []string) []string {
	var n *model.Node
	if mdl != nil {
		n = mdl.Find(path)
	}
	if n == nil {
		return adds
	}
	var out []string
	for _, k := range adds {
		if !slices.ContainsFunc(n.Children, func(c *model.Node) bool { return c.Name == k }) {
			out = append(out, k)
		}
	}
	return out
}

func classify(e *Endpoint, c *controller.Controller, a *controller.Action, mdl *model.Model, primary map[string]string) {
	modelGap := func() {
		if mdl == nil {
			if c.ModelClass == "" {
				e.Gaps = append(e.Gaps, gap.New(gap.ModelClassMissing, "controller has no $internalModelClass"))
			} else {
				e.Gaps = append(e.Gaps, gap.New(gap.ModelMissing, "model %s not found", c.ModelClass))
			}
		}
	}
	setModel := func() {
		if mdl != nil {
			e.Model = mdl.Class
		}
	}

	// 0. the same written out by a controller that names no model
	if a.OwnModel != "" && mdl != nil {
		e.Kind, e.Source, e.Methods, e.Wrapper = KindModelGet, SourceBaseCall, []string{"GET"}, a.RespKey
		if a.OwnModel == "set" {
			e.Kind, e.Methods, e.Wrapper, e.MayCompute = KindModelSet, []string{"POST"}, a.ReqKey, a.OwnSets
		}
		setModel()
		return
	}
	// 1. generic model get/set from ApiMutableModelControllerBase
	// (an override that only wraps a *Base helper, e.g. getAction($uuid)
	// calling getBase, is an entry action and handled in step 3)
	wrapsHelper := a.DeclaredIn != baseModelCtl && len(a.Calls) > 0 && !a.CallsParent
	if (a.Name == "get" || a.Name == "set") && (a.DeclaredIn == baseModelCtl || a.Overrides == baseModelCtl) && !wrapsHelper {
		e.Kind, e.Source, e.Wrapper = KindModelGet, SourceBase, c.ModelName
		e.Methods = []string{"GET"}
		if a.Name == "set" {
			e.Kind, e.Methods = KindModelSet, []string{"POST"}
		}
		setModel()
		modelGap()
		for _, h := range c.Hooks {
			if h == "getModelNodes" && a.Name == "get" {
				e.Gaps = append(e.Gaps, gap.New(gap.GetModelNodesOverride, "overrides getModelNodes; response may be a subset of the model"))
			}
		}
		if a.DeclaredIn != baseModelCtl {
			if a.CallsParent {
				e.Gaps = append(e.Gaps, gap.New(gap.OverrideCallsParent, "overrides %sAction and calls the parent; request/response may differ from the full model (subset or extra keys)", a.Name))
			} else {
				// the generic key does not apply: the action's own code
				// names it, or it stays unknown
				e.Source = SourceSignature
				e.Wrapper = ownKey(a, c)
				if mdl != nil && e.Wrapper != "" && mdl.Find(a.Section) != nil && a.Section != "" {
					e.Source, e.Section = SourceBaseCall, a.Section
				} else if e.Wrapper == "" {
					e.Gaps = append(e.Gaps, gap.New(gap.OverrideNotDerived, "overrides %sAction without calling the parent; shape and root key not derived", a.Name))
				} else {
					e.Gaps = append(e.Gaps, gap.New(gap.OverrideNotDerived, "overrides %sAction without calling the parent; root key %q read from its code, shape not derived", a.Name, e.Wrapper))
				}
				if a.Name == "set" {
					// e.g. os-tor: an empty control port password is
					// replaced by a generated one before it is stored
					e.Answer = a.Answer
					e.Gaps = append(e.Gaps, gap.New(gap.CustomSave, "overrides setAction without calling the parent; its own code stores the values, which may differ from the request"))
				}
			}
		}
		return
	}
	// 2. service actions from ApiMutableServiceControllerBase
	if a.DeclaredIn == baseServiceCtl || a.Overrides == baseServiceCtl {
		e.Source = SourceBase
		if a.Name == "status" {
			e.Kind, e.Methods = KindServiceStatus, []string{"GET"}
		} else {
			e.Kind, e.Methods = KindServiceAction, []string{"POST"}
		}
		if a.DeclaredIn != baseServiceCtl {
			e.Gaps = append(e.Gaps, gap.New(gap.ServiceOverride, "overrides the base service action; response may differ"))
		}
		return
	}
	// 3. thin wrappers around *Base helpers
	if len(a.Calls) > 0 {
		sfx, hasPrefix := itemSuffix(a.Name)
		prefix := strings.TrimSuffix(a.Name, sfx)
		var bc *controller.BaseCall
		// prefer the helper matching the action prefix (setX -> setBase),
		// then the family's primary path
		for i := range a.Calls {
			if hasPrefix && a.Calls[i].Func == prefix+"Base" && (primary[sfx] == "" || a.Calls[i].Path == primary[sfx]) {
				bc = &a.Calls[i]
				break
			}
		}
		for i := range a.Calls {
			if bc == nil && a.Calls[i].Path == primary[sfx] {
				bc = &a.Calls[i]
			}
		}
		if bc == nil {
			bc = &a.Calls[0]
		}
		if len(a.Calls) > 1 {
			e.Gaps = append(e.Gaps, gap.New(gap.MultipleHelpers, "action calls several base helpers; documented the one on %s", bc.Path))
		}
		if bc.Raw != "" {
			e.Kind, e.Source = KindCustom, SourceSignature
			e.Methods = []string{"GET", "POST"}
			e.Gaps = append(e.Gaps, gap.New(gap.HelperNonLiteral, "base helper %s called with non-literal arguments: %s", bc.Func, bc.Raw))
			return
		}
		// a helper used internally by an action of another kind with own
		// logic (e.g. rawDump calling getBase) says nothing about its I/O
		nameFits := hasPrefix && bc.Func == prefix+"Base" || bc.Func == a.Name+"Base" || a.Name == "get" || a.Name == "set" || bc.Legacy ||
			bc.Func == "searchBase" && strings.HasPrefix(a.Name, "search")
		if !nameFits && a.Lines > thinLines {
			e.Kind, e.Source = KindCustom, SourceSignature
			e.Methods = []string{"GET", "POST"}
			e.Gaps = append(e.Gaps, gap.New(gap.HelperUsedInternally, "custom action using %s internally; request and response not derived", bc.Func))
			return
		}
		e.Kind, e.Source = itemKinds[bc.Func], SourceBaseCall
		e.ModelPath, e.Wrapper, e.Outer = bc.Path, bc.Key, bc.Outer
		e.Answer, e.Creates, e.Key = bc.Answer, bc.Creates, bc.KeyField
		e.Map, e.MapField = bc.Map, bc.MapField
		e.IDField, e.Needs, e.Replaces = bc.IDField, bc.Needs, bc.Replaces
		e.Takes, e.Returns, e.Once = bc.Takes, bc.Returns, bc.Once
		markStored(mdl, bc)
		if e.Map && e.MapField == "" {
			markPlain(mdl, bc.Path)
		}
		if bc.HidesEmpty {
			e.Gaps = append(e.Gaps, gap.New(gap.EmptyNotShown, "an empty value or \"0\" reads as null or as a value from elsewhere"))
		}
		markFilled(mdl, bc.Path, bc.Fills)
		if markRows(mdl, bc.Path, bc.Rows) && bc.Func == "setBase" {
			// the rows are deleted while the entry still names them, which
			// the base class refuses, and the refusal is dropped
			e.Gaps = append(e.Gaps, gap.New(gap.RowsLeft, "replacing %s leaves the old entries of %s stored; an entry they refer to can no longer be deleted", bc.Rows.Field, bc.Rows.Items))
		}
		if e.Kind == KindItemGet || e.Map || len(e.Takes) > 0 {
			e.Adds = notFields(mdl, bc.Path, a.Adds)
		}
		for _, o := range bc.Overlay {
			switch {
			case o.Field == "":
				e.Gaps = append(e.Gaps, gap.New(gap.OverlayUnknown, "%s forces fields that are not derivable", bc.Func))
			case o.FromRequest:
				e.Transformed = append(e.Transformed, o.Field)
			case o.Literal:
				if e.Forced == nil {
					e.Forced = map[string]string{}
				}
				e.Forced[o.Field] = o.Value
			default:
				e.Computed = append(e.Computed, o.Field)
			}
		}
		// the controller's setBaseHook runs in addBase and setBase after
		// validation and sets fields itself (26.1 DNatController: the
		// created/updated audit fields)
		if e.Kind == KindItemAdd || e.Kind == KindItemSet {
			for _, f := range c.HookSets {
				if !slices.Contains(e.Computed, f) {
					e.Computed = append(e.Computed, f)
				}
			}
			markFilled(mdl, bc.Path, c.HookFills)
			for _, f := range c.HookMaySet {
				if !slices.Contains(e.Computed, f) {
					e.MayCompute = append(e.MayCompute, f)
				}
			}
		}
		setModel()
		modelGap()
		switch e.Kind {
		case KindItemSearch:
			e.Methods = []string{"GET", "POST"}
			if bc.Legacy && a.ChecksPost && !a.ChecksGet {
				e.Methods = []string{"POST"}
			}
			if e.Map {
				e.Methods = []string{"GET"}
			}
		case KindItemGet:
			e.Methods = []string{"GET"}
		default:
			e.Methods = []string{"POST"}
		}
		if mdl != nil {
			if n := mdl.Find(bc.Path); n == nil {
				e.Gaps = append(e.Gaps, gap.New(gap.ModelPathMissing, "path %s not found in model", bc.Path))
			} else if n.Kind != model.KindArray {
				e.Gaps = append(e.Gaps, gap.New(gap.ModelPathNotArray, "path %s is not an ArrayField", bc.Path))
			}
		}
		if bc.NoID {
			e.Gaps = append(e.Gaps, gap.New(gap.IDNotReturned, "action answers without the new entry's uuid; find it by a search"))
		}
		if bc.Legacy {
			e.Gaps = append(e.Gaps, gap.New(gap.CustomLogic, "action does what %s does with its own code; request/response may differ", bc.Func))
		} else if a.Lines > thinLines {
			e.Gaps = append(e.Gaps, gap.New(gap.CustomLogic, "action adds custom logic around %s; request/response may differ", bc.Func))
		} else if bc.NoReturn && e.Kind != KindItemGet && e.Kind != KindItemSearch {
			// e.g. os-wol delHostAction: "$this->delBase(...);" and no return
			e.Gaps = append(e.Gaps, gap.New(gap.ResultNotReturned, "action calls %s without returning its result; the response is empty", bc.Func))
		} else if !bc.Direct {
			// the result is changed or wrapped before it is returned, e.g.
			// return $this->handleFormValidations($this->addBase(...))
			e.Gaps = append(e.Gaps, gap.New(gap.PostProcessed, "action post-processes the result of %s; response may differ", bc.Func))
		}
		if (e.Kind == KindItemAdd || e.Kind == KindItemSet) && slices.Contains(c.Hooks, "setBaseHook") && !gap.Has(e.Gaps, gap.CustomLogic) {
			// the action is thin, but its own code runs inside the helper
			// (trust/cert issues a certificate there)
			e.Gaps = append(e.Gaps, gap.New(gap.CustomLogic, "the controller's setBaseHook runs own code in %s; it may change or refuse the request", bc.Func))
		}
		return
	}
	// 4. anything else: only the signature is known
	e.Kind, e.Source = KindCustom, SourceSignature
	switch {
	case a.ChecksPost && !a.ChecksGet:
		e.Methods = []string{"POST"}
	case a.ChecksGet && !a.ChecksPost:
		e.Methods = []string{"GET"}
	default:
		e.Methods = []string{"GET", "POST"}
		e.Gaps = append(e.Gaps, gap.New(gap.MethodUnknown, "HTTP method not derived"))
	}
	e.Gaps = append(e.Gaps, gap.New(gap.CustomAction, "custom action; request and response not derived"))
}
