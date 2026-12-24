// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Package controller extracts API endpoints from OPNsense MVC controller
// PHP sources using pattern matching (not a full PHP parser). Everything it
// cannot classify is reported, never guessed.
package controller

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/php"
)

// Param is a path parameter taken from the action signature.
type Param struct {
	Name     string `json:"name"`
	Optional bool   `json:"optional,omitempty"`
}

// BaseCall is a call to one of the generic model helpers of
// ApiMutableModelControllerBase.
type BaseCall struct {
	Func string `json:"func"`          // searchBase, getBase, addBase, setBase, delBase, toggleBase
	Key  string `json:"key,omitempty"` // request/response wrapper key (getBase/addBase/setBase)
	Path string `json:"path,omitempty"`
	Raw  string `json:"raw,omitempty"` // arguments as written when not string literals
	// Outer is a key the action wraps the helper result in, as in
	// return array("pac" => $this->getBase(...)); -> {"pac": {"match": ...}}.
	// For an add or set: the extra key around Key in the request
	Outer string `json:"outer,omitempty"`
	// Direct: the action returns the helper result as is (return $this->xBase(...))
	Direct bool `json:"direct,omitempty"`
	// NoReturn: the action has no return statement at all, so the helper
	// result is discarded and the response is empty.
	NoReturn bool `json:"no_return,omitempty"`
	// Overlay: fields addBase/setBase force regardless of the request, as in
	// addBase('domain', 'domains.domain', ['type' => 'primary']).
	Overlay []Overlay `json:"overlay,omitempty"`
	// Legacy: no helper call, but an action that does the same with its
	// own code (legacy.go); NoID: such an add answers without the new
	// entry's uuid.
	Legacy bool `json:"legacy,omitempty"`
	NoID   bool `json:"no_id,omitempty"`
	// Creates: called without its uuid, this set adds a new entry (os-tinc)
	Creates bool `json:"creates,omitempty"`
	// Answer: how a hand-written action says that it stored, when that is
	// not the helper's answer
	Answer *Answer `json:"answer,omitempty"`
	// Fills: fields the action fills itself when they are stored empty
	Fills []string `json:"fills,omitempty"`
	// Rows: a field the action reads or writes as rows of another list
	Rows *Rows `json:"rows,omitempty"`
	// KeyField: the entry is addressed by the value of this field, not by a
	// uuid, and the object has no key around it (keyed.go)
	KeyField string `json:"key_field,omitempty"`
	// Map: the answer or body is an object, key of an entry -> the entry, or
	// -> the value of MapField; HidesEmpty: an empty value or "0" is not shown
	// as such (mapped.go)
	Map        bool   `json:"map,omitempty"`
	MapField   string `json:"map_field,omitempty"`
	HidesEmpty bool   `json:"hides_empty,omitempty"`
	// IDField: the id of the entry to update is this key of the body, next to
	// the fields (bodyid.go). Needs: keys without which the action does nothing;
	// Replaces: adding an entry whose value of this field exists updates that
	// one; Keeps: fields an empty value leaves as they are
	IDField  string   `json:"id_field,omitempty"`
	Needs    []string `json:"needs,omitempty"`
	Replaces string   `json:"replaces,omitempty"`
	Keeps    []string `json:"keeps,omitempty"`
	// Takes: the fields whose values the parameters of an add are; Returns:
	// fields of the new entry its answer shows; Once: values only that answer
	// shows (issued.go)
	Takes   []string `json:"takes,omitempty"`
	Returns []string `json:"returns,omitempty"`
	Once    []string `json:"once,omitempty"`
}

// Overlay is one field a helper call forces. Literal values are known;
// otherwise the controller computes the value (a property, a function).
// Field "" means the overlay is not an array literal, so its fields are
// unknown.
type Overlay struct {
	Field   string `json:"field"`
	Value   string `json:"value,omitempty"`
	Literal bool   `json:"literal,omitempty"`
	// FromRequest: the value is derived from the request itself (as in
	// base64_encode($this->request->getPost(...))): the field is
	// writable, but stored in another form.
	FromRequest bool `json:"from_request,omitempty"`
}

// Action is one public xxxAction method.
type Action struct {
	Name string `json:"name"` // without the "Action" suffix
	// Sub: the list a generic action serves, as its first parameter names it
	// (set/host); Generic: the action itself, replaced by one per list
	// (lists.go)
	Sub         string     `json:"sub,omitempty"`
	Generic     bool       `json:"generic,omitempty"`
	Params      []Param    `json:"params,omitempty"`
	DeclaredIn  string     `json:"declared_in"`
	Overrides   string     `json:"overrides,omitempty"` // parent class whose action is overridden
	Calls       []BaseCall `json:"base_calls,omitempty"`
	CallsParent bool       `json:"calls_parent,omitempty"`
	ChecksPost  bool       `json:"checks_post,omitempty"`
	ChecksGet   bool       `json:"checks_get,omitempty"`
	Lines       int        `json:"lines"`
	// Keys of an own get or set action, read from its code (settings.go):
	// RespKey is the one key of the array a get action returns, ReqKey the
	// request key a set action passes to the model's setNodes, ReqNew the
	// class it instantiates for that (empty: $this->getModel()). Empty when
	// the code does not show it. ModelNameRef stands for
	// static::$internalModelName.
	RespKey string `json:"resp_key,omitempty"`
	ReqKey  string `json:"req_key,omitempty"`
	ReqNew  string `json:"req_new,omitempty"`
	// OwnModel: "get" or "set" of a settings page whose controller creates the
	// model itself (ownmodel.go); OwnSets: fields that set changes before it
	// stores them
	OwnModel string   `json:"own_model,omitempty"`
	OwnSets  []string `json:"own_sets,omitempty"`
	// Adds: keys a get action writes into the getBase result below its
	// wrapper ($result['connection']['uuid'] = ...) (getAdds); the IR
	// keeps those that are not fields of the model (ir.Endpoint.Adds)
	Adds []string `json:"adds,omitempty"`
	// Section: an own get or set action that shows or takes this section of the
	// model only, under the root key (sectionGet, lists.go)
	Section string `json:"section,omitempty"`
	// Answer: how a set action with its own code says that it stored
	// (answer.go); nil when that is the base class's or not recognised
	Answer *Answer `json:"answer,omitempty"`
	// Reads: keys of the posted object an add or set reads itself (reads.go)
	Reads []string `json:"reads,omitempty"`
	// Referrers: what a delete action does with the entries that refer to the
	// deleted one, where its own code handles them (referrers.go)
	Referrers []Referrer `json:"referrers,omitempty"`
	// RefusesInUse: a delete action whose own code refuses, before its
	// delBase, an entry something else names (referrers.go)
	RefusesInUse bool `json:"refuses_in_use,omitempty"`
	// setsUUID: the action's own code puts a uuid into its answer
	setsUUID bool
	// At: the path, when the action is one of another controller; Moved: that
	// action there (issued.go)
	At    string `json:"at,omitempty"`
	Moved bool   `json:"moved,omitempty"`
}

// Class is one parsed PHP class.
type Class struct {
	Name       string `json:"name"` // fully qualified
	Extends    string `json:"extends,omitempty"`
	File       string `json:"file"`
	Abstract   bool   `json:"abstract,omitempty"`
	ModelName  string `json:"model_name,omitempty"`  // $internalModelName
	ModelClass string `json:"model_class,omitempty"` // $internalModelClass
	// ServiceClass: $internalServiceClass of a service controller, the
	// model its reconfigure activates
	ServiceClass string `json:"service_class,omitempty"`
	// ServiceEnabled: $internalServiceEnabled, the field of that model that
	// switches the service on
	ServiceEnabled string `json:"service_enabled,omitempty"`
	// delCheck: what its own delBase checks before deleting (referrers.go);
	// safeDelete: its $internalModelUseSafeDelete, nil when it sets none
	delCheck   string
	safeDelete *bool
	// ModelBroken: $internalModelClass names no class; the inherited actions fail
	ModelBroken bool               `json:"model_broken,omitempty"`
	Actions     map[string]*Action `json:"-"`
	// protected hooks of ApiMutableModelControllerBase this class overrides
	Hooks []string `json:"hooks,omitempty"`
	// HookSets: fields its setBaseHook assigns ($node->updated->time = ...),
	// as dotted paths below the entry
	HookSets []string `json:"hook_sets,omitempty"`
	// HookMaySet: those it assigns under a condition only
	HookMaySet []string `json:"hook_may_set,omitempty"`
	// HookFills: those it fills when they are empty (emptyFills)
	HookFills []string `json:"hook_fills,omitempty"`
	// SaveSets: fields its own save() assigns on every write
	// ($this->getModel()->general->enabled = ...), as paths of the model
	SaveSets []string     `json:"save_sets,omitempty"`
	keyed    []*keyedUse  // lists with a fixed key, until the model is read
	mapped   []*mappedUse // the same, read as one object
	bodies   []*bodyUse   // actions that take the id in the body, likewise
	issues   []*issue     // adds without a body, likewise
}

// Controller is a routable API controller with its effective actions.
type Controller struct {
	Class      string   `json:"class"`
	File       string   `json:"file"`
	Package    string   `json:"package,omitempty"`
	AlsoIn     []string `json:"also_in,omitempty"` // alternative packages shipping the same file
	Module     string   `json:"module"`            // URL segment 1
	Name       string   `json:"controller"`        // URL segment 2
	Chain      []string `json:"chain"`             // class, parent, ... (resolved part)
	ModelName  string   `json:"model_name,omitempty"`
	ModelClass string   `json:"model_class,omitempty"`
	// ServiceClass: the model a service controller's reconfigure
	// activates ($internalServiceClass), "" for other controllers
	ServiceClass string `json:"service_class,omitempty"`
	// ServiceEnabled: the field of that model that switches the service on
	ServiceEnabled string `json:"service_enabled,omitempty"`
	ModelBroken    bool   `json:"model_broken,omitempty"`
	// DelRefuses: its delBase refuses to delete an entry another entry
	// refers to (checkAndThrowSafeDelete), from the class that declares it
	DelRefuses bool      `json:"del_refuses,omitempty"`
	Hooks      []string  `json:"hooks,omitempty"`        // overridden hooks (getModelNodes, ...)
	HookSets   []string  `json:"hook_sets,omitempty"`    // fields setBaseHook assigns (Class.HookSets)
	HookMaySet []string  `json:"hook_may_set,omitempty"` // and under a condition only
	HookFills  []string  `json:"hook_fills,omitempty"`   // and when they are empty
	SaveSets   []string  `json:"save_sets,omitempty"`    // fields save() assigns (Class.SaveSets)
	Actions    []*Action `json:"actions"`
	Gaps       []gap.Gap `json:"gaps,omitempty"`
}

var (
	propRe   = regexp.MustCompile(`static\s+\$(internalModelName|internalModelClass|internalServiceClass|internalServiceEnabled)\s*=\s*['"]([^'"]*)['"]`)
	funcRe   = regexp.MustCompile(`public\s+function\s+(\w+)Action\s*\(`)
	callRe   = regexp.MustCompile(`\$this->(searchBase|getBase|addBase|setBase|delBase|toggleBase)\s*\(`)
	returnRe = regexp.MustCompile(`return\s*$`)
	returnKw = regexp.MustCompile(`\breturn\b`)
	outerRe  = regexp.MustCompile(`return\s*(?:array\s*\(|\[)\s*['"](\w+)['"]\s*=>\s*$`)
	hookRe   = regexp.MustCompile(`function\s+(getModelNodes|setActionHook|setBaseHook|save|__call)\s*\(`)
	parentRe = regexp.MustCompile(`parent::\w+Action\s*\(`)
	litRe    = regexp.MustCompile(`^\s*(['"])([^'"]*)['"]\s*$`)
)

// answerUUIDRe: $result['uuid'] = ...
var answerUUIDRe = regexp.MustCompile(`\$\w+\[\s*['"]uuid['"]\s*\]\s*=[^=>]`)

var paramNameRe = regexp.MustCompile(`\$(\w+)`)

// hookAssignRe: an assignment to a field of the hook's node,
// $node->updated->time = ... or $node->{'max-src'} = ... (not ==).
var hookAssignRe = regexp.MustCompile(`\$node((?:\s*->\s*(?:\w+|\{\s*['"][\w-]+['"]\s*\}))+)\s*=[^=>]`)

// getBaseVarRe: the variable a get action keeps the getBase result in
var getBaseVarRe = regexp.MustCompile(`\$(\w+)\s*=\s*\$this->getBase\s*\(`)

// getAdds: the keys a get action assigns below the wrapper of the getBase
// result it returns ($result['connection']['org_uuid'] = $uuid), sorted,
// unique. Only the result variable counts, and only a second-level key.
func getAdds(body string) []string {
	m := getBaseVarRe.FindStringSubmatch(body)
	if m == nil {
		return nil
	}
	re := regexp.MustCompile(`\$` + regexp.QuoteMeta(m[1]) + `\[\s*['"]\w+['"]\s*\]\[\s*['"]([\w-]+)['"]\s*\]\s*=[^=>]`)
	var out []string
	for _, a := range re.FindAllStringSubmatch(body, -1) {
		if !slices.Contains(out, a[1]) {
			out = append(out, a[1])
		}
	}
	slices.Sort(out)
	return out
}

// saveAssignRe: the same on the model, in an overridden save()
var saveAssignRe = regexp.MustCompile(`\$this->getModel\(\s*\)((?:\s*->\s*\w+)+)\s*=[^=>]`)

// hookSets: the fields a setBaseHook body assigns, sorted, unique.
func hookSets(body string) []string { return assigned(hookAssignRe, body) }

// splitHook tells the fields a hook always assigns, outside every block, from
// those it assigns under a condition only (a user's password is hashed when one
// was sent, a reference number is made up when there is none).
func splitHook(body string) (always, sometimes []string) {
	all := hookSets(body)
	var top strings.Builder
	depth := 0
	for i := 0; i < len(body); i++ {
		property := strings.HasSuffix(strings.TrimRight(body[:i], " "), "->")
		switch {
		case body[i] == '{' && property:
			end := strings.IndexByte(body[i:], '}')
			if end < 0 {
				return nil, all
			}
			if depth == 1 {
				top.WriteString(body[i : i+end+1])
			}
			i += end
			continue
		case body[i] == '{':
			depth++
		case body[i] == '}':
			depth--
		}
		if depth == 1 {
			top.WriteByte(body[i])
		}
	}
	always = hookSets(top.String())
	for _, f := range all {
		if !slices.Contains(always, f) {
			sometimes = append(sometimes, f)
		}
	}
	return always, sometimes
}

func assigned(re *regexp.Regexp, body string) []string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		var parts []string
		for _, p := range strings.Split(m[1], "->") {
			p = strings.Trim(strings.TrimSpace(p), "{}'\" ")
			if p != "" {
				parts = append(parts, p)
			}
		}
		if f := strings.Join(parts, "."); !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out
}

// ParseFile parses one PHP file into classes.
func ParseFile(src, relFile string) []*Class {
	code := php.StripComments(src)
	var out []*Class
	header := php.ParseHeader(code)
	for _, pc := range php.Classes(code, header) {
		cl := &Class{Name: pc.Name, Extends: pc.Extends, File: relFile, Abstract: pc.Abstract, Actions: map[string]*Action{}}
		body := pc.Body
		for _, m := range hookRe.FindAllStringSubmatchIndex(body, -1) {
			name := body[m[2]:m[3]]
			cl.Hooks = append(cl.Hooks, name)
			if name != "setBaseHook" && name != "save" {
				continue
			}
			open := strings.IndexByte(body[m[1]:], '{')
			if open < 0 {
				continue
			}
			end := php.Match(body, m[1]+open, '{', '}')
			if end < 0 {
				continue
			}
			if name == "save" {
				cl.SaveSets = assigned(saveAssignRe, body[m[1]+open:end+1])
			} else {
				cl.HookSets, cl.HookMaySet = splitHook(body[m[1]+open : end+1])
				cl.HookFills = emptyFills(body[m[1]+open : end+1])
				cl.HookMaySet = slices.DeleteFunc(cl.HookMaySet, func(f string) bool { return slices.Contains(cl.HookFills, f) })
			}
		}
		for _, m := range propRe.FindAllStringSubmatch(body, -1) {
			// PHP string literal: "\\" is one backslash
			class := strings.TrimPrefix(strings.ReplaceAll(m[2], `\\`, `\`), `\`)
			switch m[1] {
			case "internalModelName":
				cl.ModelName = m[2]
			case "internalModelClass":
				cl.ModelClass = class
			case "internalServiceEnabled":
				cl.ServiceEnabled = m[2]
			default:
				cl.ServiceClass = class
			}
		}
		cl.delCheck, cl.safeDelete = deleteChecks(body)
		lists := listParam(body)
		addsBySet := map[string]string{} // add action -> the set action it only calls
		code := map[string]string{}      // action -> its body
		for _, fm := range funcRe.FindAllStringSubmatchIndex(body, -1) {
			name := body[fm[2]:fm[3]]
			pOpen := fm[1] - 1
			pClose := php.Match(body, pOpen, '(', ')')
			if pClose < 0 {
				continue
			}
			a := &Action{Name: name, DeclaredIn: cl.Name}
			for _, p := range php.SplitArgs(body[pOpen+1 : pClose]) {
				pm := paramNameRe.FindStringSubmatch(p)
				if pm == nil {
					continue
				}
				a.Params = append(a.Params, Param{Name: pm[1], Optional: strings.Contains(p, "=")})
			}
			fOpen := strings.IndexByte(body[pClose:], '{')
			if fOpen < 0 {
				cl.Actions[strings.ToLower(name)] = a // abstract/interface method
				continue
			}
			fOpen += pClose
			fClose := php.Match(body, fOpen, '{', '}')
			if fClose < 0 {
				continue
			}
			fbody := body[fOpen : fClose+1]
			a.read(fbody)
			if strings.HasPrefix(strings.ToLower(name), "del") {
				a.Referrers = referrers(fbody, header.Qualify)
				a.RefusesInUse = refusesInUse(fbody)
			}
			code[strings.ToLower(name)] = fbody
			if m := addsBySetRe.FindStringSubmatch(fbody); m != nil {
				addsBySet[name] = m[1]
			}
			if vs := lists.variants(a, fbody); len(vs) > 0 {
				a.Generic = true
				for _, v := range vs {
					cl.Actions[strings.ToLower(v.Name+"/"+v.Sub)] = v
				}
			}
			cl.Actions[strings.ToLower(name)] = a
		}
		for add, set := range addsBySet {
			delegateAdd(cl.Actions[strings.ToLower(add)], cl.Actions[strings.ToLower(set)])
		}
		helpers := methods(body)
		for _, a := range cl.Actions {
			if b := code[strings.ToLower(a.Name)]; b != "" && (strings.HasPrefix(a.Name, "add") || strings.HasPrefix(a.Name, "set")) {
				a.Reads = requestReads(b, helpers)
			}
		}
		markRows(cl, code, body)
		cl.keyed = keyedUses(cl, code, body)
		mappedValues(cl, code)
		cl.bodies, cl.issues = bodyUses(cl, code), issues(cl, code)
		if cl.mapped = mappedUses(cl, code, body); len(cl.mapped) > 0 && cl.ModelClass == "" {
			if m := mapModelRe.FindStringSubmatch(methods(body)["getModel"]); m != nil && m[1] == m[3] {
				cl.ModelClass = header.Qualify(m[2])
			}
		}
		if strings.HasSuffix(cl.ModelClass, ";") && hasLegacy(cl) {
			// os-udpbroadcastrelay on 25.7 names its model with a semicolon inside the
			// quotes: the inherited get and set cannot find it, the actions written
			// here create it themselves and work
			cl.ModelClass, cl.ModelBroken = "", true
		}
		if cl.ModelClass == "" && !hasLegacy(cl) {
			if c := ownModel(cl, code); c != "" {
				cl.ModelClass = header.Qualify(c)
			}
		}
		if cl.ModelClass == "" && hasLegacy(cl) {
			// a controller without $internalModelClass (os-ftp-proxy)
			cl.ModelClass = header.Qualify(instantiatedModel(body))
		}
		if cl.ModelClass == "" && (hasLegacy(cl) || len(cl.bodies) > 0) && strings.Contains(body, "$this->getModel()") {
			// the model of a service controller is the one it activates (26.1:
			// captive portal templates)
			cl.ModelClass = cl.ServiceClass
		}
		out = append(out, cl)
	}
	return out
}

// read fills in what the body of the action shows.
func (a *Action) read(fbody string) {
	name := a.Name
	a.Lines = strings.Count(fbody, "\n") + 1
	a.setsUUID = answerUUIDRe.MatchString(fbody)
	a.CallsParent = parentRe.MatchString(fbody)
	a.ChecksPost = strings.Contains(fbody, "->isPost()")
	a.ChecksGet = strings.Contains(fbody, "->isGet()")
	for _, cm := range callRe.FindAllStringSubmatchIndex(fbody, -1) {
		aOpen := cm[1] - 1
		aClose := php.Match(fbody, aOpen, '(', ')')
		if aClose < 0 {
			continue
		}
		bc := baseCall(fbody[cm[2]:cm[3]], php.SplitArgs(fbody[aOpen+1:aClose]), fbody[:cm[0]])
		if om := outerRe.FindStringSubmatch(fbody[:cm[0]]); om != nil {
			bc.Outer, bc.Direct = om[1], true
		} else if returnRe.MatchString(fbody[:cm[0]]) {
			bc.Direct = true
		} else if !returnKw.MatchString(fbody) {
			bc.NoReturn = true
		}
		a.Calls = append(a.Calls, bc)
	}
	if len(a.Calls) == 0 {
		if bc, ok := legacyCall(name, a.Params, fbody); ok {
			if bc.Func == "addBase" || bc.Func == "setBase" {
				bc.Fills = emptyFills(fbody)
			}
			a.Calls = append(a.Calls, bc)
		}
	}
	if strings.HasPrefix(name, "get") {
		a.Adds = getAdds(fbody)
	}
	switch name {
	case "get":
		a.RespKey = responseKey(fbody)
		if a.RespKey != "" {
			a.Section = sectionGet(fbody)
		}
	case "set":
		a.ReqKey, a.ReqNew = requestKey(fbody)
		a.Answer = setAnswer(fbody)
	}
}

func hasLegacy(cl *Class) bool {
	for _, a := range cl.Actions {
		if len(a.Calls) == 1 && a.Calls[0].Legacy {
			return true
		}
	}
	return false
}

// addsBySetRe: an action that only calls the set action without a uuid
// (os-wireguard's addClientAction).
var addsBySetRe = regexp.MustCompile(`^\{\s*return\s+\$this->(set\w*)Action\(\s*null\s*\)\s*;\s*\}$`)

// delegateAdd reads an add action that only calls its set action without a
// uuid: the same helper call on the same list, as an add. Only a set that
// calls one setBase counts, and only for the add of the same name.
func delegateAdd(add, set *Action) {
	if add == nil || set == nil || len(set.Calls) != 1 || set.Calls[0].Func != "setBase" ||
		!strings.HasPrefix(add.Name, "add") || strings.TrimPrefix(add.Name, "add") != strings.TrimPrefix(set.Name, "set") {
		return
	}
	bc := set.Calls[0]
	bc.Func, bc.Direct = "addBase", false
	add.Calls, add.Lines, add.ChecksPost = []BaseCall{bc}, set.Lines, set.ChecksPost
	add.Calls[0].NoID = !set.setsUUID
}

func lit(s string) (string, bool) {
	if m := litRe.FindStringSubmatch(s); m != nil {
		return m[2], true
	}
	return "", false
}

// baseCall reads one helper call; before is the action's code up to the
// call, where an overlay passed as a variable is assembled.
func baseCall(fn string, args []string, before string) BaseCall {
	bc := BaseCall{Func: fn}
	get := func(i int) (string, bool) {
		if i >= len(args) {
			return "", false
		}
		return lit(args[i])
	}
	ok := true
	switch fn {
	case "getBase", "addBase", "setBase":
		var ok1, ok2 bool
		bc.Key, ok1 = get(0)
		bc.Path, ok2 = get(1)
		ok = ok1 && ok2
	default: // searchBase, delBase, toggleBase: first argument is the path
		bc.Path, ok = get(0)
	}
	if !ok {
		bc.Raw = strings.Join(args, ", ")
	}
	// the overlay argument: addBase($key, $path, $overlay),
	// setBase($key, $path, $uuid, $overlay)
	if i := map[string]int{"addBase": 2, "setBase": 3}[fn]; i > 0 && i < len(args) {
		bc.Overlay = parseOverlay(args[i], before)
	}
	return bc
}

var arrayLitRe = regexp.MustCompile(`(?s)^\s*(?:\[(.*)\]|array\s*\((.*)\))\s*$`)

var varRe = regexp.MustCompile(`^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*$`)

// parseOverlay reads the overlay argument: a PHP array literal of field =>
// value pairs, null, or a variable assembled in the code before the call
// (overlayVar). Anything else: fields unknown.
func parseOverlay(arg, before string) []Overlay {
	m := arrayLitRe.FindStringSubmatch(arg)
	if m == nil {
		if strings.TrimSpace(arg) == "null" {
			return nil
		}
		if v := varRe.FindStringSubmatch(arg); v != nil {
			return overlayVar(v[1], before)
		}
		return []Overlay{{}} // an expression: fields unknown
	}
	return overlayPairs(m[1] + m[2])
}

// overlayVar derives the fields of an overlay variable from the code before
// the call, the way OPNsense's interface controllers build it:
//
//	$overlay = null;            // or [] / array() / an array literal
//	$overlay['laggif'] = $name; // one field per assignment
//
// Every assignment to the variable must have one of these forms, with a
// literal key; otherwise, or when no field is assigned, the fields are
// unknown, and so are any other uses of the variable before the call
// (".=", passing it on, reading it), and the fields of an overlay assembled
// after the action read the request. Overlays built by a helper method are
// not followed. Conditional assignments count: the controller may overwrite the
// field, so it is not the client's to send.
func overlayVar(name, before string) []Overlay {
	q := regexp.QuoteMeta(name)
	// "$x =" and "$x[...] =", but not "==", "=>" or "$x[...] ==="
	assignRe := regexp.MustCompile(`\$` + q + `\s*(\[[^\]]*\])?\s*=([^=>][^;]*);`)
	// an overlay assembled after reading the request may depend on it
	// (os-dnsmasq clears different fields per option type): not one fixed
	// set of fields
	if strings.Contains(before, "->request->") || strings.Contains(before, "getPost(") {
		return []Overlay{{}}
	}
	assigns := assignRe.FindAllStringSubmatch(before, -1)
	// every use of the variable must be one of these assignments (no
	// ".=", no passing it to a function, no reading it)
	if len(regexp.MustCompile(`\$`+q+`\b`).FindAllStringIndex(before, -1)) != len(assigns) {
		return []Overlay{{}}
	}
	var out []Overlay
	seen := map[string]bool{}
	for _, a := range assigns {
		key, rhs := strings.TrimSpace(a[1]), strings.TrimSpace(a[2])
		if key == "" {
			switch {
			case rhs == "null" || rhs == "[]" || regexp.MustCompile(`^array\s*\(\s*\)$`).MatchString(rhs):
				continue
			case arrayLitRe.MatchString(rhs):
				pairs := overlayPairs(arrayLitRe.FindStringSubmatch(rhs)[1] + arrayLitRe.FindStringSubmatch(rhs)[2])
				if len(pairs) == 1 && pairs[0].Field == "" {
					return pairs
				}
				for _, o := range pairs {
					if !seen[o.Field] {
						seen[o.Field] = true
						out = append(out, o)
					}
				}
				continue
			}
			return []Overlay{{}} // assigned from an expression
		}
		field, ok := lit(strings.TrimSpace(key[1 : len(key)-1]))
		if !ok {
			return []Overlay{{}} // computed key
		}
		if seen[field] {
			continue
		}
		seen[field] = true
		out = append(out, overlayValue(field, rhs))
	}
	if len(out) == 0 {
		return []Overlay{{}}
	}
	return out
}

func overlayValue(field, v string) Overlay {
	o := Overlay{Field: field}
	if val, ok := lit(strings.TrimSpace(v)); ok {
		o.Value, o.Literal = val, true
	} else if strings.Contains(v, "->request->") || strings.Contains(v, "getPost(") {
		o.FromRequest = true
	}
	return o
}

// overlayPairs reads the inside of an array literal of field => value.
func overlayPairs(inner string) []Overlay {
	var out []Overlay
	for _, pair := range php.SplitArgs(inner) {
		k, v, ok := strings.Cut(pair, "=>")
		if !ok {
			continue
		}
		field, ok := lit(strings.TrimSpace(k))
		if !ok {
			return []Overlay{{}} // computed keys: fields unknown
		}
		out = append(out, overlayValue(field, v))
	}
	return out
}

// snake converts CamelCase to the URL form the OPNsense router maps back
// (Router::parsePath: ucwords on "_" then strip "_").
func snake(s string) string {
	var b strings.Builder
	rs := []rune(s)
	for i, r := range rs {
		if unicode.IsUpper(r) && i > 0 {
			prev := rs[i-1]
			nextLower := i+1 < len(rs) && unicode.IsLower(rs[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				b.WriteByte('_')
			}
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// LoadAll parses all controllers below appDir/controllers and returns the
// routable API controllers.
func LoadAll(appDir string) ([]*Controller, error) {
	classes := map[string]*Class{}
	root := filepath.Join(appDir, "controllers")
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".php") {
			return err
		}
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(appDir, p)
		for _, c := range ParseFile(string(src), filepath.ToSlash(rel)) {
			classes[strings.ToLower(c.Name)] = c
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, c := range classes {
		resolveKeyed(c, appDir)
	}
	resolveIssued(classes, appDir)
	return Resolve(classes), nil
}

// Route returns the module and controller of the URL an API controller
// class answers on (/api/<module>/<controller>/...): Vendor\Module\Api\NameController;
// ok is false for any other class (base classes, models).
func Route(class string) (module, name string, ok bool) {
	parts := strings.Split(class, `\`)
	if len(parts) != 4 || parts[2] != "Api" || !strings.HasSuffix(parts[3], "Controller") {
		return "", "", false
	}
	return strings.ToLower(parts[1]), snake(strings.TrimSuffix(parts[3], "Controller")), true
}

// Resolve builds routable controllers from parsed classes.
func Resolve(classes map[string]*Class) []*Controller {
	var out []*Controller
	for _, c := range classes {
		module, name, ok := Route(c.Name)
		if c.Abstract || !ok {
			continue
		}
		ctl := &Controller{
			Class:  c.Name,
			File:   c.File,
			Module: module,
			Name:   name,
		}
		// inheritance chain, most specific first
		var chain []*Class
		for cur := c; cur != nil; {
			chain = append(chain, cur)
			ctl.Chain = append(ctl.Chain, cur.Name)
			if cur.Extends == "" {
				break
			}
			next := classes[strings.ToLower(cur.Extends)]
			if next == nil {
				ctl.Chain = append(ctl.Chain, cur.Extends+" (not found)")
				if !strings.HasPrefix(cur.Extends, `OPNsense\Mvc\`) {
					ctl.Gaps = append(ctl.Gaps, gap.New(gap.ParentMissing, "parent class %s not found; inherited actions missing", cur.Extends))
				}
			}
			cur = next
		}
		check, safe := "", false
		actions := map[string]*Action{}
		for i := len(chain) - 1; i >= 0; i-- {
			cl := chain[i]
			if cl.ModelName != "" {
				ctl.ModelName = cl.ModelName
			}
			if cl.ModelClass != "" {
				ctl.ModelClass = cl.ModelClass
			}
			if cl.ServiceClass != "" {
				ctl.ServiceClass = cl.ServiceClass
			}
			ctl.ModelBroken = ctl.ModelBroken || cl.ModelBroken
			if cl.delCheck != "" {
				check = cl.delCheck // the most specific declaration counts
			}
			if cl.safeDelete != nil {
				safe = *cl.safeDelete
			}
			if cl.ServiceEnabled != "" {
				ctl.ServiceEnabled = cl.ServiceEnabled
			}
			if !strings.HasPrefix(cl.Name, `OPNsense\Base\`) {
				ctl.Hooks = append(ctl.Hooks, cl.Hooks...)
				if slices.Contains(cl.Hooks, "setBaseHook") {
					ctl.HookSets, ctl.HookMaySet, ctl.HookFills = cl.HookSets, cl.HookMaySet, cl.HookFills // the most specific override counts
				}
				if slices.Contains(cl.Hooks, "save") {
					ctl.SaveSets = cl.SaveSets
				}
			}
			for k, a := range cl.Actions {
				cp := *a
				base, _, _ := strings.Cut(k, "/")
				if prev, ok := actions[base]; ok {
					cp.Overrides = prev.DeclaredIn
					if prev.DeclaredIn == a.DeclaredIn {
						// the generic action these come from, already merged
						cp.Overrides = prev.Overrides
					}
				}
				actions[k] = &cp
			}
		}
		for _, h := range ctl.Hooks {
			if h == "__call" {
				ctl.Gaps = append(ctl.Gaps, gap.New(gap.MagicCall,
					"the controller answers other action names through __call (%s); more endpoints than these may exist", ctl.Class))
			}
		}
		ctl.DelRefuses = check == checkAlways || check == checkSafeDelete && safe
		for _, a := range actions {
			ctl.Actions = append(ctl.Actions, a)
		}
		sort.Slice(ctl.Actions, func(i, j int) bool {
			a, b := ctl.Actions[i], ctl.Actions[j]
			return a.Name < b.Name || a.Name == b.Name && a.Sub < b.Sub
		})
		out = append(out, ctl)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Module != out[j].Module {
			return out[i].Module < out[j].Module
		}
		return out[i].Name < out[j].Name
	})
	return out
}
