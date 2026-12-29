// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Package model parses OPNsense MVC model XML files and field type classes
// into a language-neutral description.
package model

import (
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/php"
)

// Kind is the structural role of a node.
type Kind string

const (
	KindContainer Kind = "container" // plain nesting element
	KindArray     Kind = "array"     // ArrayField: entries keyed by UUID
	KindField     Kind = "field"     // leaf value
)

// Shape is how a leaf field is represented on read (GET).
type Shape string

const (
	ShapeString  Shape = "string"  // plain string value
	ShapeSelect  Shape = "select"  // {key: {value, selected}} map (list fields)
	ShapeRows    Shape = "rows"    // list of objects (Rows)
	ShapeUnknown Shape = "unknown" // field type could not be resolved
)

// Option is one allowed value of a list field.
type Option struct {
	Value string `json:"value"`
	Label string `json:"label,omitempty"`
	Group string `json:"group,omitempty"`
}

// Node is one element of a model tree.
type Node struct {
	Name     string `json:"name"`
	Kind     Kind   `json:"kind"`
	Type     string `json:"type,omitempty"`      // as written in the XML, e.g. "OptionField", ".\\KeaPoolsField"
	BaseType string `json:"base_type,omitempty"` // resolved core base class, e.g. "BaseListField"
	Shape    Shape  `json:"read_shape,omitempty"`
	Multiple bool   `json:"multiple,omitempty"`
	List     *List  `json:"list,omitempty"`
	Required bool   `json:"required,omitempty"`
	Volatile bool   `json:"volatile,omitempty"`
	// StoredIn: the model says volatile, but own code keeps the value there.
	// Input: volatile, and used while the entry is stored (elsewhere.go).
	StoredIn string `json:"stored_in,omitempty"`
	Input    bool   `json:"input,omitempty"`
	// What the field class does with a value (fieldclass.go): get shows
	// it empty (__toString returns ""), a write is discarded (setValue
	// stores nothing), a write of "" is ignored.
	GetEmpty     bool `json:"get_empty,omitempty"`
	Discards     bool `json:"discards_writes,omitempty"`
	EmptyIgnored bool `json:"empty_ignored,omitempty"`
	// EmptyFilled: for "" the class stores a value of its own
	EmptyFilled bool              `json:"empty_filled,omitempty"`
	Default     *string           `json:"default,omitempty"`
	Options     []Option          `json:"options,omitempty"`
	Props       map[string]string `json:"props,omitempty"` // other scalar settings (Mask, MinimumValue, Separator, ...) that reach the class
	// Rules: what the field's classes check on a non-empty value
	// (validation.go); Checked: the settings these rules account for
	Rules   *Limits  `json:"limits,omitempty"`
	Checked []string `json:"checked,omitempty"`
	// Relations: the entry lists whose entries the field names (Relation)
	Relations []Relation `json:"relations,omitempty"`
	// Rows: the value is a list of objects, not the text the type says
	Rows     *Rows   `json:"rows,omitempty"`
	Children []*Node `json:"children,omitempty"`
	// write: the conversion setValue applies (writeRule), moved into
	// Rules by validation
	write string
	// xmlFilters: the model's <filters> setting (field: PHP pattern), which
	// classes like InterfaceField apply to the entries they offer
	xmlFilters []Filter
	Gaps       []gap.Gap `json:"gaps,omitempty"`
}

// List describes a field whose value is a list of elements: the
// separator that joins them on the wire and whether the firewall keeps the
// order written (a read returns the elements in that order).
type List struct {
	Separator string `json:"separator"`
	Ordered   bool   `json:"ordered"`
}

// Rows describes a field the controller reads and writes as a list of
// objects, in the order written: each is stored as an entry of the list
// Items of the same model, with the members Fields. A member is a plain
// string in both directions, whatever its own type reads like. Every object
// carries every member: the controller refuses one without, and applies no
// default.
type Rows struct {
	Items  string  `json:"items"`
	Fields []*Node `json:"fields"`
}

// Members: the members as the rows show them: plain strings, read as they
// are written, without a default.
func (r *Rows) Members() []*Node {
	out := make([]*Node, len(r.Fields))
	for i, f := range r.Fields {
		m := *f
		m.Shape, m.Default = ShapeString, nil
		m.Gaps = slices.DeleteFunc(slices.Clone(f.Gaps), func(g gap.Gap) bool { return g.Code == gap.CustomReadShape })
		out[i] = &m
	}
	return out
}

// Relation is one list whose entries a field names: model class (dotted, as
// in the XML: "OPNsense.Bind.Domain") and the entry list path within it,
// from a ModelRelationField's XML or from the code of a class that builds
// its options itself (referents.go). A value names an entry by Prefix +
// the entry's Key + Suffix; Key "" is the entry's id (its uuid, or the
// name a list keeps its entries under: an interface assignment's opt1).
// Config instead of Source: a list of the configuration no model serves
// (legacy schedules, revocation lists), by its path there.
type Relation struct {
	Source string `json:"source,omitempty"`
	Items  string `json:"items,omitempty"`
	Config string `json:"config,omitempty"`
	Key    string `json:"key,omitempty"`
	Prefix string `json:"prefix,omitempty"`
	Suffix string `json:"suffix,omitempty"`
	// Filters: entries of the list are offered only when each filter
	// matches (preg_match, any match counts) the value of its field, e.g.
	// os-ndproxy's aliases: type /^[Ee]xternal.*/ (Admits).
	Filters []Filter `json:"filters,omitempty"`
	// FalsePasses: a value PHP reads as false ("", "0", a missing field)
	// passes every filter: a ModelRelationField skips such a filter
	// (`!preg_match(...) && $fieldData != null`). Without it a missing
	// field reads as "0" and is matched (InterfaceField; the other classes
	// that build their options treat "" and "0" alike)
	FalsePasses bool `json:"false_passes,omitempty"`
	// Unreviewed: the code form ("VirtualIPField 87662d...") the relation
	// was described from when nobody reviewed it; a claim once the
	// contract test confirmed it (ADR 0018)
	Unreviewed string `json:"unreviewed,omitempty"`
	// Cache: the field offers a new entry of the list up to this many
	// seconds after it was made: its options come from a configd action
	// that keeps its answer (cache_ttl; a new gateway reaches a rule's
	// gateway after up to 20 s, a new device an assignment after up to 60 s).
	// A write naming it before is refused as not offered
	Cache int `json:"cache,omitempty"`
}

// Filter is one filter of a relation: the field of the related entry, the
// pattern as the model writes it (PHP), and the same in Go regexp syntax
// (NewFilter): Pattern, empty when Go cannot express it; Unless, a leading
// negative lookahead the value must not match. Match tries a value.
type Filter struct {
	Field   string `json:"field"`
	PHP     string `json:"php"`
	Pattern string `json:"pattern,omitempty"`
	Unless  string `json:"unless,omitempty"`
}

// ClassKey is a model class in one spelling, to compare a relation's
// Source with a Model's Class: relations name the class with dots and in
// any case ("OPNsense.quagga.ospf" for OPNsense\Quagga\OSPF), and PHP
// class names are case-insensitive.
func ClassKey(class string) string {
	return strings.ToLower(strings.ReplaceAll(class, ".", `\`))
}

// MountMemory: the mount of a model OPNsense keeps in memory only: the input
// of a tool or an assistant, not configuration.
const MountMemory = ":memory:"

// FormOnly: the model is the input of a tool or an assistant; a set checks it
// and stores nothing. A model without a place in the configuration that has an
// entry list is none: its own code keeps the entries elsewhere (interface
// assignments, API keys).
func (m *Model) FormOnly() bool {
	return m != nil && m.Mount == MountMemory && m.Root != nil && !hasList(m.Root)
}

func hasList(n *Node) bool {
	return n.Kind == KindArray || slices.ContainsFunc(n.Children, hasList)
}

// Model is one parsed model XML.
type Model struct {
	Class       string `json:"class"` // e.g. "OPNsense\\Kea\\KeaDhcpv4"
	File        string `json:"file"`  // relative to the mvc app dir
	Package     string `json:"package,omitempty"`
	Mount       string `json:"mount"` // where it is stored; MountMemory: nowhere
	Version     string `json:"version,omitempty"`
	Description string `json:"description,omitempty"`
	Root        *Node  `json:"root"`
	// Staged: the model holds back writes until the apply endpoint runs
	// (staged.go); nil for most models
	Staged *Staged `json:"staged,omitempty"`
	// FollowUps: activations of other services that collect the model's
	// data through a plugin hook (followup.go)
	FollowUps []FollowUp `json:"follow_ups,omitempty"`
	// Gaps of the whole model: custom-save when its class overrides
	// serializeToConfig (bind domains, os-frr general settings, ...)
	Gaps []gap.Gap `json:"gaps,omitempty"`
}

// ServerSet: the firewall fills the field itself and ignores a value sent
// (UniqueIdField, JsonAuditField), or the field's class
// discards every write (LegacyLinkField). Published as "server_set" in the
// capability data, so consumers need no list of types.
func (n *Node) ServerSet() bool {
	if n == nil {
		return false
	}
	if n.Discards {
		return true
	}
	switch n.BaseType {
	case "UniqueIdField", "JsonAuditField":
		return true
	}
	return false
}

// Numbered: a new entry that does not bring a value gets a number of its own
// (AutoNumberField's applyDefault: the next free one, or the highest plus a
// step). A number sent is checked and stored, on an add and on a set.
func (n *Node) Numbered() bool { return n != nil && n.BaseType == "AutoNumberField" }

// WriteOnly: the field is stored but get returns it empty, because its
// class's __toString returns "" (UpdateOnlyTextField, ApiKeyField).
// Published as "write_only". Search may still return the stored value.
func (n *Node) WriteOnly() bool {
	return n != nil && n.GetEmpty
}

// StaticOptions: Options is the complete list of the values the field
// accepts. Only the core OptionField whose options no class decides at run
// time (gap options-dynamic); every other select field accepts what the
// firewall offers (Limits.Offered). Consumers and the contract test use
// the same rule (the client's Field.StaticOptions).
func (n *Node) StaticOptions() bool {
	return n != nil && n.Type == "OptionField" && len(n.Options) > 0 && !gap.Has(n.Gaps, gap.OptionsDynamic)
}

// Find returns the node at a dotted path below the root ("dnsbl.blocklist").
func (m *Model) Find(path string) *Node {
	n := m.Root
	for _, step := range strings.Split(path, ".") {
		var next *Node
		for _, c := range n.Children {
			if c.Name == step {
				next = c
				break
			}
		}
		if next == nil {
			return nil
		}
		n = next
	}
	return n
}

// TypeIndex resolves field type names to their core base class.
type TypeIndex struct {
	parent map[string]string // lower-case class -> lower-case parent
	names  map[string]string // lower-case class -> class as declared
	// read-shape overrides found in getNodeData/getNodeOptions:
	// "string", "string-unless-multiple" or "custom"
	readOverride map[string]string
	asList       map[string]bool // class default of $internalAsList
	// write-side overrides: class -> methods among setValue, toLegacy,
	// fromLegacy declared in the class itself
	writeOverride map[string]map[string]bool
	// ArrayField subclasses that create their entries as another class
	// (newContainerField): array class -> container class
	container map[string]string
	// per class, only what the class declares itself (fieldclass.go):
	props       map[string]map[string]string // property -> literal default
	toString    map[string]bool              // declares __toString; true: always ""
	nodeData    map[string]bool              // declares getNodeData
	setKind     map[string]string            // declares setValue: setDiscard, ...
	splitSep    map[string]string            // getNodeData splits the value: separator
	setsOptions map[string]bool              // assigns $this->internalOptionList (options decided at run time)
	// code, for the checks (validation.go): class body and method bodies
	// without comments; field classes, validators and the firewall Util
	code        map[string]string
	methodCode  map[string]map[string]string
	validates   map[string]bool // declares getValidators or isValidInput
	callsParent map[string]bool // its getValidators (if any) calls parent::getValidators
	// the plugin hooks (followup.go): functions that serve a hook, and the
	// code of the consumers' functions with what they call
	feeds    []hookFeed
	hookCode map[string]string
	// the backend (backend.go): configd actions defined, device hooks present
	actions map[string]bool
	// actionCache: seconds a configd action keeps its answer (cache_ttl)
	actionCache map[string]int
	hooks       []string
}

var (
	returnStringRe = regexp.MustCompile(`return\s*\(string\)\s*\$this\s*;`)
	returnRe       = regexp.MustCompile(`\breturn\b`)
	nodeFnRe       = regexp.MustCompile(`function\s+(getNodeData|getNodeOptions)\s*\([^)]*\)[^{]*\{`)
	ownCallRe      = regexp.MustCompile(`\$this->\w+\s*\(`)
	ownSetRe       = regexp.MustCompile(`\$this->(\w+)\s*(?:\[[^\]]*\]\s*)*(?:[-+.*/?]{0,2}=)[^=>]`)
	asListRe       = regexp.MustCompile(`\$internalAsList\s*=\s*(true|false)`)
	setOptionsRe   = regexp.MustCompile(`\$this->internalOptionList\s*(?:\[[^\]]*\])?\s*=[^=]`)
	writeFnRe      = regexp.MustCompile(`function\s+(setValue|toLegacy|fromLegacy)\s*\(`)
	newContainerRe = regexp.MustCompile(`function\s+newContainerField\s*\([^)]*\)[^{]*\{[^}]*\bnew\s+([\\\w]+)\s*\(`)
	saveFnRe       = regexp.MustCompile(`function\s+serializeToConfig\s*\(`)
	initFnRe       = regexp.MustCompile(`function\s+init\s*\(`)
)

// the core defaults; overrides below them change the read shape
var defaultShapeClasses = map[string]bool{
	baseNS + "basefield": true, baseNS + "baselistfield": true, baseNS + "basesetfield": true,
}

// ordersOptions: the body of fn only arranges the options and hands on what the
// parent class reads (ModelRelationField, JsonKeyValueStoreField): its one
// return is the parent's, it calls no method of its own and sets nothing but the
// option list. The read shape is then the parent's.
func ordersOptions(body, fn string) bool {
	if len(returnRe.FindAllStringIndex(body, -1)) != 1 || !regexp.MustCompile(`return\s+parent::`+fn+`\(\s*\)\s*;`).MatchString(body) || ownCallRe.MatchString(body) {
		return false
	}
	for _, m := range ownSetRe.FindAllStringSubmatch(body, -1) {
		if m[1] != "internalOptionList" {
			return false
		}
	}
	return true
}

// readOverrideOf classifies the getNodeData/getNodeOptions bodies of a class.
func readOverrideOf(src string) string {
	kind := ""
	for _, loc := range nodeFnRe.FindAllStringSubmatchIndex(src, -1) {
		end := php.Match(src, loc[1]-1, '{', '}')
		if end < 0 {
			end = len(src) - 1
		}
		body := src[loc[1]-1 : end+1]
		if ordersOptions(body, src[loc[2]:loc[3]]) {
			continue
		}
		// only a literal `return (string)$this;` proves a string; using
		// (string)$this elsewhere (e.g. inside explode) proves nothing
		strReturns := len(returnStringRe.FindAllStringIndex(body, -1))
		allReturns := len(returnRe.FindAllStringIndex(body, -1))
		switch {
		case strReturns > 0 && strings.Contains(body, "internalMultiSelect"):
			kind = "string-unless-multiple"
		case strReturns > 0 && strReturns == allReturns:
			if kind == "" {
				kind = "string"
			}
		default:
			if kind == "" {
				kind = "custom"
			}
		}
	}
	return kind
}

// BuildTypeIndex scans all FieldTypes/*.php below modelsDir.
func BuildTypeIndex(modelsDir string) (*TypeIndex, error) {
	idx := &TypeIndex{parent: map[string]string{}, names: map[string]string{},
		readOverride: map[string]string{}, asList: map[string]bool{},
		writeOverride: map[string]map[string]bool{}, container: map[string]string{},
		props: map[string]map[string]string{}, toString: map[string]bool{}, nodeData: map[string]bool{},
		setKind: map[string]string{}, splitSep: map[string]string{}, setsOptions: map[string]bool{},
		code: map[string]string{}, methodCode: map[string]map[string]string{}, validates: map[string]bool{}, callsParent: map[string]bool{}}
	// BaseModel: which value of a field its checks see (validation.go)
	if err := idx.readCode(filepath.Join(modelsDir, "OPNsense", "Base", "BaseModel.php")); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	// the authentication servers AuthenticationServerField lists
	if err := idx.readCode(filepath.Join(filepath.Dir(modelsDir), "library", "OPNsense", "Auth", "AuthenticationFactory.php")); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	// the model code the backend relies on: gateways.list, the IPsec VTIs
	for _, f := range []string{"Routing/Gateways.php", "Routing/GatewayGroups.php", "IPsec/Swanctl.php"} {
		if err := idx.readCode(filepath.Join(modelsDir, "OPNsense", filepath.FromSlash(f))); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	if err := idx.readBackend(filepath.Join(filepath.Dir(modelsDir), BackendDir)); err != nil {
		return nil, err
	}
	// the firewall's Util, which some field classes check with
	if err := idx.readCode(filepath.Join(filepath.Dir(modelsDir), "library", "OPNsense", "Firewall", "Util.php")); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	err := filepath.WalkDir(modelsDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".php") {
			return err
		}
		switch filepath.Base(filepath.Dir(p)) {
		case "Validators":
			return idx.readCode(p)
		case "FieldTypes":
		default:
			return nil
		}
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		// comments never count, and every rule reads the body of its own
		// class (a file can hold several, e.g. NetworkInterfaceField.php)
		code := php.StripComments(string(src))
		h := php.ParseHeader(code)
		for _, c := range php.Classes(code, h) {
			key := strings.ToLower(c.Name)
			idx.names[key] = c.Name
			idx.addCode(key, c.Body)
			for _, w := range writeFnRe.FindAllStringSubmatch(c.Body, -1) {
				if idx.writeOverride[key] == nil {
					idx.writeOverride[key] = map[string]bool{}
				}
				idx.writeOverride[key][w[1]] = true
			}
			if m := newContainerRe.FindStringSubmatch(c.Body); m != nil {
				idx.container[key] = strings.ToLower(h.Qualify(m[1]))
			}
			idx.props[key] = props(c.Body)
			idx.setsOptions[key] = setOptionsRe.MatchString(c.Body)
			ms := methods(c.Body)
			if b, ok := ms["__tostring"]; ok {
				idx.toString[key] = emptyStringRe.MatchString(b)
			}
			if b, ok := ms["setvalue"]; ok {
				idx.setKind[key] = setValueKind(b)
			}
			if b, ok := ms["getnodedata"]; ok {
				idx.nodeData[key] = true
				if sep, ok := splitListSep(b); ok {
					idx.splitSep[key] = sep
				}
			}
			if c.Extends == "" {
				continue // root class (BaseField)
			}
			idx.parent[key] = strings.ToLower(c.Extends)
			if ov := readOverrideOf(c.Body); ov != "" && !defaultShapeClasses[key] {
				idx.readOverride[key] = ov
				if _, ok := idx.splitSep[key]; ok {
					idx.readOverride[key] = "split-list"
				}
			}
			if m := asListRe.FindStringSubmatch(c.Body); m != nil {
				idx.asList[key] = m[1] == "true"
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// what a delete does (deletes.go): the controllers' code and the model
	// classes it calls
	for _, dir := range []string{filepath.Join(filepath.Dir(modelsDir), "controllers"), modelsDir} {
		err = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if os.IsNotExist(err) && p == dir {
				return filepath.SkipDir
			}
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".php") {
				return err
			}
			switch filepath.Base(filepath.Dir(p)) {
			case "FieldTypes", "Validators":
				return nil
			}
			return idx.readCode(p)
		})
		if err != nil {
			return nil, err
		}
	}
	return idx, nil
}

const baseNS = `opnsense\base\fieldtypes\`

// readCode records the classes of a PHP file outside FieldTypes.
func (t *TypeIndex) readCode(path string) error {
	src, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	code := php.StripComments(string(src))
	h := php.ParseHeader(code)
	for _, c := range php.Classes(code, h) {
		t.addCode(strings.ToLower(c.Name), c.Body)
	}
	return nil
}

// addCode records a class's code for the checks.
func (t *TypeIndex) addCode(key, body string) {
	ms := methods(body)
	t.code[key] = body
	t.methodCode[key] = ms
	gv, ok := ms["getvalidators"]
	t.validates[key] = ok || ms["isvalidinput"] != ""
	t.callsParent[key] = !ok || parentValidatorsRe.MatchString(gv)
}

var parentValidatorsRe = regexp.MustCompile(`(?i)parent::getValidators\s*\(`)

// Resolve maps a type attribute (relative to the model's namespace) to the
// chain of classes up to a core base class.
func (t *TypeIndex) Resolve(typeAttr, modelNS string) []string {
	var cls string
	switch {
	case strings.HasPrefix(typeAttr, `.\`):
		cls = modelNS + `\FieldTypes\` + typeAttr[2:]
	case strings.HasPrefix(typeAttr, `\`):
		cls = typeAttr[1:]
	case strings.Contains(typeAttr, `\`):
		cls = typeAttr
	default:
		cls = `OPNsense\Base\FieldTypes\` + typeAttr
	}
	key := strings.ToLower(cls)
	chain := []string{key}
	for i := 0; i < 20; i++ {
		p, ok := t.parent[key]
		if !ok {
			break
		}
		chain = append(chain, p)
		key = p
	}
	return chain
}

// writeRule: how the field's class chain converts a value written through
// the API (setValue below BaseField). Each class that declares setValue
// must have a reviewed form (writers); their conversions compose, and at
// most one may change the value. Otherwise the stored value may differ
// from the request in ways the data cannot describe: the gap custom-write.
func (t *TypeIndex) writeRule(chain []string) (string, *gap.Gap) {
	var rule string
	for _, c := range chain {
		if c == baseNS+"basefield" {
			break
		}
		if !t.writeOverride[c]["setValue"] {
			continue
		}
		if t.setKind[c] == setDiscard {
			return "", nil // nothing is stored: server_set, not a conversion
		}
		w, ok := writers[c]
		form := t.form(c, w.checker())
		r, known := w.forms[form]
		switch {
		case !ok || !known:
			g := gap.New(gap.CustomWrite, "setValue in %s (form %s, not reviewed) converts or normalizes the value; the stored value may differ from the request", t.baseName(c), form)
			return "", &g
		case r.write != "" && rule != "":
			g := gap.New(gap.CustomWrite, "setValue in %s converts the value after another class did; the data describes one conversion", t.baseName(c))
			return "", &g
		case r.write != "":
			rule = r.write
		}
	}
	return rule, nil
}

// writer: the reviewed forms of a class's setValue and what each does to
// a string written through the API (the SimpleXMLElement branches serve
// the configuration loader, not the API).
type writer struct{ forms map[string]writeForm }

type writeForm struct {
	write string // a Write value, "" for none
	note  string // where it was reviewed (for the reader)
}

func (w writer) checker() *checker { return &checker{methods: []string{"setvalue"}} }

// writers by class; tools: TestForms lists the forms of every release
// below OPNSENSE_FORMS.
var writers = map[string]writer{
	baseNS + "networkfield": {map[string]writeForm{
		"7db2fa6a68e9d40d": {WriteLowerTrim, "25.7-26.7.10"}}},
	baseNS + "hostnamefield": {map[string]writeForm{
		"ce75fd7c881582d1": {WriteTrim, "25.7-26.7.10"}}},
	baseNS + "macaddressfield": {map[string]writeForm{
		"67e4acb4e04e82b8": {WriteTrim, "25.7-26.7.10"}}},
	baseNS + "ipportfield": {map[string]writeForm{
		"079269b5434c8766": {WriteTrim, "25.7-26.7.10"}}},
	// lower case and trimmed when "any" or a service name: the union
	// ["any"] + names drops the first name up to 26.7.5, as the
	// derivation of Format.Services does (anyUnionRe); from 26.7.8 a
	// value naming an existing port alias is stored as written
	// (Util::isPortAlias), which only the firewall's aliases decide: a
	// read-back that differs then is reported, not explained
	baseNS + "portfield": {map[string]writeForm{
		"9f904008f0bdfa13": {WritePort, "25.7-26.1.2"},
		"71a339c3b5003004": {WritePort, "26.1.3-26.7.5 (array_keys)"},
		"07fe2741d54b5f6d": {WritePort, "26.7.6-26.7.7 (isset)"},
		"86323d2c537d4787": {WritePort, "26.7.8-26.7.10 (port aliases as written)"}}},
	// these convert only the configuration loader's SimpleXMLElement
	`opnsense\dnsmasq\fieldtypes\hostnamefield`: {map[string]writeForm{
		"e5fd670e397e34f0": {"", "25.7.6-26.7.10 (legacy XML only)"}}},
	`opnsense\firewall\fieldtypes\portmappedfield`: {map[string]writeForm{
		"30527a4c6b19cd19": {"", "26.1-26.7.10 (SimpleXMLElement only)"}}},
	`opnsense\firewall\fieldtypes\networkmappedfield`: {map[string]writeForm{
		"4615f01c0ee31b8e": {"", "26.1-26.7.10 (SimpleXMLElement only)"}}},
	`opnsense\auth\fieldtypes\privfield`: {map[string]writeForm{
		"a9912ea7d6434612": {"", "25.7-26.7.10 (SimpleXMLElement only)"}}},
	`opnsense\auth\fieldtypes\memberfield`: {map[string]writeForm{
		"9fce8470727c1398": {"", "25.7-26.7.10 (SimpleXMLElement only)"}}},
}

// saveGap: an ArrayField whose entries are stored through their own
// conversion (toLegacy/fromLegacy in the array class or the container class
// it creates), as the interface assignments are.
func (t *TypeIndex) saveGap(chain []string) *gap.Gap {
	for _, c := range chain {
		if c == baseNS+"arrayfield" {
			break
		}
		for _, cls := range []string{c, t.container[c]} {
			if ov := t.writeOverride[cls]; ov["toLegacy"] || ov["fromLegacy"] {
				g := gap.New(gap.CustomSave, "entries are stored through toLegacy/fromLegacy in %s; values may be changed or dropped depending on other fields", t.baseName(cls))
				return &g
			}
		}
	}
	return nil
}

func (t *TypeIndex) baseName(key string) string {
	if n, ok := t.names[key]; ok {
		key = n
	}
	return key[strings.LastIndex(key, `\`)+1:]
}

// readShape applies class overrides (getNodeData/getNodeOptions) and the
// AsList default to the shape derived from the base class.
func (t *TypeIndex) readShape(chain []string, base string, shape Shape, multiple bool, xmlAsList string) (Shape, *gap.Gap) {
	for _, c := range chain {
		if defaultShapeClasses[c] {
			break
		}
		switch t.readOverride[c] {
		case "string":
			return ShapeString, nil
		case "string-unless-multiple":
			if multiple {
				return ShapeSelect, nil
			}
			return ShapeString, nil
		case "split-list":
			return ShapeSelect, nil
		case "custom":
			g := gap.New(gap.CustomReadShape, "custom getNodeData/getNodeOptions in %s; read shape may differ", t.baseName(c))
			return shape, &g
		}
	}
	if base == "BaseSetField" {
		if t.isAsList(chain, xmlAsList) {
			return ShapeSelect, nil
		}
		return ShapeString, nil
	}
	return shape, nil
}

// isAsList: a set field that holds a list ($internalAsList of the class,
// <AsList> in the model).
func (t *TypeIndex) isAsList(chain []string, xmlAsList string) bool {
	asList := false
	for _, c := range chain {
		if v, ok := t.asList[c]; ok {
			asList = v
			break
		}
	}
	switch strings.ToUpper(xmlAsList) {
	case "Y":
		asList = true
	case "N":
		asList = false
	}
	return asList
}

// prop is the default of a property, from the most specific class of the
// chain that declares it.
func (t *TypeIndex) prop(chain []string, name string) (string, bool) {
	for _, c := range chain {
		if v, ok := t.props[c][name]; ok {
			return v, true
		}
	}
	return "", false
}

// list derives whether a field's value is a list, its separator and
// whether the order written is kept:
//   - a multiple option or relation field: comma, order of the options
//     (a relation field with <Sorted>Y</Sorted> keeps the stored order);
//   - a getNodeData of the form "foreach explode(sep, value) as x:
//     result[x] = [value => x, selected => 1]" (first such override in
//     the chain): sep, stored order;
//   - a set field with AsList: <FieldSeparator>, else the class's
//     $internalFieldSeparator, stored order.
func (t *TypeIndex) list(chain []string, n *Node) *List {
	if n.Multiple && n.BaseType == "BaseListField" {
		sorted := strings.EqualFold(n.Props["Sorted"], "Y") && slices.Contains(chain, baseNS+"modelrelationfield")
		return &List{Separator: ",", Ordered: sorted}
	}
	for _, c := range chain {
		if defaultShapeClasses[c] {
			break
		}
		if !t.nodeData[c] {
			continue
		}
		sep, ok := t.splitSep[c]
		if !ok {
			return nil // another getNodeData decides
		}
		if strings.HasPrefix(sep, "$this->") {
			if sep, ok = t.prop(chain, strings.TrimPrefix(sep, "$this->")); !ok {
				return nil
			}
		}
		if sep == "" {
			return nil
		}
		return &List{Separator: sep, Ordered: true}
	}
	if n.BaseType == "BaseSetField" && t.isAsList(chain, n.Props["AsList"]) {
		sep, ok := n.Props["FieldSeparator"], n.Props["FieldSeparator"] != ""
		if !ok {
			sep, ok = t.prop(chain, "internalFieldSeparator")
		}
		if !ok || sep == "" {
			sep = ","
		}
		return &List{Separator: sep, Ordered: true}
	}
	return nil
}

// readWrite derives get_empty, discards, empty_ignored and empty_filled:
// the most specific class of the chain (below BaseField) that declares the
// method decides.
func (t *TypeIndex) readWrite(chain []string, n *Node) {
	for _, c := range chain {
		if c == baseNS+"basefield" || t.nodeData[c] {
			break // getNodeData of its own: __toString is not the read path
		}
		if empty, ok := t.toString[c]; ok {
			n.GetEmpty = empty
			break
		}
	}
	for _, c := range chain {
		if c == baseNS+"basefield" {
			break
		}
		if k, ok := t.setKind[c]; ok {
			n.Discards = k == setDiscard
			n.EmptyIgnored = k == setEmptyIgnored
			n.EmptyFilled = k == setEmptyFilled
			break
		}
	}
}

// classify picks base type and read shape from a resolved chain.
func (t *TypeIndex) classify(chain []string) (base string, shape Shape, isArray bool, known bool) {
	last := chain[len(chain)-1]
	known = strings.HasPrefix(last, baseNS) && strings.EqualFold(t.baseName(last), "basefield")
	for _, c := range chain {
		switch c {
		case baseNS + "arrayfield":
			return "ArrayField", "", true, true
		case baseNS + "baselistfield":
			return "BaseListField", ShapeSelect, false, true
		case baseNS + "basesetfield":
			return "BaseSetField", ShapeString, false, true
		}
	}
	if known {
		// first core class in the chain is the most specific known type
		for _, c := range chain {
			if strings.HasPrefix(c, baseNS) {
				return t.baseName(c), ShapeString, false, true
			}
		}
	}
	return "", ShapeUnknown, false, false
}

// xml tree with attributes and children
type xnode struct {
	XMLName  xml.Name
	Attrs    []xml.Attr `xml:",any,attr"`
	Text     string     `xml:",chardata"`
	Children []xnode    `xml:",any"`
}

func (x *xnode) attr(name string) string {
	v, _ := x.lookupAttr(name)
	return v
}

// lookupAttr tells an empty attribute (value="") from a missing one.
func (x *xnode) lookupAttr(name string) (string, bool) {
	for _, a := range x.Attrs {
		if a.Name.Local == name {
			return a.Value, true
		}
	}
	return "", false
}

func (x *xnode) child(name string) *xnode {
	for i := range x.Children {
		if x.Children[i].XMLName.Local == name {
			return &x.Children[i]
		}
	}
	return nil
}

// leaf-level settings elements of a field (not child nodes)
var fieldSettings = map[string]bool{}

func init() {
	for _, s := range []string{"Default", "Required", "OptionValues", "Mask", "ValidationMessage",
		"Multiple", "MinimumValue", "MaximumValue", "BlankDesc", "Constraints", "AsList",
		"FieldSeparator", "Model", "Source", "Items", "NetMaskAllowed", "NetMaskRequired",
		"AddressFamily", "WildcardEnabled", "IsDNSName", "IpAllowed", "HostWildcardAllowed",
		"FqdnWildcardAllowed", "ZoneRootAllowed", "Strict", "EnableWellKnown", "Lowercase",
		"ChangeCase", "Type", "Filters", "OptionsFromConfig", "ConfigdPopulateAct",
		"ConfigdPopulateTTL", "SourceField", "SourceFile", "SelectAll", "AllowDynamic",
		"AddParentInterfaces", "Sorted", "AllowNonAscii", "LocalOnly", "Protocols",
		"Initial", "ValidationMessages", "AllowRange", "Separator", "EnableRanges",
		"PrefixLengthMin", "PrefixLengthMax"} {
		fieldSettings[s] = true
	}
}

// Parse reads one model XML file. relFile is used for provenance only.
func Parse(r io.Reader, relFile string, types *TypeIndex) (*Model, error) {
	var root xnode
	if err := xml.NewDecoder(r).Decode(&root); err != nil {
		return nil, fmt.Errorf("%s: %w", relFile, err)
	}
	if root.XMLName.Local != "model" {
		return nil, nil // not a model (ACL, Menu, ...)
	}
	m := &Model{File: relFile}
	if c := root.child("mount"); c != nil {
		m.Mount = strings.TrimSpace(c.Text)
	}
	if c := root.child("version"); c != nil {
		m.Version = strings.TrimSpace(c.Text)
	}
	if c := root.child("description"); c != nil {
		m.Description = strings.TrimSpace(c.Text)
	}
	// models/OPNsense/Kea/KeaDhcpv4.xml -> OPNsense\Kea\KeaDhcpv4
	rel := strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(relFile), "models/"), ".xml")
	m.Class = strings.ReplaceAll(rel, "/", `\`)
	ns := m.Class[:strings.LastIndex(m.Class, `\`)]
	m.Root = &Node{Name: "", Kind: KindContainer}
	if items := root.child("items"); items != nil {
		for i := range items.Children {
			m.Root.Children = append(m.Root.Children, convert(&items.Children[i], ns, types))
		}
	}
	ownSource(m.Root, m.Class)
	return m, nil
}

// convertChildren adds the structural children of a container or array.
// The rule is structural, not list-based: an element with a type attribute
// is always a field; an element without type and without children is
// never a field or section but a setting of its parent (e.g. <Default> of
// an ArrayField). A setting that is not known is reported, so a new
// upstream keyword cannot silently become a field or vanish.
func convertChildren(n *Node, x *xnode, ns string, types *TypeIndex) {
	for i := range x.Children {
		c := &x.Children[i]
		name := c.XMLName.Local
		if c.attr("type") == "" && len(c.Children) == 0 {
			if !fieldSettings[name] {
				n.Gaps = append(n.Gaps, gap.New(gap.UnknownSetting, "element <%s> without type and children is not a known setting", name))
			}
			continue
		}
		if c.attr("type") == "" && fieldSettings[name] && n.Kind == KindArray {
			continue // structured setting of the array (e.g. OptionValues-like)
		}
		n.Children = append(n.Children, convert(c, ns, types))
	}
}

func convert(x *xnode, ns string, types *TypeIndex) *Node {
	n := &Node{Name: x.XMLName.Local}
	typ := x.attr("type")
	if x.attr("volatile") == "true" {
		n.Volatile = true
	}
	if typ == "" {
		n.Kind = KindContainer
		convertChildren(n, x, ns, types)
		return n
	}
	n.Type = typ
	chain := types.Resolve(typ, ns)
	base, shape, isArray, known := types.classify(chain)
	n.BaseType = base
	if isArray {
		n.Kind = KindArray
		if g := types.saveGap(chain); g != nil {
			n.Gaps = append(n.Gaps, *g)
		}
		convertChildren(n, x, ns, types)
		return n
	}
	if typ == "ContainerField" || base == "ContainerField" {
		n.Kind = KindContainer
		convertChildren(n, x, ns, types)
		return n
	}
	n.Kind = KindField
	n.Shape = shape
	if !known {
		n.Gaps = append(n.Gaps, gap.New(gap.FieldTypeUnresolved, "field type %s not resolved to a core base class", typ))
	}
	for i := range x.Children {
		c := &x.Children[i]
		name := c.XMLName.Local
		val := strings.TrimSpace(c.Text)
		switch name {
		case "Required":
			n.Required = strings.EqualFold(val, "Y")
		case "Multiple":
			n.Multiple = strings.EqualFold(val, "Y")
		case "Default":
			v := val
			n.Default = &v
		case "OptionValues":
			n.Options = options(c)
		case "AsList":
			setProp(n, name, val)
		case "Constraints":
			// rules over several fields or entries (SetIfConstraint,
			// UniqueConstraint, ...): what they need is not derived
			setProp(n, name, "(structured)")
			var kinds []string
			for j := range c.Children {
				if t := c.Children[j].child("type"); t != nil {
					kinds = append(kinds, strings.TrimSpace(t.Text))
				} else {
					kinds = append(kinds, c.Children[j].XMLName.Local)
				}
			}
			slices.Sort(kinds)
			n.Gaps = append(n.Gaps, gap.New(gap.ModelValidation, "the model's Constraints (%s) check it with other fields or entries; a value valid on its own may be refused", strings.Join(slices.Compact(kinds), ", ")))
		case "Model":
			setProp(n, name, "(structured)")
			for j := range c.Children {
				t := &c.Children[j]
				src, items := t.child("source"), t.child("items")
				if src != nil && items != nil {
					rel := Relation{Source: strings.TrimSpace(src.Text), Items: strings.TrimSpace(items.Text), FalsePasses: true}
					if fs := t.child("filters"); fs != nil {
						for k := range fs.Children {
							f := &fs.Children[k]
							php := strings.TrimSpace(f.Text)
							rel.Filters = append(rel.Filters, NewFilter(f.XMLName.Local, php))
						}
						slices.SortFunc(rel.Filters, func(a, b Filter) int { return strings.Compare(a.Field, b.Field) })
					}
					n.Relations = append(n.Relations, rel)
				}
			}
		default:
			if strings.EqualFold(name, "filters") {
				for k := range c.Children {
					f := &c.Children[k]
					n.xmlFilters = append(n.xmlFilters, NewFilter(f.XMLName.Local, strings.TrimSpace(f.Text)))
				}
				slices.SortFunc(n.xmlFilters, func(a, b Filter) int { return strings.Compare(a.Field, b.Field) })
			}
			if len(c.Children) == 0 {
				setProp(n, name, val)
			} else {
				setProp(n, name, "(structured)")
			}
		}
	}
	if known {
		var g *gap.Gap
		n.Shape, g = types.readShape(chain, base, n.Shape, n.Multiple, n.Props["AsList"])
		if g != nil {
			n.Gaps = append(n.Gaps, *g)
		}
		var g2 *gap.Gap
		if n.write, g2 = types.writeRule(chain); g2 != nil {
			n.Gaps = append(n.Gaps, *g2)
		}
		n.List = types.list(chain, n)
		types.readWrite(chain, n)
		if n.Default == nil {
			// the field class's own default ($internalDefaultValue,
			// e.g. "0" of BooleanField); BaseField's "" is no default
			if v, ok := types.prop(chain, "internalDefaultValue"); ok && v != "" {
				n.Default = &v
			}
		}
		// a class that makes its fields required ($internalIsRequired,
		// e.g. the IPsec CharonLogLevelField)
		if v, _ := types.prop(chain, "internalIsRequired"); v == "true" && !n.Required {
			n.Required = true
		}
		if c, ok := types.runtimeOptions(chain); ok && n.Options != nil {
			n.Gaps = append(n.Gaps, gap.New(gap.OptionsDynamic, "%s sets the options at run time; the listed ones may not be offered", c))
		}
		types.relations(chain, n)
		types.validation(chain, n)
	}
	if base == "BaseListField" && n.Options == nil && n.Type == "OptionField" {
		n.Gaps = append(n.Gaps, gap.New(gap.OptionsDynamic, "OptionField without static OptionValues"))
	}
	if g := invalidDefault(n); g != nil {
		n.Gaps = append(n.Gaps, *g)
	}
	return n
}

// runtimeOptions: a class of the chain below the core list classes
// assigns the option list itself (from the backend, the configuration,
// a cache), so options from the model XML are not what the firewall
// offers. Returns the class name.
func (t *TypeIndex) runtimeOptions(chain []string) (string, bool) {
	for _, c := range chain {
		if c == baseNS+"optionfield" || c == baseNS+"baselistfield" {
			break
		}
		if t.setsOptions[c] {
			return t.baseName(c), true
		}
	}
	return "", false
}

// invalidDefault: the model's default is not a value the field accepts
// (an upstream model error, e.g. Default "udp" with the options udp4 and
// tcp4, or "N" for a boolean). The firewall still fills it into a new
// entry, where it reads as nothing selected and is refused on save.
// Checked where the valid values are known: booleans and option fields
// whose options are not decided at run time.
func invalidDefault(n *Node) *gap.Gap {
	if n.Default == nil || *n.Default == "" || n.Kind != KindField {
		return nil
	}
	var valid []string
	switch {
	case n.BaseType == "BooleanField":
		valid = []string{"0", "1"}
	case n.BaseType == "BaseListField" && len(n.Options) > 0 && !gap.Has(n.Gaps, gap.OptionsDynamic):
		for _, o := range n.Options {
			valid = append(valid, o.Value)
		}
	default:
		return nil
	}
	items := []string{*n.Default}
	if n.Multiple {
		sep := ","
		if n.List != nil && n.List.Separator != "" {
			sep = n.List.Separator
		}
		items = strings.Split(*n.Default, sep)
	}
	for _, it := range items {
		if !slices.Contains(valid, it) {
			g := gap.New(gap.InvalidDefault, "default %q is not a valid value for %s (upstream model error)", *n.Default, n.Type)
			return &g
		}
	}
	return nil
}

func setProp(n *Node, k, v string) {
	if n.Props == nil {
		n.Props = map[string]string{}
	}
	n.Props[k] = v
}

func options(x *xnode) []Option {
	var out []Option
	var walk func(x *xnode, group string)
	walk = func(x *xnode, group string) {
		for i := range x.Children {
			c := &x.Children[i]
			if len(c.Children) > 0 {
				g := c.attr("label")
				if g == "" {
					g = c.XMLName.Local
				}
				walk(c, g)
				continue
			}
			// as BaseListField: the value attribute when present, even
			// empty (<default value="">Default</default> is the key ""),
			// else the element name
			v, ok := c.lookupAttr("value")
			if !ok {
				v = c.XMLName.Local
			}
			out = append(out, Option{Value: v, Label: strings.TrimSpace(c.Text), Group: group})
		}
	}
	walk(x, "")
	return out
}

// LoadAll parses every model XML below appDir/models.
func LoadAll(appDir string) ([]*Model, *TypeIndex, error) {
	modelsDir := filepath.Join(appDir, "models")
	types, err := BuildTypeIndex(modelsDir)
	if err != nil {
		return nil, nil, err
	}
	var out []*Model
	err = filepath.WalkDir(modelsDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".xml") {
			return err
		}
		rel, _ := filepath.Rel(appDir, p)
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		m, err := Parse(f, rel, types)
		if err != nil {
			return err
		}
		if m != nil {
			// the model class lives next to its XML (Domain.xml, Domain.php)
			if raw, err := os.ReadFile(strings.TrimSuffix(p, ".xml") + ".php"); err == nil {
				src := php.StripComments(string(raw))
				if saveFnRe.MatchString(src) {
					m.Gaps = append(m.Gaps, gap.New(gap.CustomSave, "%s overrides serializeToConfig; saving runs own code (values may be changed, computed or written elsewhere)", m.Class))
				}
				if ms := methods(src); ms["performvalidation"] != "" {
					modelValidation(m, validationCode(ms))
				}
				if initFnRe.MatchString(src) {
					// e.g. OPNsense\Core\InitialSetup loads every value from
					// the rest of the configuration on each read
					m.Gaps = append(m.Gaps, gap.New(gap.CustomSave, "%s overrides init; values read may be set by its own code (loaded from elsewhere or derived), not the ones stored", m.Class))
				}
			}
			out = append(out, m)
		}
		return nil
	})
	for _, m := range out {
		reviewVolatile(m, types)
		m.Staged = types.stagedFor(m)
		m.FollowUps = types.followUpsFor(m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Class < out[j].Class })
	return out, types, err
}

// names a model's performValidation may refer to a field by: a property
// access ($rule->icmptype, $node->{'max-src-conn'}) that is not a method
// call, or a string literal ('statetimeout' in a list of field names, a
// case 'type': of a switch over the nodes, the end of a message's path
// as in $ref . ".time_period").
var (
	accessRe   = regexp.MustCompile(`->\s*(\w+)\s*(\()?`)
	braceRe    = regexp.MustCompile(`->\s*\{\s*['"]([\w-]+)['"]\s*\}`)
	thisCallRe = regexp.MustCompile(`\$this\s*->\s*(\w+)\s*\(`)
	literalRe  = regexp.MustCompile(`'\.?([\w-]+)'|"\.?([\w-]+)"`)
)

// validationCode: performValidation with the bodies of the class's own
// methods it calls ($this->checkLayer4Matchers($messages), as os-caddy),
// transitively.
func validationCode(ms map[string]string) string {
	seen := map[string]bool{}
	var b strings.Builder
	var add func(name string)
	add = func(name string) {
		if seen[name] || ms[name] == "" {
			return
		}
		seen[name] = true
		b.WriteString(ms[name])
		for _, x := range thisCallRe.FindAllStringSubmatch(ms[name], -1) {
			add(strings.ToLower(x[1]))
		}
	}
	add("performvalidation")
	return b.String()
}

// modelValidation marks every field of m whose name the model's own
// performValidation (body) mentions with the gap model-validation. Names
// are matched without their path, so a field of the same name elsewhere
// in the model is marked as well: the gap says "may", never "does".
func modelValidation(m *Model, body string) {
	names := map[string]bool{}
	for _, x := range accessRe.FindAllStringSubmatch(body, -1) {
		if x[2] == "" {
			names[x[1]] = true
		}
	}
	for _, x := range braceRe.FindAllStringSubmatch(body, -1) {
		names[x[1]] = true
	}
	for _, x := range literalRe.FindAllStringSubmatch(body, -1) {
		names[x[1]+x[2]] = true
	}
	var walk func(n *Node)
	walk = func(n *Node) {
		for _, c := range n.Children {
			if c.Kind == KindField && names[c.Name] && !gap.Has(c.Gaps, gap.ModelValidation) {
				c.Gaps = append(c.Gaps, gap.New(gap.ModelValidation, "performValidation of %s checks it with other fields; a value valid on its own may be refused or changed", m.Class))
			}
			walk(c)
		}
	}
	walk(m.Root)
}
