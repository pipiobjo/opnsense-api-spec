// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Field probes (ADR 0017): every claim the data makes about a field's
// values is tried on the firewall. Each probe is a value with the verdict
// the data predicts; the firewall's verdict must be the same, and a value
// it accepts must read back as sent.

package verify

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/gap"
	"github.com/pipiobjo/opnsense-api-spec/internal/ir"
	"github.com/pipiobjo/opnsense-api-spec/internal/model"
)

// Claim names what a probe tries. The same names count the claims in a
// report (Result.Claims).
type Claim string

const (
	ClaimOption     Claim = "option"       // a listed option is accepted
	ClaimComplete   Claim = "complete"     // a key outside a complete option list is rejected
	ClaimMultiple   Claim = "multiple"     // two options together are accepted
	ClaimSingle     Claim = "single"       // two options together are rejected
	ClaimRequired   Claim = "required"     // the empty value is rejected
	ClaimOptional   Claim = "optional"     // the empty value is accepted
	ClaimKeepsEmpty Claim = "empty-kept"   // the empty value is accepted and leaves the value unchanged (empty_ignored)
	ClaimFillsEmpty Claim = "empty-filled" // the empty value is accepted and the firewall stores one of its own (empty_filled)
	ClaimBoolean    Claim = "boolean"      // 0 and 1 accepted, anything else rejected
	ClaimInteger    Claim = "integer"      // a non-number is rejected
	ClaimMinimum    Claim = "minimum"      // MinimumValue accepted, one below rejected
	ClaimMaximum    Claim = "maximum"      // MaximumValue accepted, one above rejected
	ClaimMask       Claim = "mask"         // a matching value accepted, a non-matching one rejected
	ClaimForbidden  Claim = "forbidden"    // a value with a character the field forbids is rejected, one with an allowed character accepted
	// formats (model.Format)
	ClaimFormat         Claim = "format"          // a well-formed value accepted, a malformed one rejected
	ClaimFamily         Claim = "family"          // addresses of the field's families accepted, others rejected
	ClaimNetmask        Claim = "netmask"         // a prefix length forbidden, allowed or required
	ClaimStrict         Claim = "strict"          // address bits after the prefix length rejected when strict
	ClaimWildcard       Claim = "wildcard"        // "any" accepted or rejected
	ClaimIPAllowed      Claim = "ip-allowed"      // a host name field takes an IP address or not
	ClaimDNSName        Claim = "dns-name"        // labels beyond host names accepted or not
	ClaimHostWildcard   Claim = "host-wildcard"   // "*" accepted or not
	ClaimDomainWildcard Claim = "domain-wildcard" // "*.name" accepted or not
	ClaimZoneRoot       Claim = "zone-root"       // "@" accepted or not
	ClaimPortOptional   Claim = "port-optional"   // an address without port accepted or not
	ClaimHostname       Claim = "hostname"        // a host name instead of the address accepted or not
	ClaimService        Claim = "service"         // a port field's service names accepted
	ClaimRange          Claim = "range"           // port ranges accepted or not
	// a field whose values the firewall offers (model.Limits.Offered,
	// ADR 0019): an offered key accepted, a key it does not offer rejected
	ClaimOffered    Claim = "offered"
	ClaimNotOffered Claim = "not-offered"
	// the keys a field offers are those of the entries its relations name
	// (writer.relationEvidence)
	ClaimRelation Claim = "relation"
	ClaimCase     Claim = "case" // accepted, read back in the case the firewall stores (limits.case)
	// accepted, read back as the field's class converts it on write
	// (limits.write: trimmed, in lower case)
	ClaimWrite Claim = "write"
	// a field no other claim gives an accepted value: the data names no
	// limit an ordinary text or number would break, so one is accepted
	ClaimPlain Claim = "plain"
	// a list of objects (model.Rows): the same objects in another order are
	// accepted and read back in that order; an object without one of its
	// members is rejected
	ClaimOrder  Claim = "order"
	ClaimMember Claim = "member"
)

// Outcome of one probe.
type Outcome string

const (
	OutcomeAgreed       Outcome = "agreed"        // the firewall judged as the data predicts
	OutcomeContradicted Outcome = "contradicted"  // the firewall judged otherwise
	OutcomeOtherFields  Outcome = "other-fields"  // rejected, but the messages name only other fields
	OutcomeNotReadBack  Outcome = "not-read-back" // accepted as predicted, but read back differently
	// judged otherwise, and the field has a rule over several fields
	// (model-validation) and no context of other values was found in
	// which its own values decide: no verdict about the field
	OutcomeExplained Outcome = "explained"
	// accepted where the data predicts refused or the reverse, on a field
	// whose limits assume a code form nobody reviewed (Probe.Forms): the
	// assumption is wrong, not the run; the form is refuted (ADR 0018) and
	// the field's limits are not published. A value read back otherwise
	// does not refute: it says nothing about what the class accepts
	OutcomeRefutes Outcome = "refutes"
)

// Probe is one value written to one field.
type Probe struct {
	Field   string  `json:"field"`
	Member  string  `json:"member,omitempty"` // of a rows field: the member the claim is about
	Value   string  `json:"value"`
	Claim   Claim   `json:"claim"`
	Accept  bool    `json:"accept"`         // the data's prediction
	Outcome Outcome `json:"outcome"`        // what the firewall did with it
	Read    *string `json:"read,omitempty"` // the value read back, when it differed
	// Unread: accepted as predicted, but not compared on read: the field is
	// never returned, converted in a way the data does not describe, or
	// the get is the controller's own code
	Unread bool `json:"unread,omitempty"`
	// Context: values of other fields written with it, found because a
	// rule over several fields refused the field's values alone
	Context map[string]string `json:"context,omitempty"`
	// Forms: the unreviewed code forms the field's limits assume
	// (model.Limits.Unreviewed); the probe is evidence for or against them
	Forms []string `json:"forms,omitempty"`
	// Offered: for a field whose values the firewall offers, the keys it
	// offered when the probe ran; the verdict holds for those
	Offered []string `json:"offered,omitempty"`
}

// Accepted is the firewall's verdict, derived from the prediction and the
// outcome (other-fields: no verdict on the value; false).
func (p Probe) Accepted() bool {
	switch p.Outcome {
	case OutcomeAgreed, OutcomeNotReadBack:
		return p.Accept
	case OutcomeContradicted:
		return !p.Accept
	}
	return false
}

var verdictWord = map[bool]string{true: "accepted", false: "rejected"}

// notAnOption is a key no option list contains.
const notAnOption = "contract-test-not-an-option"

// probes derives a field's probes from the data. offered: the option keys
// the firewall lists for it (from the read answer), used only for the
// multiple/single claim of a field whose options the data does not list.
// The second result names constraints the field has that no probe tries.
func probes(path string, n *model.Node, offered []string) ([]Probe, []string) {
	var out []Probe
	add := func(c Claim, v string, accept bool) {
		out = append(out, Probe{Field: path, Value: v, Claim: c, Accept: accept})
	}
	switch {
	case n.EmptyFilled:
		add(ClaimFillsEmpty, "", true)
	case n.Required && !n.EmptyIgnored:
		add(ClaimRequired, "", false)
	case n.EmptyIgnored:
		add(ClaimKeepsEmpty, "", true)
	default:
		add(ClaimOptional, "", true)
	}
	if n.Shape == model.ShapeSelect {
		var keys []string
		if !gap.Has(n.Gaps, gap.OptionsDynamic) {
			for _, o := range n.Options {
				if o.Value != "" {
					keys = append(keys, o.Value)
					add(ClaimOption, o.Value, true)
				}
			}
		}
		if n.StaticOptions() {
			add(ClaimComplete, notAnOption, false)
		}
		if len(keys) < 2 {
			keys = slices.DeleteFunc(slices.Clone(offered), func(k string) bool { return k == "" })
		}
		if len(keys) >= 2 && n.List == nil || len(keys) >= 2 && n.Multiple {
			if n.Multiple {
				add(ClaimMultiple, keys[0]+","+keys[1], true)
			} else {
				add(ClaimSingle, keys[0]+","+keys[1], false)
			}
		}
	}
	if len(n.Relations) > 0 && !n.StaticOptions() && (n.Limits() == nil || !n.Limits().Offered) {
		// Quagga's grouped relations offer one entry per name and take all: no
		// claim about the keys not offered, but one offered is taken
		if i := slices.IndexFunc(offered, func(k string) bool { return k != "" }); i >= 0 {
			add(ClaimOffered, offered[i], true)
		}
	}
	var unprobed []string
	for k := range n.Props {
		if !model.IsUIText(k) {
			unprobed = append(unprobed, k)
		}
	}
	if n.List != nil {
		// a list's separator and read shape: the shape check compares
		// the read answer with the data
		unprobed = slices.DeleteFunc(unprobed, func(k string) bool { return k == "AsList" || k == "FieldSeparator" })
	} else {
		// not a list: the separator splits nothing (BaseSetField and
		// BaseListField use it only for lists); a class whose own checks
		// use it otherwise names it in Checked or has validation-unknown
		unprobed = slices.DeleteFunc(unprobed, func(k string) bool { return k == "FieldSeparator" })
	}
	known := func(keys ...string) {
		unprobed = slices.DeleteFunc(unprobed, func(k string) bool { return slices.Contains(keys, k) })
	}
	if n.BaseType == "BooleanField" {
		add(ClaimBoolean, "0", true)
		add(ClaimBoolean, "1", true)
		add(ClaimBoolean, "2", false)
	}
	if (n.BaseType == "IntegerField" || n.Numbered()) && !gap.Has(n.Gaps, gap.CustomWrite) {
		// a class with its own setValue may drop the value before it is
		// checked (Auth's GidField keeps the id an entry has)
		add(ClaimInteger, "contract-test", false)
	}
	// the limits the data publishes (model.Limits), and only those
	if l := n.Limits(); l != nil {
		if l.Minimum != nil {
			add(ClaimMinimum, strconv.FormatInt(*l.Minimum, 10), true)
			add(ClaimMinimum, strconv.FormatInt(*l.Minimum-1, 10), false)
			known("MinimumValue")
		}
		if l.Maximum != nil {
			add(ClaimMaximum, strconv.FormatInt(*l.Maximum, 10), true)
			add(ClaimMaximum, strconv.FormatInt(*l.Maximum+1, 10), false)
			known("MaximumValue")
		}
		if l.Pattern != "" {
			match, miss := maskValues(n, l)
			if match != "" && miss != "" {
				add(ClaimMask, match, true)
				add(ClaimMask, miss, false)
				known("Mask", "MaskPerItem")
			}
			for _, v := range textVectors(n, l) {
				add(v.claim, v.value, v.accept)
			}
		}
		if l.Case != "" {
			// accepted, and read back in the stored case (readBackProbe)
			if v := caseValue(n, l); v != "" {
				add(ClaimCase, v, true)
				known("ChangeCase")
			}
		}
		if l.Format != nil {
			for _, v := range formatVectors(l.Format, n.List) {
				add(v.claim, v.value, v.accept)
			}
			known(n.Checked...)
		}
		if v := convertedValue(n, l); v != "" {
			// accepted, and read back converted (readBackProbe)
			add(ClaimWrite, v, true)
		}
		if forbidden(n, l, add) {
			known("AllowSpaces", "AllowNewlines", "AllowSpecial")
		}
		if l.Offered && n.Shape == model.ShapeSelect {
			keys := slices.DeleteFunc(slices.Clone(offered), func(k string) bool { return k == "" })
			// an offered key is accepted unless a class's own checks may
			// refuse it (validation-unknown); a key not offered never is
			if len(keys) > 0 && !gap.Has(n.Gaps, gap.ValidationUnknown) {
				add(ClaimOffered, keys[0], true)
			}
			add(ClaimNotOffered, notAnOption, false)
			// the settings that choose what is offered (filters, Type,
			// AllowDynamic, Model, ...) are tried through the offered keys
			unprobed = slices.DeleteFunc(unprobed, func(k string) bool { return k != "Constraints" })
			for i := range out {
				out[i].Offered = keys
			}
		}
	}
	// a setting no probe tries (a pattern Go cannot run) may refuse it; the
	// rules under Constraints are the gap model-validation
	open := slices.ContainsFunc(unprobed, func(k string) bool { return k != "Constraints" })
	if !slices.ContainsFunc(out, func(p Probe) bool { return p.Accept && p.Value != "" }) {
		// a class's own value is tried although a setting (its mask) stays open
		if v := classValue(n); v != "" {
			add(ClaimPlain, v, true)
		} else if v := ordinaryValue(n); v != "" && !open {
			add(ClaimPlain, v, true)
		}
	}
	if l := n.Limits(); l != nil && len(l.Unreviewed) > 0 {
		for i := range out {
			out[i].Forms = l.Unreviewed
		}
	}
	sort.Strings(unprobed)
	return out, unprobed
}

// sampled: the value the sample names for a field, where no probe has an
// ordinary value it could stand in for.
func sampled(path string, ps []Probe, ws []with) []Probe {
	if slices.ContainsFunc(ps, func(p Probe) bool { return p.Claim == ClaimPlain }) {
		return nil
	}
	for _, w := range ws {
		if w.Value != "" {
			return []Probe{{Field: path, Value: w.Value, Claim: ClaimPlain, Accept: true}}
		}
	}
	return nil
}

// ordinaryValue: a text or number the field accepts as far as the data says,
// "" where the data leaves it open: a select (its options decide), a format
// (its own probes), checks or conversions the data does not describe, a
// pattern no value is known for.
func ordinaryValue(n *model.Node) string {
	if freeList(n) {
		// two elements, not in alphabetical order: the separator and the
		// order are part of what the data says
		return "ct-2" + n.List.Separator + "ct-1"
	}
	if n.Shape == model.ShapeSelect || gap.Has(n.Gaps, gap.ValidationUnknown) || gap.Has(n.Gaps, gap.CustomWrite) {
		return ""
	}
	if l := n.Limits(); l != nil && (l.Format != nil || l.Offered) {
		return ""
	}
	if c := candidates(n, nil); len(c) > 0 {
		return c[0]
	}
	return ""
}

// freeList: a list of any texts. It reads as a select whose options are the
// elements stored, so what it offers is no rule.
func freeList(n *model.Node) bool {
	return n.Shape == model.ShapeSelect && n.List != nil && n.BaseType == "BaseSetField" && len(n.Options) == 0 && len(n.Relations) == 0 &&
		n.Limits() == nil && !slices.ContainsFunc(n.Gaps, func(g gap.Gap) bool { return g.Code != gap.ModelValidation })
}

// textVectors: values that tell the pattern of a class's own checks from a
// looser or a stricter one.
func textVectors(n *model.Node, l *model.Limits) []vector {
	var out []vector
	add := func(v string, accept bool) { out = append(out, vector{ClaimMask, v, accept}) }
	switch n.BaseType {
	case "NumericField":
		one := strconv.FormatInt(max(*l.Minimum, 1), 10)
		add(one+".5", true)
		add(one+".", true) // PHP takes a point at the end
		add("+1", false)
		add("1e1", false)
		add("1,5", false)
	case "Base64Field":
		add("Y29udHJh\nY3Q=", true)
		add("Y29udHJhY3Q", false)  // padding missing
		add("Y29udHJhY3R=", false) // unused bits set
		add("Y29u dHJh", false)
	}
	return out
}

// forbidden: for each character group of TextField's Allow* settings, a
// value with such a character; rejected when the field forbids it. Only
// where the pattern lets the value pass, so that the pattern does not
// decide instead.
func forbidden(n *model.Node, l *model.Limits, add func(Claim, string, bool)) bool {
	if !slices.ContainsFunc(n.Checked, func(s string) bool { return strings.HasPrefix(s, "Allow") }) && l.Forbidden == "" {
		return false
	}
	text := *l
	text.Forbidden = ""
	for _, c := range []string{" ", "\n", "\v"} {
		v := "ct" + c + "x"
		if !text.TextAccepts(v) {
			continue // the pattern decides
		}
		if c == "\v" && !strings.Contains(l.Forbidden, c) {
			continue // taken, but the configuration (XML) cannot hold it
		}
		add(ClaimForbidden, v, !strings.Contains(l.Forbidden, c))
	}
	return true
}

// maskValues: a value the pattern accepts (from the generated
// candidates) and one it refuses, both free of spaces and control
// characters, so that the TextField's own checks do not decide instead of
// the pattern; the refused one is the longest when only the length limits
// it.
func maskValues(n *model.Node, l *model.Limits) (string, string) {
	var yes, no string
	for _, v := range append(candidates(n, nil), texts()...) {
		if v == "" || strings.ContainsAny(v, " \t\r\n") {
			continue
		}
		if l.TextAccepts(v) && yes == "" {
			yes = v
		}
	}
	if yes == "" {
		// built from the pattern; a space only where the pattern needs one
		for _, v := range examples(l.Pattern) {
			if v != "" && !strings.ContainsAny(v, "\t\r\n") && l.TextAccepts(v) {
				yes = v
				break
			}
		}
	}
	long := 256
	if l.MaxLength != nil {
		long = int(*l.MaxLength) + 1
	}
	for _, v := range []string{"!", "contract-test!", "x", "_", "0", "-", "ct1.example.com", "contract-test", strings.Repeat("x", long)} {
		if !l.TextAccepts(v) {
			no = v
			break
		}
	}
	if no == "" && yes != "" {
		// one character away from the accepted value
		for _, v := range mutations(yes) {
			if v != "" && !strings.ContainsAny(v, "\t\r") && !l.TextAccepts(v) {
				no = v
				break
			}
		}
	}
	return yes, no
}

// caseValue: a value the field accepts, written in the other case than
// the firewall stores it in; "" when no accepted value has letters.
func caseValue(n *model.Node, l *model.Limits) string {
	other := strings.ToUpper
	if l.Case == model.CaseUpper {
		other = strings.ToLower
	}
	vs := append(candidates(n, nil), texts()...)
	if l.Pattern != "" {
		vs = append(vs, examples(l.Pattern)...)
	}
	for _, v := range vs {
		w := other(v)
		if w != v && w != "" && !strings.ContainsAny(w, " \t\r\n") && l.TextAccepts(w) && l.Format == nil {
			return w
		}
	}
	return ""
}

// convertedValue: a value the field's write conversion (limits.write)
// changes: an accepted value of its format, for lower-trim and port in
// upper case, with a space before and after. "" when the conversion
// changes nothing the probes can pick (port without service names).
func convertedValue(n *model.Node, l *model.Limits) string {
	var v string
	switch {
	case l.Write == model.WritePort:
		if l.Format == nil || len(l.Format.Services) == 0 {
			return ""
		}
		v = strings.ToUpper(l.Format.Services[0])
	case l.Write != "" && l.Format != nil:
		for _, vec := range formatVectors(l.Format, n.List) {
			if vec.accept {
				v = vec.value
				break
			}
		}
		if l.Write == model.WriteLowerTrim {
			v = strings.ToUpper(v)
		}
	}
	if v == "" {
		return ""
	}
	return " " + v + " "
}

// probeField is a field of the probed object.
type probeField struct {
	path string
	node *model.Node
}

// probeFields: the fields of an object that take values: below
// containers, not in entry lists, not filled by the firewall, stored.
func probeFields(n *model.Node, prefix string) []probeField {
	var out []probeField
	for _, ch := range n.Children {
		p := ch.Name
		if prefix != "" {
			p = prefix + "." + ch.Name
		}
		switch ch.Kind {
		case model.KindContainer:
			out = append(out, probeFields(ch, p)...)
		case model.KindField:
			if ch.ServerSet() || ch.Volatile || fieldShapeUncertain(ch) && len(ch.Relations) == 0 {
				continue
			}
			out = append(out, probeField{p, ch})
		}
	}
	return out
}

// answer is what a write of fields answered.
type answer struct {
	saved   bool
	own     map[string]bool // written fields the validation messages name
	others  []string        // other fields they name
	err     string          // neither a save nor a validation: the probing stops
	code    int
	raw     []byte
	nonJSON *NonJSON
	httpErr error
}

// postFields writes fields (dotted paths below the wrapper) to path,
// the set endpoint's (with an id for an entry, whose model node is root).
func postFields(c *Client, path string, set *ir.Endpoint, root *model.Node, vals map[string]string) answer {
	return postObject(c, path, set, root, wireBody(root, setBody(set, vals)), vals)
}

// postObject is postFields for an object already in the form the set takes.
func postObject(c *Client, path string, set *ir.Endpoint, root *model.Node, body map[string]any, vals map[string]string) answer {
	code, v, raw, err := c.do("POST", path, set.Request(body))
	a := answer{code: code, raw: raw}
	if f, ok := hasRows(root, vals); ok && rowRefused(code, v) {
		a.own = map[string]bool{f: true}
		return a
	}
	if errors.As(err, &a.nonJSON) {
		a.err = "answers with " + err.Error()
		return a
	}
	if _, told := asMap(v)["errorMessage"]; code == 500 && told {
		// own code that does not take the value, and does not say which
		a.own = map[string]bool{}
		for f := range vals {
			a.own[f] = true
		}
		return a
	}
	if err != nil || code != 200 {
		a.httpErr, a.err = err, fmt.Sprintf("HTTP %d %s", code, trunc(raw))
		return a
	}
	out, _ := v.(map[string]any)
	saved, no := set.Answer.Judge(out)
	if saved {
		a.saved = true
		return a
	}
	if no && set.Answer != nil && len(asMap(out["validations"])) == 0 {
		// the message names no field: it is about what was written
		a.own = map[string]bool{}
		for f := range vals {
			a.own[f] = true
		}
		return a
	}
	msgs := asMap(out["validations"])
	if len(msgs) == 0 {
		// os-zerotier: another key, and the entry's path before the field
		msgs = map[string]any{}
		for k, m := range asMap(out["validation"]) {
			if i := strings.LastIndex(k, "."); i >= 0 {
				msgs[k[i+1:]] = m
			}
		}
	}
	if len(msgs) == 0 {
		a.err = "answers " + trunc(raw)
		return a
	}
	a.own = map[string]bool{}
	for k := range msgs {
		f := set.Named(strings.TrimPrefix(k, set.Root()+"."))
		if _, written := vals[f]; written {
			a.own[f] = true
		} else {
			a.others = append(a.others, f)
		}
	}
	sort.Strings(a.others)
	return a
}

// target is the object probed: a settings model or one entry.
type target struct {
	write func(vals map[string]string) answer
	read  func() (map[string]any, error)
	// order: the selected keys of a list field in the order the firewall
	// shows them, which read loses; nil where it cannot be told
	order func(field string) ([]string, error)
	// opaqueRead: the get is the controller's own code (its shape not
	// derived, override-not-derived): what it shows is not the stored
	// value, so accepted values are not compared on read
	opaqueRead bool
	// hidesEmpty: an empty value reads as one from elsewhere (gap
	// empty-not-shown), so it is not compared on read
	hidesEmpty bool
	// always: fields the sample sends with every change. One of them can rule
	// out the probed field (the content of an error page and its redirect)
	always []string
	// needs: fields every change must send with their stored value
	// (ir.Endpoint.Needs); bare writes without them, to show that
	needs []string
	bare  func(vals map[string]string) answer
	// omitted: what became of fields a change did not send (omit.go)
	omitted map[string]string
	root    *model.Node
	// with: per field, values of other fields to try a refused value with
	with map[string][]with
	// own: per relation field, the entries created for it (writer.relate)
	own map[string][]string
	// related: what the offered keys said about relations described from an
	// unreviewed code form (writer.relationEvidence)
	related []Probe
}

// ownFirst: the keys offered for a field, those created for it before others: a
// rule can refuse an entry the firewall came with, and which of those comes
// first is chance (their ids are random).
func (t target) ownFirst(field string, offered []string) []string {
	out := slices.Clone(t.own[field])
	for _, k := range offered {
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}

// probeOrder: the order the probes of field take the keys offered for it.
// Fields naming interface assignments all take one order, the spare first
// (withoutConnection), not the entries made for each: a bridge's stp takes
// only members, which its members probe chose from that order. Others take
// the entries made for them first (ownFirst).
func (t target) probeOrder(field string, n *model.Node, offered []string) []string {
	if namesAssignments(n) {
		return withoutConnection(n, offered)
	}
	return t.ownFirst(field, offered)
}

func settingsTarget(c *Client, get, set *ir.Endpoint) target {
	return target{
		opaqueRead: gap.Has(get.Gaps, gap.OverrideNotDerived),
		with:       withValues(set),
		write:      func(vals map[string]string) answer { return postFields(c, set.Path, set, nil, vals) },
		bare:       func(vals map[string]string) answer { return postFields(c, set.Path, set, nil, vals) },
		order:      shownOrder(c, get, get.Path),
		read: func() (map[string]any, error) {
			code, v, raw, err := c.do("GET", get.Path, nil)
			if err != nil || code != 200 {
				return nil, fmt.Errorf("HTTP %d %s", code, trunc(raw))
			}
			obj, ok := settingsObject(v, get.Wrapper)
			if !ok {
				return nil, fmt.Errorf("root key %s missing", get.Wrapper)
			}
			return obj, nil
		},
	}
}

func entryTarget(c *Client, get, set *ir.Endpoint, uuid string, entry *model.Node) target {
	read := func() (map[string]any, error) { return getEntry(c, get, uuid) }
	bare := func(vals map[string]string) answer { return postFields(c, set.Path+"/"+uuid, set, entry, vals) }
	return target{
		opaqueRead: gap.Has(get.Gaps, gap.OverrideNotDerived),
		with:       withValues(set),
		always:     alwaysSent(set),
		needs:      set.Needs,
		bare:       bare,
		write:      func(vals map[string]string) answer { return bare(withNeeds(set.Needs, read, vals)) },
		read:       func() (map[string]any, error) { return getEntry(c, get, uuid) },
		order:      shownOrder(c, get, get.Path+"/"+uuid),
	}
}

// shownOrder reads the order of a list field from the raw answer of get.
func shownOrder(c *Client, get *ir.Endpoint, path string) func(string) ([]string, error) {
	return func(field string) ([]string, error) {
		code, _, raw, err := c.do("GET", path, nil)
		if err != nil || code != 200 {
			return nil, fmt.Errorf("HTTP %d %s", code, trunc(raw))
		}
		keys := strings.Split(field, ".")
		for _, k := range []string{get.Wrapper, get.Outer} {
			if k != "" {
				keys = append([]string{k}, keys...)
			}
		}
		return selectedInOrder(raw, keys)
	}
}

// probeResult probes the fields of root on t: one field-probe result on
// path. Before the first probe the current values are written as they
// are; an object that does not take them back is not probed.
func probeResult(set *ir.Endpoint, t target, root *model.Node, gaps ...[]gap.Gap) *Result {
	path := set.Path
	r := &Result{Path: path, Method: "POST", Check: CheckFieldProbe}
	if root == nil {
		r.Status, r.Findings = StatusSkipped, []string{"model unknown"}
		return r
	}
	// fields the endpoint sets itself: a value sent has no effect
	fields := slices.DeleteFunc(probeFields(root, ""), func(f probeField) bool {
		_, forced := set.Forced[f.path]
		return forced || slices.Contains(set.Computed, f.path)
	})
	cur, err := t.read()
	if err != nil {
		r.Status, r.Findings = StatusSkipped, []string{"not probed: read: " + err.Error()}
		return r
	}
	t.omitted = map[string]string{}
	t.root = root
	same := map[string]string{}
	for _, f := range fields {
		v := wireString(lookup(cur, f.path))
		switch {
		case f.node.WriteOnly(): // reads empty; writing that back would clear it
		case v == "" && gap.Has(f.node.Gaps, gap.InvalidDefault):
			// a stored default that is no option reads as nothing
			// selected; writing that back would change it to empty
		default:
			same[f.path] = v
		}
	}
	switch a := t.write(same); {
	case a.err != "":
		r.Status, r.Findings = StatusSkipped, []string{"not probed: set " + a.err}
		return r
	case !a.saved:
		r.Status, r.Findings = StatusSkipped, []string{"not probed: the current values are rejected for: " + strings.Join(append(slices.Sorted(maps.Keys(a.own)), a.others...), ", ")}
		return r
	}
	r.HTTP = 200
	var explained []string
	r.Probes, r.Findings, explained, r.Notes, r.Unprobed = probeRun(t, fields)
	r.Probes = append(r.Probes, t.related...)
	for i := range r.Probes {
		p := &r.Probes[i]
		p.Value = unmade(p.Value)
		for k, v := range p.Context {
			p.Context[k] = unmade(v)
		}
	}
	r.Findings = slices.DeleteFunc(r.Findings, func(f string) bool {
		// the data says that the endpoint can change it: a value that reads back
		// otherwise is no contradiction, when another one did as sent
		return slices.ContainsFunc(set.MayCompute, func(m string) bool { return strings.HasPrefix(f, m+"=") && takesValue(r.Probes, m) })
	})
	r.Inert = inertProbes(t, set, root)
	r.Status = status(r.Findings)
	if r.Status == StatusOK && len(explained) > 0 {
		r.Status, r.Findings = StatusKnownGap, explained
	} else {
		r.Notes = append(r.Notes, explained...)
	}
	if len(r.Probes) == 0 && r.Status == StatusOK {
		r.Status, r.Findings = StatusSkipped, []string{"no field to probe"}
	}
	// an answer that is neither "saved" nor the standard validations
	// stops the probing; on an action with its own code around the write
	// (custom-logic: "request/response may differ") that is the gap, not
	// a contradiction of the data (os-zerotier's hand-written set answers
	// its messages under "validation"; spec ADR 0025)
	odd := len(r.Findings) > 0 && !slices.ContainsFunc(r.Findings, func(f string) bool { return !strings.HasPrefix(f, "answers ") })
	if r.Status == StatusMismatch {
		for _, gs := range gaps {
			if g, ok := gap.First(gs, func(c gap.Code) bool { return c == gap.CustomSave || odd && c == gap.CustomLogic }); ok {
				r.Status = StatusKnownGap
				r.Findings = append(r.Findings, "expected ("+string(g.Code)+"): "+g.Detail)
				break
			}
		}
	}
	// own code around the store (custom-save) explains a value that differs, not
	// a statement that is wrong about what a value does
	if wrong := slices.Concat(inertFindings(r.Inert), t.omitFindings(), neverTaken(r.Probes, set.MayCompute)); len(wrong) > 0 {
		r.Status, r.Findings = StatusMismatch, append(r.Findings, wrong...)
	}
	return r
}

// probeRun tries every probe of the fields on t and returns them with
// their outcomes, plus findings and notes for the result.
func probeRun(t target, fields []probeField) (done []Probe, findings, explained, notes []string, unprobed map[string]int) {
	orig, err := t.read()
	if err != nil {
		return nil, []string{"read before probing: " + err.Error()}, nil, nil, nil
	}
	unprobed = map[string]int{}
	nodes := map[string]*model.Node{}
	queue := map[string][]Probe{}
	var order []string
	for _, f := range fields {
		ps, up := probes(f.path, f.node, t.probeOrder(f.path, f.node, optionKeys(lookup(orig, f.path))))
		if f.node.Rows != nil {
			ps, up = rowProbes(f.path, f.node, wireString(lookup(orig, f.path)))
		}
		ps = append(ps, sampled(f.path, ps, t.with[f.path])...)
		for _, k := range up {
			unprobed[k]++
		}
		if len(ps) == 0 {
			continue
		}
		nodes[f.path] = f.node
		queue[f.path] = ps
		order = append(order, f.path)
	}
	stop := ""
	// rounds: the n-th probe of each field, predicted accepted ones and
	// predicted rejected ones apart (a rejection spoils a save)
	for i := 0; stop == ""; i++ {
		round := map[bool][]Probe{}
		for _, p := range order {
			if i < len(queue[p]) {
				pr := queue[p][i]
				round[pr.Accept] = append(round[pr.Accept], pr)
			}
		}
		if len(round[true]) == 0 && len(round[false]) == 0 {
			break
		}
		for _, accept := range []bool{true, false} {
			if stop != "" || len(round[accept]) == 0 {
				continue
			}
			var res []Probe
			res, stop = t.judge(round[accept], nodes)
			done = append(done, res...)
		}
	}
	// a field with a rule over several fields that refused a value
	// predicted to be accepted: probe it again in a context of other
	// values
	ctxFields := map[string]bool{}
	if stop == "" {
		var tried []map[string]string
		for _, p := range order {
			if !gap.Has(nodes[p].Gaps, gap.ModelValidation) && len(t.with[p]) == 0 {
				continue
			}
			if stop = t.judgeWith(done, p, nodes[p], orig, originals(order, nodes, orig)); stop != "" {
				break
			}
			if len(t.with[p]) > 0 {
				continue
			}
			refusedValue, ok := firstRefused(done, p)
			if !ok {
				continue
			}
			ctx, msg := t.findContext(p, refusedValue, fields, orig, &tried)
			if msg != "" {
				stop = msg
				break
			}
			if ctx == nil {
				notes = append(notes, fmt.Sprintf("%s: no context of other values found in which its values decide", p))
				continue
			}
			for k := range ctx {
				ctxFields[k] = true
			}
			done = slices.DeleteFunc(done, func(d Probe) bool { return d.Field == p })
			for _, pr := range queue[p] {
				res, msg := t.judgeIn(pr, ctx, nodes[p])
				if msg != "" {
					stop = msg
					break
				}
				done = append(done, res)
			}
			// the field and its context back as they were, so that the
			// next field's search starts from the same object (an ICMP
			// type left set refuses a port with protocol TCP)
			back := map[string]string{p: wireString(lookup(orig, p))}
			for k := range ctx {
				back[k] = wireString(lookup(orig, k))
			}
			if stop == "" && !nodes[p].WriteOnly() {
				if a := t.write(back); !a.saved {
					notes = append(notes, fmt.Sprintf("%s: original values not written back after probing in a context", p))
				}
			}
		}
	}
	if stop != "" {
		findings = append(findings, stop)
	}
	// write the original values back, all at once, else one by one
	back := originals(order, nodes, orig)
	for p := range ctxFields {
		back[p] = wireString(lookup(orig, p))
	}
	if len(back) > 0 && stop == "" {
		if a := t.write(back); !a.saved {
			for _, p := range restore(t, back) {
				notes = append(notes, fmt.Sprintf("original value of %s not written back (%q)", p, back[p]))
			}
		}
	}
	reasons := map[string]bool{}
	for i, p := range done {
		// a rule of the model over several fields decides, and the data
		// says so (model-validation): the difference is explained
		to := &findings
		if g, ok := gap.First(nodes[p.Field].Gaps, func(c gap.Code) bool { return c == gap.ModelValidation }); ok {
			to = &explained
			if p.Outcome == OutcomeContradicted || p.Outcome == OutcomeNotReadBack {
				reasons["expected ("+string(g.Code)+"): "+g.Detail] = true
				done[i].Outcome = OutcomeExplained
			}
		} else if len(p.Forms) > 0 && p.Outcome == OutcomeContradicted {
			// the data assumed what an unreviewed form checks; the
			// firewall shows the assumption wrong. A value accepted as
			// predicted but read back otherwise is no verdict on what the
			// class accepts (an endpoint that does not store, ADR 0018):
			// it is judged as on a reviewed form
			to = &explained
			reasons["unreviewed form refuted (ADR 0018): "+strings.Join(p.Forms, ", ")] = true
			done[i].Outcome = OutcomeRefutes
		}
		switch p.Outcome {
		case OutcomeContradicted:
			*to = append(*to, fmt.Sprintf("%s=%q: the data predicts %s (%s), the firewall %s it", p.Field, p.Value, verdictWord[p.Accept], p.Claim, verdictWord[!p.Accept]))
		case OutcomeNotReadBack:
			*to = append(*to, fmt.Sprintf("%s=%q (%s) was accepted but reads back as %q", p.Field, p.Value, p.Claim, *p.Read))
		case OutcomeOtherFields:
			notes = append(notes, fmt.Sprintf("%s=%q (%s): rejected for other fields; a rule over several fields", p.Field, p.Value, p.Claim))
		}
	}
	explained = append(explained, slices.Sorted(maps.Keys(reasons))...)
	return done, findings, explained, notes, unprobed
}

// firstRefused: the first value of the field predicted to be accepted
// that the firewall refused.
func firstRefused(done []Probe, field string) (string, bool) {
	for _, p := range done {
		if p.Field == field && p.Accept && p.Outcome == OutcomeContradicted {
			return p.Value, true
		}
	}
	return "", false
}

// maxContextTries bounds the search for a context per field (a protocol
// field offers some 140 options).
const maxContextTries = 300

// findContext looks for values of other fields of the object (single
// selects with model-validation; the options the firewall offers, else the
// data's) with which
// value is saved: first the contexts that worked for other fields, then
// one other field at a time, each of its options. The second result stops
// the probing.
func (t target) findContext(field, value string, fields []probeField, orig map[string]any, tried *[]map[string]string) (map[string]string, string) {
	try := func(ctx map[string]string) (bool, string) {
		vals := maps.Clone(ctx)
		vals[field] = value
		a := t.write(vals)
		return a.saved, a.err
	}
	for _, ctx := range *tried {
		if ok, msg := try(ctx); msg != "" || ok {
			return ctx, msg
		}
	}
	// one more field on top of the fields the rounds left changed, at their
	// original values, or of a context that worked for another field (a
	// redirect port needs protocol TCP and no "no rdr")
	base := map[string]string{}
	if now, err := t.read(); err == nil {
		want := map[string]string{}
		for _, f := range fields {
			if !f.node.WriteOnly() {
				want[f.path] = wireString(lookup(orig, f.path))
			}
		}
		base = drifted(field, want, now)
	}
	// nothing first, then the drifted fields (withLeft)
	bases := []map[string]string{{}}
	if len(base) > 0 {
		bases = append(bases, base)
	}
	own := len(bases)
	bases = append(bases, *tried...)
	n := 0
	for i, base := range bases {
		for _, f := range fields {
			o := f.node
			// a drifted field is only sent back; a worked context's field stays
			if f.path == field || i >= own && base[f.path] != "" || !contextField(o) {
				continue
			}
			// the original value too: earlier probes may have left the
			// field at another one
			for _, opt := range contextValues(o, lookup(orig, f.path)) {
				if opt == "" {
					continue
				}
				if n++; n > maxContextTries {
					return nil, ""
				}
				ctx := maps.Clone(base)
				ctx[f.path] = opt
				ok, msg := try(ctx)
				if msg != "" {
					return nil, msg
				}
				if ok {
					*tried = append(*tried, ctx)
					return ctx, ""
				}
			}
		}
	}
	return nil, ""
}

// drifted: the fields of want other than field that now holds at another
// value, at their wanted (original) values. A context sends them along in the
// same request: written back on their own, an interface assignment returned
// to its applied state keeps the earlier pending change (OPNsense compares
// with the applied configuration and leaves the pending one as it is), so a
// gateway of another interface a round set refuses every static address.
// attempt: a context to try a value in, and the sample entry it comes from.
type attempt struct {
	w   with
	ctx map[string]string
}

// withLeft: each context as it is, then with what writing the originals
// back did not take back sent along (drifted). Not that alone: an interface
// assignment brought back to its applied state in one request is not
// changed for OPNsense, which then keeps an earlier pending description.
func withLeft(ws []with, left map[string]string) []attempt {
	var out []attempt
	for _, w := range ws {
		out = append(out, attempt{w, w.Values})
		if len(left) > 0 {
			ctx := maps.Clone(left)
			maps.Copy(ctx, w.Values)
			out = append(out, attempt{w, ctx})
		}
	}
	return out
}

func drifted(field string, want map[string]string, now map[string]any) map[string]string {
	out := map[string]string{}
	for k, o := range want {
		if k != field && wireString(lookup(now, k)) != o {
			out[k] = o
		}
	}
	return out
}

// contextField: a field that can make a context: one the rule over
// several fields names (it carries model-validation itself), a single
// select or a boolean.
func contextField(o *model.Node) bool {
	return gap.Has(o.Gaps, gap.ModelValidation) && !o.Multiple &&
		(o.Shape == model.ShapeSelect || o.BaseType == "BooleanField")
}

// contextValues: the values a context field can take: a boolean's, the
// options the firewall offers, else the data's.
func contextValues(o *model.Node, read any) []string {
	if o.BaseType == "BooleanField" {
		return []string{"0", "1"}
	}
	opts := optionKeys(read)
	if len(opts) == 0 {
		for _, op := range o.Options {
			opts = append(opts, op.Value)
		}
	}
	return opts
}

// refused: the outcome of a probe whose value the firewall refused for
// its own field.
func refused(p Probe) Outcome {
	return map[bool]Outcome{true: OutcomeContradicted, false: OutcomeAgreed}[p.Accept]
}

// judgeIn writes one probe together with its context.
func (t target) judgeIn(p Probe, ctx map[string]string, n *model.Node) (Probe, string) {
	vals := maps.Clone(ctx)
	vals[p.Field] = p.Value
	p.Context = ctx
	a := t.write(vals)
	switch {
	case a.err != "":
		return p, a.err
	case a.saved && p.Accept:
		got, err := t.read()
		if err != nil {
			return p, "read-back: " + err.Error()
		}
		return t.readBack(p, n, got), ""
	case a.saved:
		p.Outcome = OutcomeContradicted
	case a.own[p.Field]:
		p.Outcome = refused(p)
	default:
		p.Outcome = OutcomeOtherFields
	}
	return p, ""
}

// originals: the values of the probed fields before the first probe, as a set
// takes them; a write-only field reads empty, so it is left out.
func originals(order []string, nodes map[string]*model.Node, orig map[string]any) map[string]string {
	out := map[string]string{}
	for _, p := range order {
		if !nodes[p].WriteOnly() {
			out[p] = wireString(lookup(orig, p))
		}
	}
	return out
}

// judgeWith tries every value of the field that was refused against the data again
// on the object as it was, then in the contexts its sample gives, and puts the
// object back after each. A value
// no context lets through keeps its outcome.
func (t target) judgeWith(done []Probe, field string, n *model.Node, orig map[string]any, first map[string]string) string {
	refused := func(p Probe) bool {
		return p.Field == field && p.Accept && (p.Outcome == OutcomeContradicted || p.Outcome == OutcomeOtherFields || p.Outcome == OutcomeNotReadBack)
	}
	if !slices.ContainsFunc(done, refused) {
		return ""
	}
	// earlier probes can have left other fields at values the context does not
	// go with; what is not taken back then shows in the outcome
	if a := t.write(first); a.err != "" {
		return a.err
	}
	// what that write did not take back goes along with each context, in the
	// same request (drifted: an interface assignment returned to its applied
	// state keeps its pending change); sent along on top of an object written
	// back, all fields at once would wake rules over several of them (a
	// tunnel's address families)
	left := map[string]string{}
	if now, err := t.read(); err == nil {
		left = drifted(field, first, now)
	}
	for i, p := range done {
		if !refused(p) {
			continue
		}
		for _, at := range withLeft(append([]with{{Values: map[string]string{}}}, t.with[field]...), left) {
			w, try, ctx := at.w, p, at.ctx
			if w.Value != "" {
				if p.Claim != ClaimPlain {
					continue
				}
				try.Value = w.Value
			}
			res, stop := t.judgeIn(try, ctx, n)
			if stop != "" {
				return stop
			}
			if res.Outcome != OutcomeAgreed && res.Outcome != OutcomeNotReadBack {
				continue
			}
			back := map[string]string{field: wireString(lookup(orig, field))}
			for k := range ctx {
				back[k] = wireString(lookup(orig, k))
			}
			if a := t.write(back); a.err != "" {
				return a.err
			}
			if res.Outcome == OutcomeAgreed {
				done[i] = res
				break
			}
		}
	}
	return ""
}

// judgeWithout writes one probe with the fields the sample always sends left
// empty, and puts the probed field back: the next change sends them again.
func (t target) judgeWithout(p Probe, n *model.Node) (Probe, string) {
	before, err := t.read()
	if err != nil {
		return p, "read: " + err.Error()
	}
	empty := map[string]string{}
	for _, f := range t.always {
		empty[f] = ""
	}
	for _, f := range t.needs {
		empty[f] = ""
	}
	res, stop := t.judgeIn(p, empty, n)
	if stop != "" || res.Outcome == OutcomeOtherFields {
		return p, stop
	}
	back := map[string]string{p.Field: wireString(lookup(before, p.Field))}
	for _, f := range t.needs {
		back[f] = wireString(lookup(before, f))
	}
	if a := t.write(back); !a.saved {
		return res, "the original value of " + p.Field + " is not taken back: " + trunc(a.raw)
	}
	return res, ""
}

// judge writes one round of probes with the same prediction, and every
// probe whose verdict a whole round cannot show alone. The second result
// stops the probing (an answer that is not a save or a validation).
func (t target) judge(round []Probe, nodes map[string]*model.Node) ([]Probe, string) {
	accept := round[0].Accept
	vals := map[string]string{}
	for _, p := range round {
		vals[p.Field] = p.Value
	}
	a := t.write(vals)
	if a.err != "" {
		return nil, a.err
	}
	var alone []Probe
	var out []Probe
	switch {
	case accept && a.saved:
		got, err := t.read()
		if err != nil {
			return nil, "read-back: " + err.Error()
		}
		for _, p := range round {
			out = append(out, t.readBack(p, nodes[p.Field], got))
		}
		t.omit(out, nodes, got)
		return out, ""
	case accept:
		// some value spoiled the save: each again on its own
		alone = round
	case a.saved:
		// predicted rejections all accepted: confirm each on its own
		alone = round
	default:
		for _, p := range round {
			if a.own[p.Field] {
				p.Outcome = OutcomeAgreed
				out = append(out, p)
			} else {
				alone = append(alone, p)
			}
		}
	}
	for _, p := range alone {
		b := t.write(map[string]string{p.Field: p.Value})
		switch {
		case b.err != "":
			return out, b.err
		case b.saved && p.Accept:
			got, err := t.read()
			if err != nil {
				return out, "read-back: " + err.Error()
			}
			p = t.readBack(p, nodes[p.Field], got)
		case b.saved:
			p.Outcome = OutcomeContradicted
		case b.own[p.Field]:
			p.Outcome = refused(p)
		default:
			p.Outcome = OutcomeOtherFields
			if p.Accept && len(t.always)+len(t.needs) > 0 && !slices.Contains(t.always, p.Field) && !slices.Contains(t.needs, p.Field) {
				var stop string
				if p, stop = t.judgeWithout(p, nodes[p.Field]); stop != "" {
					return out, stop
				}
			}
		}
		out = append(out, p)
	}
	return out, ""
}

// readBack: readBackProbe, unless the get does not show the stored value.
func (t target) readBack(p Probe, n *model.Node, got map[string]any) Probe {
	if t.opaqueRead || t.hidesEmpty && p.Accept && p.Value == "" {
		// only a value that reads back as sent says something
		same := p.Accept && p.Value != "" && n != nil && !n.WriteOnly() && fieldWire(n, lookup(got, p.Field)) == p.Value
		p.Outcome, p.Unread = OutcomeAgreed, !same
		return p
	}
	p = readBackProbe(p, n, got)
	if p.Outcome != OutcomeAgreed || p.Unread || !p.Accept || t.order == nil || n == nil || n.Shape != model.ShapeSelect ||
		n.List == nil || !n.List.Ordered || !strings.Contains(p.Value, n.List.Separator) {
		return p
	}
	// the same elements: the data says the firewall keeps their order too
	keys, err := t.order(p.Field)
	if s := strings.Join(keys, n.List.Separator); err != nil || s != n.Limits().Stored(p.Value) {
		p.Outcome, p.Read = OutcomeNotReadBack, &s
	}
	return p
}

// readBackProbe: an accepted probe read back, compared with the value as
// the data says it is stored (limits.write, then limits.case). Fields
// whose class converts values in a way the data does not describe
// (custom-write), or that read back empty, are not compared; an empty_ignored
// field must keep its value and an empty_filled one get one (which value, the
// probe cannot know, so only "not empty" is checked).
func readBackProbe(p Probe, n *model.Node, got map[string]any) Probe {
	p.Outcome = OutcomeAgreed
	if !p.Accept || n == nil || n.WriteOnly() {
		p.Unread = p.Accept
		return p
	}
	s := fieldWire(n, lookup(got, p.Field))
	// a class that converts values in a way the data does not describe: a value
	// that reads back as sent confirms the field, another one says nothing
	if defaultConverted(n) && p.Claim != ClaimFillsEmpty && !(p.Value != "" && strings.EqualFold(p.Value, s)) {
		p.Unread = true
		return p
	}
	if defaultConverted(n) && p.Claim != ClaimFillsEmpty {
		return p
	}
	switch {
	case p.Claim == ClaimKeepsEmpty, p.Claim == ClaimFillsEmpty:
		if s == "" {
			p.Outcome, p.Read = OutcomeNotReadBack, &s
		}
	case n.Rows != nil && p.Value != "":
		if rowsAsStored(n, p.Value) != s {
			p.Outcome, p.Read = OutcomeNotReadBack, &s
		}
	case !sameValue(n.Limits().Stored(p.Value), s):
		p.Outcome, p.Read = OutcomeNotReadBack, &s
	}
	return p
}

// fieldWire: a read value of field n in write form. A single select that
// marks the empty choice and one key holds that key: OPNsense 25.7 marks
// the empty choice for every value PHP's empty() calls empty, "0"
// included (BaseListField::getNodeData; 26.1 asks isSet()).
func fieldWire(n *model.Node, v any) string {
	s := wireString(v)
	if n != nil && n.Shape == model.ShapeSelect && !n.Multiple && n.List == nil && strings.HasPrefix(s, ",") && strings.Count(s, ",") == 1 {
		return s[1:]
	}
	return s
}

// wireString: a read value in write form (selected keys joined by ",").
func wireString(v any) string {
	s, _ := writeValue(v).(string)
	return s
}

// ClaimSummary counts the field probes of a report (ADR 0017): the probes
// of each claim by outcome, the constraints no probe tries (with the
// number of fields that have them), and the objects whose fields were not
// probed at all (field-probe results that were skipped).
type ClaimSummary struct {
	Probes    map[Claim]map[Outcome]int `json:"probes"`
	Unprobed  map[string]int            `json:"unprobed,omitempty"`
	NotProbed int                       `json:"not_probed"`
	// InUse: the checks of what a delete does with an entry naming the
	// deleted one, by how they compared with the data (Result.InUse)
	InUse map[string]int `json:"in_use,omitempty"`
}

// Summarize counts the field-probe results.
func Summarize(results []*Result) ClaimSummary {
	s := ClaimSummary{Probes: map[Claim]map[Outcome]int{}, Unprobed: map[string]int{}, InUse: map[string]int{}}
	for _, r := range results {
		for k, n := range r.InUse {
			s.InUse[k] += n
		}
		if r.Check != CheckFieldProbe {
			continue
		}
		if r.Status == StatusSkipped {
			s.NotProbed++
		}
		for _, p := range r.Probes {
			if s.Probes[p.Claim] == nil {
				s.Probes[p.Claim] = map[Outcome]int{}
			}
			s.Probes[p.Claim][p.Outcome]++
		}
		for k, n := range r.Unprobed {
			s.Unprobed[k] += n
		}
	}
	return s
}

// Lines renders the summary for a log, one claim per line.
func (s ClaimSummary) Lines() []string {
	var out []string
	for _, c := range slices.Sorted(maps.Keys(s.Probes)) {
		var parts []string
		for _, o := range slices.Sorted(maps.Keys(s.Probes[c])) {
			parts = append(parts, fmt.Sprintf("%d %s", s.Probes[c][o], o))
		}
		out = append(out, fmt.Sprintf("claim %-12s %s", c, strings.Join(parts, ", ")))
	}
	out = append(out, fmt.Sprintf("objects not probed: %d", s.NotProbed))
	if len(s.InUse) > 0 {
		var parts []string
		for _, k := range slices.Sorted(maps.Keys(s.InUse)) {
			parts = append(parts, fmt.Sprintf("%d %s", s.InUse[k], k))
		}
		out = append(out, "deletes of an entry in use: "+strings.Join(parts, ", "))
	}
	if len(s.Unprobed) > 0 {
		var parts []string
		for _, k := range slices.Sorted(maps.Keys(s.Unprobed)) {
			parts = append(parts, fmt.Sprintf("%s %d", k, s.Unprobed[k]))
		}
		out = append(out, "constraints no probe tries (fields): "+strings.Join(parts, ", "))
	}
	return out
}

// restore writes the values of back one field at a time, each together
// with the current values of the other fields, in passes until nothing
// more saves, and returns the fields it could not write back. Hand-written
// set actions tie fields together: cron's setJob accepts a job whose
// origin is not "cron" only with its command and parameters unchanged,
// so origin goes back first, together with the current parameters, and
// the parameters after it (spec ADR 0025).
func restore(t target, back map[string]string) []string {
	left := slices.Sorted(maps.Keys(back))
	for pass := 0; len(left) > 0 && pass < len(back); pass++ {
		var still []string
		for _, p := range left {
			cur, err := t.read()
			if err != nil {
				return left
			}
			vals := make(map[string]string, len(back))
			for q := range back {
				vals[q] = wireString(lookup(cur, q))
			}
			vals[p] = back[p]
			if a := t.write(vals); !a.saved {
				still = append(still, p)
			}
		}
		if len(still) == len(left) {
			return still
		}
		left = still
	}
	return left
}
