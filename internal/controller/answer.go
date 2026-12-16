// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// How a settings set action a controller writes itself says that it stored
// the values. The base class answers {"result": "saved"}; an own action may
// use another key and value (core/firmware: {"status": "ok"}) or pass on
// the output of what it starts afterwards (os-zerotier).

package controller

import (
	"regexp"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/php"
)

// Answer is the verdict of a write in its answer: the key that holds it,
// the value that says the values were stored, and the one that says they
// were not. An empty Saved: every other value than Failed means stored; an
// empty Failed: no value says that nothing was stored.
type Answer struct {
	Key    string `json:"key"`
	Saved  string `json:"saved,omitempty"`
	Failed string `json:"failed,omitempty"`
	// Error: no value decides but this key: an answer that has it says why
	// nothing was stored, one with Key and without it that the values were
	Error string `json:"error,omitempty"`
}

// Judge reads the verdict of an answer: stored, refused, or neither (an
// answer the data does not describe). A nil Answer is the base class's.
func (a *Answer) Judge(resp map[string]any) (saved, refused bool) {
	if a == nil {
		a = &Answer{Key: "result", Saved: "saved", Failed: "failed"}
	}
	v, ok := resp[a.Key].(string)
	if a.Error != "" {
		if _, bad := resp[a.Error]; bad {
			return false, true
		}
		return ok, false
	}
	switch {
	case !ok:
		return false, false
	case v == a.Failed && v != "":
		return false, true
	case v == NotFound:
		return false, false
	case a.Saved == "":
		return true, false
	}
	return v == a.Saved, false
}

// NotFound is what an item action answers for an entry that does not exist.
const NotFound = "not found"

// JudgeDelete is Judge for a delete: the base class answers "deleted".
func (a *Answer) JudgeDelete(resp map[string]any) (deleted, refused bool) {
	if a == nil {
		a = &Answer{Key: "result", Saved: "deleted", Failed: "failed"}
	}
	return a.Judge(resp)
}

var (
	// the body starts with the pessimistic answer:
	// $result = array("result" => "failed");
	answerInitRe = regexp.MustCompile(`^\{\s*\$(\w+)\s*=\s*(?:\[|array\s*\()\s*(?:"(\w+)"|'(\w+)')\s*=>\s*(?:"([^"$\\]+)"|'([^'\\]+)')\s*,?\s*(?:\]|\))\s*;`)
	storeRe      = regexp.MustCompile(`\$this->save\s*\(\s*\)\s*;|->serializeToConfig\s*\(\s*\)\s*;`)
)

// setAnswer reads the answer of a set action from this form only:
//
//	$x = ['key' => 'failed'];
//	...
//	$x['key'] = 'ok';      // the only other value, in the same block as
//	$this->save();         // the store, in either order
//	...
//	return $x;             // nothing else is ever returned
//
// A value that is no literal leaves Saved empty. nil: another form.
func setAnswer(body string) *Answer {
	m := answerInitRe.FindStringSubmatch(body)
	if m == nil {
		return nil
	}
	name, a := m[1], &Answer{Key: m[2] + m[3], Failed: m[4] + m[5]}
	rest := body[len(m[0]):]
	for _, r := range returnStmtRe.FindAllStringIndex(rest, -1) {
		end := php.StatementEnd(rest, r[1])
		if end < 0 || strings.TrimSpace(rest[r[1]:end]) != "$"+name {
			return nil
		}
	}
	if !returnStmtRe.MatchString(rest) || regexp.MustCompile(`\$`+name+`\s*=[^=>]`).MatchString(rest) {
		return nil
	}
	sets := regexp.MustCompile(`\$`+name+`\s*\[\s*["']`+a.Key+`["']\s*\]\s*=[^=>]`).FindAllStringIndex(rest, -1)
	stores := storeRe.FindAllStringIndex(rest, -1)
	if len(sets) != 1 || len(stores) != 1 {
		return nil
	}
	between := rest[min(sets[0][0], stores[0][0]):max(sets[0][0], stores[0][0])]
	if strings.ContainsAny(between, "{}") || returnStmtRe.MatchString(between) {
		return nil
	}
	start := sets[0][1] - 1
	end := php.StatementEnd(rest, start)
	if end < 0 {
		return nil
	}
	if v, ok := lit(strings.TrimSpace(rest[start:end])); ok {
		if v == a.Failed || v == "" {
			return nil
		}
		a.Saved = v
	}
	if a.Key == "result" && a.Saved == "saved" && a.Failed == "failed" {
		return nil // the base class's answer
	}
	return a
}
