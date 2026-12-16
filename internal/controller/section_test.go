// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package controller

import "testing"

// TestSectionGet: a get action whose whole body answers with one section of
// the model, in the spellings of source NAT and os-stunnel; more code, more
// keys or another section under the name is not read as one.
func TestSectionGet(t *testing.T) {
	const nat = "{\n return [\n self::$internalModelName => [\n 'general' => $this->getModel()->general->getNodes()\n ]\n ];\n }"
	const stunnel = "{\n $result = array();\n $result[static::$internalModelName] = [\n \"general\" => $this->getModel()->general->getNodes()\n ];\n return $result;\n }"
	for code, want := range map[string]string{
		nat: "general", stunnel: "general",
		"{ return ['x' => ['general' => $this->getModel()->other->getNodes()]]; }":                                             "",
		"{ return ['x' => ['general' => $this->getModel()->general->getNodes(), 'more' => 1]]; }":                              "",
		"{ $result = array(); $result['x'] = ['general' => $this->getModel()->general->getNodes()]; $a = 1; return $result; }": "",
		"{ return ['x' => $this->getModel()->getNodes()]; }":                                                                   "",
	} {
		if got := sectionGet(code); got != want {
			t.Errorf("%s: %q, want %q", code, got, want)
		}
	}
}
