// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package model

import "testing"

// Claim: an override of getNodeData that only arranges the options reads as
// its parent class does; one that does anything else stays a gap.
func TestReadOverrideOfOrderedOptions(t *testing.T) {
	wrap := func(body string) string {
		return "class X extends Y {\npublic function getNodeData()\n{\n" + body + "\n}\n}"
	}
	for name, c := range map[string]struct{ body, want string }{
		"ModelRelationField": {`if ($this->internalIsSorted) {
			$optKeys = array_merge(explode(',', $this->internalValue), array_keys($this->internalOptionList));
			$ordered_option_list = [];
			foreach (array_unique($optKeys) as $key) {
				if (in_array($key, array_keys($this->internalOptionList))) {
					$ordered_option_list[$key] = $this->internalOptionList[$key];
				}
			}
			$this->internalOptionList = $ordered_option_list;
		}
		return parent::getNodeData();`, ""},
		"JsonKeyValueStoreField": {`if ($this->internalSortByValue) { natcasesort($this->internalOptionList); } else { ksort($this->internalOptionList); }
		return parent::getNodeData();`, ""},
		"one entry per group":   {`$options = parent::getNodeData(); $result = []; return $result;`, "custom"},
		"a second return":       {`if ($this->x) { return []; } return parent::getNodeData();`, "custom"},
		"another value":         {`$this->internalValue = "a"; return parent::getNodeData();`, "custom"},
		"a method of its own":   {`$this->load(); return parent::getNodeData();`, "custom"},
		"another parent method": {`return parent::getDescription();`, "custom"},
		"the value as text":     {`return (string)$this;`, "string"},
	} {
		if got := readOverrideOf(wrap(c.body)); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}
