// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package model

import "testing"

// A setValue that makes up a value for the empty one (VPNIdField of the
// core, 26.7.11) is recognised in exactly that form; a form that only looks
// like it is not guessed.
func TestEmptyFilled(t *testing.T) {
	const loop = `for ($i = 1; true; $i++) {
                if (!in_array($i, self::$ids)) {
                    $this->internalValue = (string)$i;
                    self::$ids[$uuid] = $i;
                    break;
                }
            }`
	for name, tc := range map[string]struct {
		body string
		want string
	}{
		"the next free number":             {`{ if ($value == '') { ` + loop + ` } else { parent::setValue($value); } }`, setEmptyFilled},
		"stores what was sent":             {`{ if ($value == '') { $this->internalValue = (string)$value; } else { parent::setValue($value); } }`, setOther},
		"a second write that may empty it": {`{ if ($value == '') { ` + loop + ` $this->internalValue = ''; } else { parent::setValue($value); } }`, setOther},
		"other values are converted":       {`{ if ($value == '') { ` + loop + ` } else { parent::setValue(trim($value)); } }`, setOther},
		"code after the branches":          {`{ if ($value == '') { ` + loop + ` } else { parent::setValue($value); } parent::setValue(''); }`, setOther},
		"another condition":                {`{ if ($value == '0') { ` + loop + ` } else { parent::setValue($value); } }`, setOther},
	} {
		if got := setValueKind(tc.body); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
