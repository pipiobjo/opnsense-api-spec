// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package controller

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func keyedActions(t *testing.T, ctl, mdl string) map[string]string {
	t.Helper()
	return keyedIn(t, "IDS/Api/SettingsController.php", ctl, "IDS/IDS.php", mdl, false)
}

// keyedIn: what the actions of a controller with a key are; mapped: those
// read or written as one object, and their sets.
func keyedIn(t *testing.T, ctlFile, ctl, mdlFile, mdl string, mapped bool) map[string]string {
	t.Helper()
	dir := t.TempDir()
	for p, src := range map[string]string{"controllers/OPNsense/" + ctlFile: ctl, "models/OPNsense/" + mdlFile: mdl} {
		p = filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cs, err := LoadAll(dir)
	if err != nil || len(cs) != 1 {
		t.Fatalf("%d controllers, %v", len(cs), err)
	}
	got := map[string]string{}
	for _, a := range cs[0].Actions {
		for _, c := range a.Calls {
			if c.KeyField == "" {
				continue
			}
			of := c.Map || c.Key != ""
			if mapped && of {
				got[a.Name] = fmt.Sprintf("%s %s by %s in %q map=%v/%s hides=%v adds=%v %s", c.Func, c.Path, c.KeyField, c.Key, c.Map, c.MapField, c.HidesEmpty, a.Adds, cs[0].ModelClass)
				if c.Answer != nil {
					got[a.Name] += " answers " + c.Answer.Saved
				}
			} else if !mapped && !of {
				got[a.Name] = fmt.Sprintf("%s %s by %s legacy=%v key=%q adds=%v", c.Func, c.Path, c.KeyField, c.Legacy, c.Key, a.Adds)
			}
		}
	}
	return got
}

// TestKeyedList: the IDS rulesets are entries found by their file name; the
// list, its key and the fields come from the model and the controller
// together, and only from the exact forms.
func TestKeyedList(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile("testdata/legacy/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	ctl, mdl := read("IDSSettingsController.php"), read("IDSModel.php")
	want := map[string]string{
		"getRuleset":   `getBase files.file by filename legacy=true key="" adds=[description documentation_url modified_local]`,
		"setRuleset":   `setBase files.file by filename legacy=true key="" adds=[]`,
		"listRulesets": `searchBase files.file by filename legacy=true key="" adds=[]`,
	}
	if got := keyedActions(t, ctl, mdl); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	change := func(src, from, to string) string {
		if strings.Count(src, from) != 1 {
			t.Fatalf("%q is %d times in the source", from, strings.Count(src, from))
		}
		return strings.Replace(src, from, to, 1)
	}
	for name, src := range map[string][2]string{
		"the set takes an object under a key":     {change(ctl, "$node->setNodes($_POST);", "$node->setNodes($_POST['file']);"), mdl},
		"the get compares another key":            {change(ctl, "$rule['filename'] == $id", "$rule['description'] == $id"), mdl},
		"a field is shown under another name":     {change(ctl, "$item['enabled'] = (string)$fileNode->enabled;", "$item['on'] = (string)$fileNode->enabled;"), mdl},
		"the search shows other rows":             {change(ctl, "searchRecordsetBase($this->listInstallableRules(),", "searchRecordsetBase($this->other(),"), mdl},
		"the model finds by another field":        {ctl, change(mdl, "$filename == $NodeValue->filename", "$filename == $NodeValue->enabled")},
		"the model stores the key elsewhere":      {ctl, change(mdl, "$node->filename = $filename;", "$node->enabled = $filename;")},
		"the model adds to another list":          {ctl, change(mdl, "$node = $this->files->file->Add();", "$node = $this->rules->rule->Add();")},
		"the model does more than find the entry": {ctl, change(mdl, "$node->filename = $filename;", "$node->filename = $filename; $node->enabled = '1';")},
	} {
		if got := keyedActions(t, src[0], src[1]); len(got) != 0 {
			t.Errorf("%s: read as a keyed list: %v", name, got)
		}
	}
}
