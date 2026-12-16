// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package controller

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// callsOf lays out the sources below an application directory and returns
// the calls of the actions of each controller, "name/action" -> call.
func callsOf(t *testing.T, files map[string]string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	for p, src := range files {
		p = filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cs, err := LoadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range cs {
		for _, a := range c.Actions {
			for _, bc := range a.Calls {
				if a.Moved {
					continue
				}
				b, _ := json.Marshal(bc)
				got[c.Name+"/"+a.Name] = string(b)
				if a.At != "" {
					got[c.Name+"/"+a.Name] += " at " + a.At + " adds " + strings.Join(a.Adds, ",")
				}
			}
		}
	}
	return got
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/legacy/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// change replaces text that occurs exactly once.
func change(t *testing.T, src, from, to string) string {
	t.Helper()
	if n := strings.Count(src, from); n != 1 {
		t.Fatalf("%q is %d times in the source", from, n)
	}
	return strings.Replace(src, from, to, 1)
}

// TestBodyID: templates of the captive portal have one action that adds and
// updates, the id in the body; read from the controller of 26.7 and from the
// one of 26.1, which names its model only as a service. Small changes of the
// code leave the action custom.
func TestBodyID(t *testing.T) {
	const at = "controllers/OPNsense/CaptivePortal/Api/"
	model := fixture(t, "CaptivePortal.php")
	ctl := map[string]string{"template": fixture(t, "CaptivePortalTemplateController.php"), "service": fixture(t, "CaptivePortalServiceController.php")}
	run := func(name, src, mdl string) map[string]string {
		file := strings.ToUpper(name[:1]) + name[1:] + "Controller.php"
		return callsOf(t, map[string]string{at + file: src, "models/OPNsense/CaptivePortal/CaptivePortal.php": mdl})
	}
	want := `{"func":"setBase","path":"templates.template","overlay":[{"field":"content","from_request":true},{"field":"fileid"}],` +
		`"legacy":true,"no_id":true,"creates":true,"answer":{"key":"name","error":"error"},"id_field":"uuid","needs":["name"],"replaces":"name","keeps":["content"]}`
	for name, src := range ctl {
		got := run(name, src, model)
		if got[name+"/saveTemplate"] != want {
			t.Errorf("%s: got  %s\nwant %s", name, got[name+"/saveTemplate"], want)
		}
		for _, a := range []string{"searchTemplates", "delTemplate"} {
			if got[name+"/"+a] == "" {
				t.Errorf("%s: %s not typed", name, a)
			}
		}
	}
	for name, c := range map[string]struct {
		from, to string
		model    bool
	}{
		"the id is read from another key":       {`$uuid = $this->request->getPost("uuid", "striptags");`, `$uuid = $this->request->getPost("id", "striptags");`, false},
		"the entry comes from another list":     {`getNodeByReference('templates.template.' . $uuid)`, `getNodeByReference('zones.zone.' . $uuid)`, false},
		"the finder is asked for another field": {`->getTemplateByName($templateName)`, `->getTemplateByName($content)`, false},
		"a refusal without a reason":            {`return ["error" => "node not found"];`, `return ["name" => $uuid];`, false},
		"the answer after the store has a reason": {"Config::getInstance()->save();\n\n        return [\"name\" => (string)$template->name];",
			"Config::getInstance()->save();\n\n        return [\"name\" => (string)$template->name, \"error\" => \"\"];", false},
		"nothing is stored":                     {"$this->getModel()->serializeToConfig();", "", false},
		"a field the request does not name":     {"$template->name = $templateName;", "$template->name = $templateName;\n        $template->fileid = uniqid();", false},
		"the name is changed before it is kept": {"$template->name = $templateName;", "$template->name = strtolower($templateName);", false},
		"the model finds by another field":      {"(string)$template->name === $name", "(string)$template->fileid === $name", true},
	} {
		src, mdl := ctl["template"], model
		if c.model {
			mdl = change(t, mdl, c.from, c.to)
		} else {
			src = change(t, src, c.from, c.to)
		}
		if got := run("template", src, mdl); got["template/saveTemplate"] != "" {
			t.Errorf("%s: typed as %s", name, got["template/saveTemplate"])
		}
	}
	// without the test for an empty value, an empty value is stored
	if got := run("template", change(t, ctl["template"], "strlen($content) > 20 || strlen((string)$template->content) === 0", "true"), model); strings.Contains(got["template/saveTemplate"], "keeps") {
		t.Errorf("keeps without the test: %s", got["template/saveTemplate"])
	}
}

// TestIssued: API keys are added by an action of the user's controller; it
// belongs to the list of the model that shows them. The fields that model
// does not pass on are computed by its set.
func TestIssued(t *testing.T) {
	files := map[string]string{
		"controllers/OPNsense/Auth/Api/UserController.php":       fixture(t, "AuthUserController.php"),
		"controllers/OPNsense/Auth/Api/UserApiKeyController.php": fixture(t, "AuthUserApiKeyController.php"),
		"models/OPNsense/Auth/User.php":                          fixture(t, "AuthUser.php"),
		"models/OPNsense/Auth/User.xml":                          fixture(t, "AuthUser.xml"),
		"models/OPNsense/Auth/ApiKey.php":                        fixture(t, "AuthApiKey.php"),
		"models/OPNsense/Auth/FieldTypes/ApiKeyField.php":        fixture(t, "AuthApiKeyField.php"),
	}
	got := callsOf(t, files)
	want := `{"func":"addBase","path":"apikey","overlay":[{"field":"created"},{"field":"descr"},{"field":"key"}],"legacy":true,"no_id":true,` +
		`"answer":{"key":"result","saved":"ok","failed":"failed"},"takes":["username"],"returns":["created","descr","key"],"once":["secret"]}` +
		` at /api/auth/user/addApiKey adds hostname`
	if got["user_api_key/add"] != want {
		t.Errorf("got  %s\nwant %s", got["user_api_key/add"], want)
	}
	if s := got["user_api_key/set"]; !strings.Contains(s, `"overlay":[{"field":"username"},{"field":"key"},{"field":"created"}]`) {
		t.Errorf("set: %s", s)
	}
	for name, c := range map[string]struct{ file, from, to string }{
		"the parameter is not the owner":        {"controllers/OPNsense/Auth/Api/UserController.php", "$user = $this->getModel()->getUserByName($username);\n            if ($user != null) {\n                $tmp", "$user = $this->getModel()->getUserByName($other);\n            if ($user != null) {\n                $tmp"},
		"the add is not stored":                 {"controllers/OPNsense/Auth/Api/UserController.php", "if (!empty($tmp)) {\n                    $this->save(false, true);", "if (!empty($tmp)) {"},
		"a refusal looks like a success":        {"controllers/OPNsense/Auth/Api/UserController.php", "array_merge(['result' => 'ok',", "array_merge(['result' => 'failed',"},
		"the owner is found by another field":   {"models/OPNsense/Auth/User.php", "if ($node->name == $name) {", "if ($node->email == $name) {"},
		"the model shows another field's keys":  {"models/OPNsense/Auth/ApiKey.php", "$user->apikeys->all() as $item) {\n                $node", "$user->tokens->all() as $item) {\n                $node"},
		"the model does not show the owner":     {"models/OPNsense/Auth/ApiKey.php", "$node->username = $user->name->getValue();", ""},
		"the field type answers something else": {"models/OPNsense/Auth/FieldTypes/ApiKeyField.php", "        $this->serialize($data);\n        return $result;", "        $this->serialize($data);\n        return $data;"},
	} {
		changed := map[string]string{}
		for k, v := range files {
			changed[k] = v
		}
		changed[c.file] = change(t, files[c.file], c.from, c.to)
		if got := callsOf(t, changed); got["user_api_key/add"] != "" {
			t.Errorf("%s: typed as %s", name, got["user_api_key/add"])
		}
	}
}
