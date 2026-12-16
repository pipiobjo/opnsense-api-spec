// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package controller

import (
	"reflect"
	"testing"
)

// The two forms found in 26.7.11 (core/firmware, os-zerotier), shortened,
// and forms that must not be guessed.
func TestSetAnswer(t *testing.T) {
	const zt = `{ $result = array("result" => "failed");
		if ($this->request->isPost()) {
			$mdl->setNodes($this->request->getPost("zerotier"));
			$mdl->serializeToConfig();
			Config::getInstance()->save();
			$result["result"] = $this->toggle(isEnabled($mdl));
		}
		return $result; }`
	for name, tc := range map[string]struct {
		body string
		want *Answer
	}{
		"another key and value": {`{ $response = ['status' => 'failure'];
			if (!$this->request->isPost()) { return $response; }
			$ret = $this->validate();
			if (!empty($ret['result'])) { $response['status_msg'] = array_values($ret['validations']); return $response; }
			$response['status'] = 'ok';
			$this->save();
			return $response; }`, &Answer{Key: "status", Saved: "ok", Failed: "failure"}},
		"the output of what it starts":           {zt, &Answer{Key: "result", Failed: "failed"}},
		"the base class's answer":                {`{ $r = ["result" => "failed"]; $this->save(); $r["result"] = "saved"; return $r; }`, nil},
		"stored in a block that does not say so": {`{ $r = ["status" => "failed"]; if ($x) { $this->save(); } $r["status"] = "ok"; return $r; }`, nil},
		"something else returned":                {`{ $r = ["status" => "failed"]; if ($x) { return $this->save(); } $this->save(); $r["status"] = "ok"; return $r; }`, nil},
		"two other values":                       {`{ $r = ["status" => "failed"]; $this->save(); $r["status"] = "ok"; if ($x) { $r["status"] = "warn"; } return $r; }`, nil},
		"the answer replaced":                    {`{ $r = ["status" => "failed"]; $this->save(); $r["status"] = "ok"; $r = $this->other(); return $r; }`, nil},
		"nothing stored":                         {`{ $r = ["status" => "failed"]; $r["status"] = "ok"; return $r; }`, nil},
	} {
		if got := setAnswer(tc.body); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}

func TestJudge(t *testing.T) {
	fixed := &Answer{Key: "status", Saved: "ok", Failed: "failure"}
	open := &Answer{Key: "result", Failed: "failed"}
	for _, tc := range []struct {
		a              *Answer
		resp           map[string]any
		saved, refused bool
	}{
		{fixed, map[string]any{"status": "ok"}, true, false},
		{fixed, map[string]any{"status": "failure"}, false, true},
		{fixed, map[string]any{"status": "unknown"}, false, false},
		{fixed, map[string]any{"result": "saved"}, false, false},
		{open, map[string]any{"result": "OK"}, true, false},
		{open, map[string]any{"result": "failed"}, false, true},
		{open, map[string]any{}, false, false},
		{nil, map[string]any{"result": "saved"}, true, false},
		{nil, map[string]any{"status": "ok"}, false, false},
		{&Answer{Key: "status", Saved: "ok"}, map[string]any{"result": "failed", "status": "ok"}, true, false},
		{&Answer{Key: "status", Saved: "ok"}, map[string]any{"result": "failed"}, false, false},
		{open, map[string]any{"result": "not found"}, false, false},
		{&Answer{Key: "name", Error: "error"}, map[string]any{"name": "x"}, true, false},
		{&Answer{Key: "name", Error: "error"}, map[string]any{"name": "x", "error": nil}, false, true}, // 26.1: no reason given
		{&Answer{Key: "name", Error: "error"}, nil, false, false},
	} {
		if s, r := tc.a.Judge(tc.resp); s != tc.saved || r != tc.refused {
			t.Errorf("%+v %v: saved %v refused %v", tc.a, tc.resp, s, r)
		}
	}
}

func TestJudgeDelete(t *testing.T) {
	saves := &Answer{Key: "result", Saved: "saved", Failed: "failed"}
	for _, tc := range []struct {
		a      *Answer
		result string
		want   bool
	}{{nil, "deleted", true}, {nil, "saved", false}, {nil, "not found", false}, {saves, "saved", true}, {saves, "failed", false}} {
		if got, _ := tc.a.JudgeDelete(map[string]any{"result": tc.result}); got != tc.want {
			t.Errorf("%+v %s: %v", tc.a, tc.result, got)
		}
	}
}
