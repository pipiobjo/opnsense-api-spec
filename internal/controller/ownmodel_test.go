// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package controller

import (
	"reflect"
	"strings"
	"testing"
)

// The form of FreeRADIUS, Telegraf and NetFlow: the actions create the model.
// Without a check or a store, or with two models, it is none.
func TestOwnModel(t *testing.T) {
	src := `<?php
namespace OPNsense\Demo\Api;
use OPNsense\Base\ApiControllerBase;
use OPNsense\Demo\Eap;
class EapController extends ApiControllerBase
{
    public function getAction()
    {
        $result = array();
        if ($this->request->isGet()) {
            $mdl = new EAP();
            $result['eap'] = $mdl->getNodes();
        }
        return $result;
    }
    public function setAction()
    {
        $result = array("result" => "failed");
        if ($this->request->isPost()) {
            $mdl = new EAP();
            $mdl->setNodes($this->request->getPost("eap"));
            $mdl->capture->targets = 'x';
            $valMsgs = $mdl->performValidation();
            if ($valMsgs->count() == 0) {
                $mdl->serializeToConfig();
                Config::getInstance()->save();
                $result["result"] = "saved";
            }
        }
        return $result;
    }
}`
	read := func(src string) *Class { return ParseFile(src, "Demo/Api/EapController.php")[0] }
	c := read(src)
	if c.ModelClass != `OPNsense\Demo\Eap` || c.Actions["get"].OwnModel != "get" || c.Actions["set"].OwnModel != "set" ||
		!reflect.DeepEqual(c.Actions["set"].OwnSets, []string{"capture.targets"}) {
		t.Errorf("model %q, get %+v, set %+v", c.ModelClass, c.Actions["get"], c.Actions["set"])
	}
	named := read(strings.NewReplacer("getAction", "getconfigAction", "setAction", "setconfigAction").Replace(src))
	if named.ModelClass == "" {
		t.Error("getconfig and setconfig are not read")
	}
	for what, other := range map[string]string{
		"no check":     strings.Replace(src, "$mdl->performValidation()", "$x", 1),
		"no store":     strings.Replace(src, "$mdl->serializeToConfig();", "", 1),
		"another key":  strings.Replace(src, `$result['eap']`, `$result['x']`, 1),
		"other models": strings.Replace(src, "new EAP()", "new Other()", 1),
	} {
		if c := read(other); c.ModelClass != "" {
			t.Errorf("%s: taken for a settings page of %s", what, c.ModelClass)
		}
	}
}

// os-udpbroadcastrelay on 25.7 names its model with a semicolon inside the
// quotes: its own actions work, the inherited ones do not.
func TestBrokenModelName(t *testing.T) {
	src := `<?php
namespace OPNsense\Demo\Api;
use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Demo\Relay;
class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'relay';
    protected static $internalModelClass = '\OPNsense\Demo\Relay;';
    public function getRelayAction($uuid = null)
    {
        $mdlRelay = new Relay();
        if ($uuid != null) {
            $node = $mdlRelay->getNodeByReference('relay.' . $uuid);
            if ($node != null) {
                return array("relay" => $node->getNodes());
            }
        } else {
            $node = $mdlRelay->relay->Add();
            return array("relay" => $node->getNodes());
        }
        return array();
    }
}`
	c := ParseFile(src, "Demo/Api/SettingsController.php")[0]
	if c.ModelClass != `OPNsense\Demo\Relay` || !c.ModelBroken {
		t.Errorf("model %q, broken %v", c.ModelClass, c.ModelBroken)
	}
	if c := ParseFile(strings.Replace(src, `Relay;'`, `Relay'`, 1), "x.php")[0]; c.ModelBroken {
		t.Error("a good name counts as broken")
	}
}
