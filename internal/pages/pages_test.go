// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

package pages

import (
	"slices"
	"testing"
)

// What a page calls when it saves or applies, from the forms OPNsense's pages
// have, and nothing it merely mentions.
func TestParse(t *testing.T) {
	p := Parse(`
<!-- '/api/demo/service/old' -->
<script>
  ajaxGet('/api/demo/service/status', {});            // '/api/demo/service/comment'
  $("#grid").UIBootgrid({ search: '/api/demo/settings/search_item', set: '/api/demo/settings/set_item/' });
  $("#resetAct").click(function () { ajaxCall("/api/demo/service/reset", {}); });
  $("#saveAct").click(function () {
    saveFormToEndpoint(url="/api/demo/settings/set", formid='f', callback_ok=function () {
      ajaxCall(url="/api/demo/settings/fetch_cron_integration", sendData={}, callback=function () {});
    });
  });
  $("#reconfigureAct").SimpleActionButton({ onAction: function () { ajaxCall("/api/demo/service/after", {}); } });
</script>
<button id="updateRulesAct" data-endpoint='/api/demo/service/update_rules'></button>
{{ partial('layout_partials/base_apply_button', {'data_endpoint': '/api/q_demo/service/reconfigure'}) }}`)
	want := []string{"api/demo/service/after", "api/demo/service/updaterules", "api/demo/settings/fetchcronintegration", "api/demo/settings/set", "api/qdemo/service/reconfigure"}
	if !slices.Equal(p.Follow, want) {
		t.Errorf("follow %q\nwant   %q", p.Follow, want)
	}
	for _, n := range []string{"api/demo/settings/setitem", "api/demo/service/reset", "api/demo/service/status"} {
		if !slices.Contains(p.Names, n) {
			t.Errorf("%s is not named", n)
		}
	}
	if slices.Contains(p.Names, "api/demo/service/old") || slices.Contains(p.Names, "api/demo/service/comment") {
		t.Error("a comment counts")
	}
}
