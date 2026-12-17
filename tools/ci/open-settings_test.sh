#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Tests of tools/open-settings.sh with made data.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir "$T/capabilities"
data() { # GENERATOR RESULT-GENERATOR REASON
  jq -n --arg g "$1" '{generator: $g}' > "$T/catalog.json"
  jq -n --arg g "$2" --arg why "$3" '{resources: {"a/b": {verified: {h: {release: "26.7.12", generator: $g, unconfirmed: {mode: $why}},
    i: {release: "26.7.11", generator: $g, same_definition_as: "h", unconfirmed: {mode: $why}}}}, "c/d": {}}}' > "$T/capabilities/p.json"
}
check() { # NAME WANT-RC WANT-OUTPUT
  local out rc=0
  out=$(./open-settings.sh "$T" 2>/dev/null) || rc=$?
  if [ "$rc" != "$2" ] || [ "$out" != "$3" ]; then echo "FAIL $1: rc $rc, '$out'"; exit 1; fi
  echo "ok   $1"
}
data 0.37.0 0.37.0 "reason not known"; check "an open setting is named once" 3 "26.7.12 a/b mode"
data 0.37.0 0.37.0 "no card";          check "an explained one is not" 0 ""
data 0.38.0 0.19.0 "reason not known"; check "a result from before there were reasons says nothing" 0 ""
data 0.32.0 0.32.0 "reason not known"; check "older data cannot tell" 2 ""
echo "all passed"
