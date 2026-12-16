#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Tests of tools/ci/merge-contract.sh with a fake generator: legs as the
# contract jobs upload them, a merge that writes what merge-verified
# writes (or fails after writing, as on a failed check), and a fake
# coverage script.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fails=0

check() { # check NAME RC WANT_RC TEXT PATTERN [absent]
  local hit=0
  grep -qF -- "$5" <<<"$4" && hit=1
  if [ "$2" = "$3" ] && { { [ "${6:-}" = absent ] && [ "$hit" = 0 ]; } || { [ "${6:-}" != absent ] && [ "$hit" = 1 ]; }; }; then
    echo "ok   $1"
  else
    echo "FAIL $1: exit $2 (want $3), text:"; printf '     %s\n' "$4"; fails=$((fails + 1))
  fi
}

# fake generator: "merge-verified -ir IR -out OUT A B" writes OUT and the
# OpenAPI next to it from the parts' packages; exits 1 when a part holds
# "failed" (a failed check), 2 for $T/merge-broken (no report)
cat > "$T/spec" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "$1" = lost ]; then
  [ ! -e "$T/lost" ] || { echo "/api/x/set: no longer confirmed: y ($(cat "$2"))"; exit 1; }
  echo "nothing lost"; exit 0
fi
[ "$1" = merge-verified ] || exit 9
out="$5"; shift 5
[ -e "$T/merge-broken" ] && exit 2
jq -s '{packages: (map(.packages) | add)}' "$@" > "$out"
echo '{}' > "${out%.verified.json}.openapi.json"
grep -q failed "$@" && exit 1
exit 0
EOF
cat > "$T/coverage" <<'EOF'
#!/usr/bin/env bash
echo "coverage $*"; [ ! -e "$T/floor-missed" ]
EOF
chmod +x "$T/spec" "$T/coverage"

leg() { # leg RELEASE PART [PACKAGE] [failed]
  local d="$T/in/verified-$1-$2"
  mkdir -p "$d"
  echo "$1" > "$d/release"; echo "$2" > "$d/part"
  [ -n "${3:-}" ] && echo "{\"packages\":[\"$3\"],\"x\":\"${4:-}\"}" > "$d/opnsense-$1.verified.json"
  return 0
}
setup() {
  rm -rf "$T/in" "$T/root" "$T/merge-broken" "$T/floor-missed" "$T/lost"
  mkdir -p "$T/in" "$T/root/dist/26.7.10" "$T/root/dist/26.1.11"
  echo old > "$T/root/dist/26.7.10/opnsense-26.7.10.verified.json"
  echo old > "$T/root/dist/26.1.11/opnsense-26.1.11.verified.json"
}
run() {
  rc=0
  out=$(cd "$T/root" && env T="$T" MERGE_SPEC="$T/spec" MERGE_COVERAGE="$T/coverage" COVERAGE_ENFORCE="${ENFORCE:-0}" \
    bash "$HERE/merge-contract.sh" "$T/in" 2>&1) || rc=$?
}
result() { cat "$T/root/dist/$1/opnsense-$1.verified.json"; }

setup; leg 26.7.10 core opnsense; leg 26.7.10 plugins os-acme-client; run
check "both legs: merged" "$rc" 0 "$out" "merged contract test result of 26.7.10 (core and plugins)"
check "  the release has both legs' packages" "$rc" 0 "$(result 26.7.10)" '"os-acme-client"'
check "  and the core" "$rc" 0 "$(result 26.7.10)" '"opnsense"'
check "  OpenAPI document copied" "$rc" 0 "$(ls "$T/root/dist/26.7.10")" "opnsense-26.7.10.openapi.json"
check "  a release without legs is untouched" "$rc" 0 "$(result 26.1.11)" "old"

setup; leg 26.7.10 core opnsense; leg 26.7.10 plugins; run
check "plugins leg without a result: release keeps its previous one" "$rc" 0 "$out" "1 of 2 contract test legs wrote no result"
check "  the core-only report is not published" "$rc" 0 "$(result 26.7.10)" "old"

setup; leg 26.7.10 core opnsense; run
check "plugins leg missing entirely: previous result kept" "$rc" 0 "$(result 26.7.10)" "old"

setup; leg 26.7.10 core opnsense failed; leg 26.7.10 plugins os-acme-client; run
check "a failed check: the merged report is still the result" "$rc" 0 "$(result 26.7.10)" '"opnsense"'

setup; leg 26.7.10 core opnsense; leg 26.7.10 plugins os-acme-client; touch "$T/merge-broken"; run
check "merge refused (parts differ): previous result kept" "$rc" 0 "$out" "could not be merged"
check "  untouched" "$rc" 0 "$(result 26.7.10)" "old"

setup; leg 26.9.1 core opnsense; leg 26.9.1 plugins os-x; run
check "unknown release: fails" "$rc" 1 "$out" "unknown release 26.9.1"

setup; leg 26.7.10 core opnsense; echo other > "$T/in/verified-26.7.10-core/part"; run
check "a leg without a known part: fails" "$rc" 1 "$out" "has no part"

setup; leg 26.7.10 core opnsense; leg 26.7.10 plugins os-x; ENFORCE=1 run
check "coverage of a leg missing, floor enforced: fails" "$rc" 1 "$out" "no contract coverage"
setup; leg 26.7.10 core opnsense; leg 26.7.10 plugins os-x; ENFORCE=0 run
check "coverage of a leg missing, floor not enforced: passes" "$rc" 0 "$out" "no contract coverage"

setup; leg 26.7.10 core opnsense; leg 26.7.10 plugins os-x; run
check "compared with the previous result" "$rc" 0 "$out" "26.7.10: nothing lost"
setup; leg 26.7.10 core opnsense; leg 26.7.10 plugins os-x; touch "$T/lost"; run
check "a lost confirmation: a warning here" "$rc" 0 "$out" "::warning::26.7.10: /api/x/set"
check "  kept for the gate, against the old result" "$rc" 0 "$(cat "$T/root/coverage/26.7.10/lost.txt")" "no longer confirmed: y (old)"
check "  the new result still counts" "$rc" 0 "$(result 26.7.10)" "os-x"

[ "$fails" -eq 0 ] && echo "all passed" || { echo "$fails failed"; exit 1; }
