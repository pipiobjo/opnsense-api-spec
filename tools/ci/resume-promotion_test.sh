#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Tests of tools/ci/resume-promotion.sh without GitHub: a fake gh answers
# from files in $FAKE (head, compare, run, jobs) and records a re-run.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fails=0
DEV=1111111111111111111111111111111111111111
OLD=2222222222222222222222222222222222222222

check() { # check NAME RC WANT_RC OUTPUT PATTERN [absent]
  local hit=0
  grep -qF -- "$5" <<<"$4" && hit=1
  if [ "$2" = "$3" ] && { { [ "${6:-}" = absent ] && [ "$hit" = 0 ]; } || { [ "${6:-}" != absent ] && [ "$hit" = 1 ]; }; }; then
    echo "ok   $1"
  else
    echo "FAIL $1: exit $2 (want $3), output:"; printf '     %s\n' "$4"; fails=$((fails + 1))
  fi
}

mkdir -p "$T/bin"
cat > "$T/bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
F="$FAKE"
[ -e "$F/broken" ] && exit 1
jqarg() { local prev="" a; for a in "$@"; do [ "$prev" = --jq ] && { echo "$a"; return; }; prev="$a"; done; echo .; }
case "$1 $2" in
  "api repos/o/r/branches/dev") jq -r "$(jqarg "$@")" <<<"{\"commit\":{\"sha\":\"$(cat "$F/head")\"}}" ;;
  "api repos/o/r/compare/main..."*) jq -r "$(jqarg "$@")" <<<"{\"status\":\"$(cat "$F/compare")\"}" ;;
  "api repos/o/r/actions/workflows/promote.yml/runs?branch=dev&per_page=1") jq -c "$(jqarg "$@")" "$F/run" ;;
  "api repos/o/r/actions/runs/7/jobs?per_page=100") jq -c "$(jqarg "$@")" "$F/jobs" ;;
  "run rerun") echo "$*" >> "$F/reruns"; [ ! -e "$F/refuse" ] ;;
  *) echo "fake gh: unexpected $*" >&2; exit 1 ;;
esac
EOF
chmod +x "$T/bin/gh"

job() { # job NAME CONCLUSION [FAILED_STEP]
  local steps='[]'
  [ -n "${3:-}" ] && steps="[{\"name\":\"$3\",\"conclusion\":\"failure\"}]"
  echo "{\"name\":\"$1\",\"conclusion\":\"$2\",\"steps\":$steps}"
}
WAIT="Wait until no pipeline run is going on main"
# the default: dev ahead of main, the newest promotion for dev's head
# failed only in the wait
setup() {
  rm -rf "$T/fake"; mkdir -p "$T/fake"
  echo "$DEV" > "$T/fake/head"; echo ahead > "$T/fake/compare"
  echo "{\"workflow_runs\":[{\"id\":7,\"head_sha\":\"$DEV\",\"status\":\"completed\",\"conclusion\":\"failure\"}]}" > "$T/fake/run"
  { echo '{"jobs":['; job gates success; echo ,; job dry-run success; echo ,; job main failure "$WAIT"; echo ']}'; } > "$T/fake/jobs"
}
run() {
  rc=0
  out=$(env PATH="$T/bin:$PATH" FAKE="$T/fake" GITHUB_REPOSITORY=o/r bash "$HERE/resume-promotion.sh" 2>&1) || rc=$?
  reruns=$(cat "$T/fake/reruns" 2>/dev/null || true)
}

setup; run
check "gave up waiting: job main re-run" "$rc" 0 "$reruns" "run rerun 7 --failed -R o/r"

setup; echo identical > "$T/fake/compare"; run
check "main up to date: nothing re-run" "$rc" 0 "$out" "nothing to resume"
check "  no re-run" "$rc" 0 "$reruns" "rerun" absent

setup; sed -i "s/$DEV/$OLD/" "$T/fake/run"; run
check "newest promotion is for an older commit: nothing re-run" "$rc" 0 "$reruns" "rerun" absent

setup; sed -i 's/"completed","conclusion":"failure"/"in_progress","conclusion":null/' "$T/fake/run"; run
check "promotion still running: nothing re-run" "$rc" 0 "$out" "is in_progress"
check "  no re-run" "$rc" 0 "$reruns" "rerun" absent

setup; { echo '{"jobs":['; job dry-run failure "Contract test"; echo ,; job main failure "$WAIT"; echo ']}'; } > "$T/fake/jobs"; run
check "a red dry run: left for a person" "$rc" 0 "$out" "left for a person"
check "  no re-run" "$rc" 0 "$reruns" "rerun" absent

setup; { echo '{"jobs":['; job main failure "Fast-forward main to the tested commit"; echo ']}'; } > "$T/fake/jobs"; run
check "main failed in the fast-forward: left for a person" "$rc" 0 "$out" "main: Fast-forward"
check "  no re-run" "$rc" 0 "$reruns" "rerun" absent

setup; echo '{"jobs":[]}' > "$T/fake/jobs"; run
check "failed without a failed job: left for a person" "$rc" 0 "$reruns" "rerun" absent

setup; echo '{"workflow_runs":[]}' > "$T/fake/run"; run
check "no promotion run: nothing re-run" "$rc" 0 "$out" "no promotion run"

setup; touch "$T/fake/broken"; run
check "GitHub unreadable: fails" "$rc" 1 "$out" "error: cannot read dev"

setup; touch "$T/fake/refuse"; run
check "re-run refused: fails" "$rc" 1 "$out" "error: re-run of 7 refused"

[ "$fails" -eq 0 ] && echo "all passed" || { echo "$fails failed"; exit 1; }
