#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Tests of tools/ci/wait-pipeline.sh without GitHub: a fake gh answers the
# run list from $FAKE/runs-<status> (one "id event sha" line per run) and
# counts its calls; a run "ends" when its file is removed after N calls.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fails=0

check() { # check NAME RC WANT_RC OUTPUT PATTERN
  if [ "$2" = "$3" ] && grep -qF -- "$5" <<<"$4"; then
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
n=$(( $(cat "$F/calls" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$F/calls"
[ -e "$F/broken" ] && exit 1
# a run ends after $F/ends-after calls
if [ -f "$F/ends-after" ] && [ "$n" -gt "$(cat "$F/ends-after")" ]; then rm -f "$F"/runs-*; fi
status=$(sed -n 's/.*status=\([a-z_]*\).*/\1/p' <<<"$2")
case "$2" in *"workflows/pipeline.yml/runs?branch=main"*) ;; *) echo "fake gh: unexpected $*" >&2; exit 1 ;; esac
[ -f "$F/runs-$status" ] && cat "$F/runs-$status"
exit 0
EOF
chmod +x "$T/bin/gh"

run() { # run SETUP...: a fresh fake, then the script; prints output, sets rc
  rm -rf "$T/fake"; mkdir -p "$T/fake"
  "$@"
  rc=0
  out=$(env PATH="$T/bin:$PATH" FAKE="$T/fake" GITHUB_REPOSITORY=o/r WAIT_INTERVAL=1 WAIT_MAX=2 \
    bash "$HERE/wait-pipeline.sh" 2>&1) || rc=$?
}

none() { :; }
run none
check "no run: main may move at once" "$rc" 0 "$out" "no pipeline run on main"

running() { echo "41 schedule d4dc956c290f" > "$T/fake/runs-in_progress"; echo 10 > "$T/fake/ends-after"; }
run running
check "a running live run: waits, then main may move" "$rc" 0 "$out" "waiting for the pipeline run(s) on main"
check "  names the run it waits for" "$rc" 0 "$out" "  41 schedule d4dc956c290f"
check "  goes on when it ended" "$rc" 0 "$out" "no pipeline run on main"

queued() { echo "42 workflow_dispatch 9e396559704f" > "$T/fake/runs-queued"; }
run queued
check "a queued run that does not end: main stays" "$rc" 1 "$out" "still going after 2s; main stays"

broken() { touch "$T/fake/broken"; }
run broken
check "GitHub cannot be read: main stays (not taken for no run)" "$rc" 1 "$out" "cannot read the pipeline runs"

if [ "$fails" = 0 ]; then echo "all passed"; else echo "$fails failed"; exit 1; fi
