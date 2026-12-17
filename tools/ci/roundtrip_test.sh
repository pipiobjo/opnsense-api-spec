#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Tests of the tries in tools/ci/roundtrip.sh with a fake gh.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/dist/26.7.1"
echo '{}' > "$T/dist/26.7.1/opnsense-26.7.1.ir.json"
# gh: the first FAILS creates answer HTTP 500; what was created is stored
cat > "$T/bin/gh" <<'GH'
#!/usr/bin/env bash
case "$1 $2" in
  "release create")
    n=$(($(cat "$FAKE/creates" 2>/dev/null || echo 0) + 1)); echo "$n" > "$FAKE/creates"
    [ "$n" -gt "$FAILS" ] || { echo "HTTP 500" >&2; exit 1; }
    mkdir -p "$FAKE/draft"; for f in "$@"; do [ ! -f "$f" ] || cp "$f" "$FAKE/draft/"; done ;;
  "release delete") rm -rf "$FAKE/draft" ;;
  "release download")
    d=$(($(cat "$FAKE/downloads" 2>/dev/null || echo 0) + 1)); echo "$d" > "$FAKE/downloads"
    [ "$d" -gt "${LAGS:-0}" ] || { echo "no assets to download" >&2; exit 1; }
    cp "$FAKE"/draft/* "${@: -1}/" ;;
  "api "*) ls "$FAKE/draft" ;;
esac
GH
chmod +x "$T/bin/gh"
run() { rm -rf "$T/creates" "$T/downloads" "$T/draft"; FAKE=$T FAILS=$1 LAGS=${2:-0} ROUNDTRIP_PAUSE=0 ROUNDTRIP_LAG=0 PATH="$T/bin:$PATH" ./roundtrip.sh "$T/dist" 26.7.1 > "$T/out" 2>&1; }
for c in "0 0 1" "2 0 3" "3 1 3"; do
  read -r fails want creates <<<"$c"; rc=0; run "$fails" || rc=$?
  if [ "$rc" != "$want" ] || [ "$(cat "$T/creates")" != "$creates" ] || [ -e "$T/draft" ]; then
    echo "FAIL $fails failures: rc $rc, $(cat "$T/creates") tries"; cat "$T/out"; exit 1; fi
  echo "ok   $fails failures: rc $rc after $creates tries, the draft is gone"
done
run 0 3 && [ "$(cat "$T/downloads")" = 4 ] || { echo "FAIL a late download"; cat "$T/out"; exit 1; }
echo "ok   files that can be downloaded a little later"
rc=0; run 0 99 || rc=$?
[ "$rc" = 1 ] && [ ! -e "$T/draft" ] || { echo "FAIL files that never arrive: rc $rc"; exit 1; }
echo "ok   files that never arrive are an error"
echo "all passed"
