#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Tests of tools/ci/roundtrip.sh with a fake gh: GitHub fails, is late, or has
# the rest of an earlier attempt.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/dist/26.7.1"
echo '{}' > "$T/dist/26.7.1/opnsense-26.7.1.ir.json"
# Drafts are directories drafts/<id>/, their tag is in drafts/<id>.tag. The first
# FAILS creates answer HTTP 500 and leave a draft with the first file behind, as
# GitHub did; the first LAGS downloads find nothing.
cat > "$T/bin/gh" <<'GH'
#!/usr/bin/env bash
shopt -s nullglob
count() { n=$(($(cat "$FAKE/$1" 2>/dev/null || echo 0) + 1)); echo "$n" > "$FAKE/$1"; }
case "$1 $2" in
  "release create")
    count creates; d="$FAKE/drafts/1$n"; mkdir "$d"; echo "$3" > "$d.tag"
    for f in "$@"; do
      [ -f "$f" ] || continue
      cp "$f" "$d/"
      [ "$n" -gt "$FAILS" ] || { echo "HTTP 500" >&2; exit 1; }
    done ;;
  "release download")
    count downloads; [ "$n" -gt "$LAGS" ] || { echo "no assets to download" >&2; exit 1; }
    for t in "$FAKE"/drafts/*.tag; do [ "$(cat "$t")" != "$3" ] || cp "${t%.tag}"/* "${@: -1}/"; done ;;
  "api -X") [ "$3" = DELETE ] && rm -rf "$FAKE/drafts/${4##*/}" "$FAKE/drafts/${4##*/}.tag" ;;
  "api "*)
    for t in "$FAKE"/drafts/*.tag; do
      if [[ "$*" == *startswith* ]]; then basename "$t" .tag
      elif [[ "$*" == *"\"$(cat "$t")\""* ]]; then ls "${t%.tag}"; fi
    done ;;
esac
GH
chmod +x "$T/bin/gh"
# check NAME FAILS LAGS LEFT WANT-RC WANT-CREATES; LEFT: the tag of a draft an
# earlier attempt left behind
check() {
  local rc=0
  rm -rf "$T/creates" "$T/downloads" "$T/drafts"; mkdir "$T/drafts"
  if [ -n "$4" ]; then mkdir "$T/drafts/7"; echo x > "$T/drafts/7/old.json"; echo "$4" > "$T/drafts/7.tag"; fi
  FAKE=$T FAILS=$2 LAGS=$3 GITHUB_RUN_ID=5 GITHUB_RUN_ATTEMPT=2 ROUNDTRIP_PAUSE=0 ROUNDTRIP_LAG=0 PATH="$T/bin:$PATH" \
    ./roundtrip.sh "$T/dist" 26.7.1 > "$T/out" 2>&1 || rc=$?
  if [ "$rc" != "$5" ] || [ "$(cat "$T/creates")" != "$6" ] || [ -n "$(ls "$T/drafts")" ]; then
    echo "FAIL $1: rc $rc, $(cat "$T/creates") creates, left: $(ls "$T/drafts")"; cat "$T/out"; exit 1
  fi
  echo "ok   $1"
}
check "all is well" 0 0 "" 0 1
check "two server errors, each with the rest of a draft" 2 0 "" 0 3
check "server errors without end fail" 3 0 "" 1 3
check "files that can be downloaded a little later" 0 3 "" 0 1
check "files that never arrive fail" 0 99 "" 1 1
check "the rest of the first attempt is not in the way" 0 0 roundtrip-5-1 0 1
check "nor one with this very name" 0 0 roundtrip-5-2 0 1
echo "all passed"
