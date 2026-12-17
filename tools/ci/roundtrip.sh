#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Publishing round trip without publishing (promote.yml, ADR 0012): the
# files of one release are uploaded to a draft release with the same code
# that publishes (assets.sh), downloaded again from GitHub, and checked:
# the asset list equals SHA256SUMS plus SHA256SUMS itself, and every file
# matches its checksum. The draft is deleted in every case. A draft is
# never visible to anyone but the repository's writers.
#
#   tools/ci/roundtrip.sh DIST [RELEASE]     (default: newest release in DIST)
#
# This tests GitHub's real behaviour (asset names, uploads), which a fake
# cannot: GitHub renames some asset names ("a..b.json" becomes "a.b.json"),
# and the checksums must name what was actually stored (ADR 0012).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tools/ci/assets.sh
. "$HERE/assets.sh"
DIST="${1:?usage: roundtrip.sh DIST [RELEASE]}"
REL="${2:-$(jq -r '.releases[-1].release' "$DIST/index.json")}"
REPO="${GITHUB_REPOSITORY:-pipiobjo/opnsense-api-spec}"
# a name per attempt: a draft an attempt left behind must not be taken for this one
TAG="roundtrip-${GITHUB_RUN_ID:-local-$(date -u +%s)}-${GITHUB_RUN_ATTEMPT:-1}"
WORK=$(mktemp -d)
# every draft of a round trip, by id: deleting by tag removes one of several with
# the same tag, and a create that fails can leave one behind (2026-12-17: the
# two retries of a promotion failed on the rest of the first)
drop_drafts() {
  local id
  for id in $(gh api "repos/$REPO/releases?per_page=100" --jq '.[] | select(.draft and (.tag_name | startswith("roundtrip-"))) | .id' 2>/dev/null); do
    gh api -X DELETE "repos/$REPO/releases/$id" >/dev/null 2>&1 || true
  done
}
cleanup() {
  drop_drafts
  rm -rf "$WORK"
}
trap cleanup EXIT

stage_release "$DIST/$REL" "$WORK/stage" "$WORK/SHA256SUMS"
cp "$WORK/SHA256SUMS" "$WORK/stage/SHA256SUMS"
mapfile -t files < <(find "$WORK/stage" -maxdepth 1 -type f | sort)
# GitHub answers a request with HTTP 500 now and then (2026-12-17: after four
# hours of passed tests); a draft that was begun is removed before the next try
drop_drafts
for try in 1 2 3; do
  if gh release create "$TAG" -R "$REPO" --draft --title "Round trip (deleted automatically)" \
  --notes "Temporary draft of promote.yml; deleted at the end of the job." "${files[@]}" >/dev/null; then break; fi
  [ "$try" -lt 3 ] || { echo "error: no draft release after $try tries" >&2; exit 1; }
  drop_drafts
  sleep $((try * ${ROUNDTRIP_PAUSE:-30}))
done
echo "draft $TAG: uploaded ${#files[@]} files of $REL"

# what GitHub stored, by name. The release list can lag behind an upload
# for a few seconds (an empty asset list right after the upload, seen
# 2026-11-17), so it is asked again for up to a minute; names that still
# differ then are a real difference.
listed=$( (awk '{print $2}' "$WORK/SHA256SUMS"; echo SHA256SUMS) | sort)
for _ in $(seq 1 12); do
  published=$(gh api "repos/$REPO/releases?per_page=100" \
    --jq ".[] | select(.draft and .tag_name == \"$TAG\") | .assets[].name" | sort)
  [ "$listed" = "$published" ] && break
  sleep "${ROUNDTRIP_LAG:-5}"
done
if [ "$listed" != "$published" ]; then
  echo "error: GitHub stored other asset names than SHA256SUMS lists:" >&2
  diff <(echo "$listed") <(echo "$published") >&2 || true
  exit 1
fi
# GitHub may serve what it lists a little later only
for try in $(seq 1 12); do
  rm -rf "$WORK/down"; mkdir "$WORK/down"
  if gh release download "$TAG" -R "$REPO" -D "$WORK/down" >/dev/null; then break; fi
  [ "$try" -lt 12 ] || { echo "error: the draft's files cannot be downloaded" >&2; exit 1; }
  sleep "${ROUNDTRIP_LAG:-5}"
done
(cd "$WORK/down" && sha256sum --quiet -c SHA256SUMS)
echo "ok: $REL round trip, ${#files[@]} assets, names and checksums as published"
