#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# What the capability data says is not confirmed and not explained, so that a
# maintainer sees what a new OPNsense release left to do
# (docs/operations.md, "After a new OPNsense release").
#
#   tools/open-settings.sh          the published data (release "catalog")
#   tools/open-settings.sh DIR      data in DIR (catalog.json, capabilities/)
#
# One line per setting: release, resource, field. Nothing and exit 0: all is
# confirmed or explained. Exit 3: something is open. Reads only.
set -euo pipefail
REPO="${SPEC_REPO:-pipiobjo/opnsense-api-spec}"
dir="${1:-}"
if [ -z "$dir" ]; then
  dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
  base="https://github.com/$REPO/releases/download/catalog"
  for f in SHA256SUMS capabilities.tar.zst catalog.json; do
    curl -fsSL --retry 3 -o "$dir/$f" "$base/$f"
  done
  (cd "$dir" && sha256sum --quiet --ignore-missing -c SHA256SUMS)
  zstd -dcq "$dir/capabilities.tar.zst" | tar -C "$dir" -xf -
fi
gen=$(jq -r .generator "$dir/catalog.json")
if ! jq -en --arg g "$gen" '($g | split(".") | map(tonumber)) >= [0, 37, 0]' >/dev/null; then
  echo "the data is from generator $gen; settings are explained from 0.37.0 on" >&2; exit 2
fi
open=$({ jq -r '.resources // {} | to_entries[] | .key as $id | .value.verified // {} | .[]
    | select(.same_definition_as == null and (.generator | split(".") | map(tonumber)) >= [0, 37, 0]) | .release as $r | .unconfirmed // {}
    | to_entries[] | select(.value == "reason not known") | "\($r) \($id) \(.key)"' "$dir"/capabilities/*.json
  # what the newest release has and no resource describes
  jq -r --slurpfile cat "$dir/catalog.json" '($cat[0].releases // [] | map(select(.current != null)) | group_by(.series) | map(last)) as $new
    | .package as $p | .missing // {} | to_entries[] | .key as $h | .value | to_entries[] | select(.value == "reason not known") | .key as $w
    | $new[] | . as $rel | .compositions[] | select(.id == $rel.current and .fragments[$p] == $h) | "\($rel.release) \($w)"' "$dir"/capabilities/*.json; } | sort -u)
[ -n "$open" ] || { echo "generator $gen: every setting is confirmed or explained" >&2; exit 0; }
echo "$open"
exit 3
