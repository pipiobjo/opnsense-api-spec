#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Merges the contract test legs of the pipeline into one result per
# release (pipeline.yml, job prepare):
#
#   tools/ci/merge-contract.sh DIR [COVERAGE_DIR]
#
# DIR holds the downloaded verified-<release>-<part> artifacts, each a
# directory with the files "release" and "part" (core or plugins), the
# leg's opnsense-<release>.verified.json and its coverage data (cover/).
# The pipeline splits each release's contract test into these two legs on
# two VMs, both with every plugin installed (review board RB-29: one VM
# came within minutes of the step limit under software emulation).
#
# A release gets a new result only when both legs wrote one: the reports
# are merged by the generator (merge-verified, the same merge tools/parallel.sh
# uses) into dist/<release>/ as one run would have written them. A release
# with a leg missing keeps its previous result: a core-only report must
# never count as the test of the release. The coverage of both legs is
# merged and reported under COVERAGE_DIR/<release> (default coverage/);
# its floor applies unless COVERAGE_ENFORCE=0 (tools/ci/coverage.sh; the
# pipeline sets 0 except in promote.yml's dry runs, as before the split). Exits 1 only for an unknown release, a bad leg, or a coverage
# floor missed under COVERAGE_ENFORCE=1; a failed contract check stays in
# the merged report (the release is published as not verified).
set -euo pipefail

IN="${1:?usage: $0 DIR [COVERAGE_DIR]}"
COV="${2:-coverage}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# MERGE_SPEC and MERGE_COVERAGE replace the generator and the coverage
# script in the script test (tools/ci/merge-contract_test.sh) only
read -r -a SPEC <<<"${MERGE_SPEC:-go run ./cmd/opnsense-api-spec}"
COVERAGE="${MERGE_COVERAGE:-$ROOT/tools/ci/coverage.sh}"
die() { echo "error: $*" >&2; exit 1; }

declare -A core plugins
while IFS= read -r m; do
  d=$(dirname "$m"); rel=$(cat "$m"); part=$(cat "$d/part" 2>/dev/null || echo "")
  [[ "$rel" =~ ^[0-9][0-9A-Za-z._-]*$ ]] || die "bad release '$rel' in $d"
  [ -d "dist/$rel" ] || die "contract result for unknown release $rel"
  case "$part" in
    core) core[$rel]="$d" ;;
    plugins) plugins[$rel]="$d" ;;
    *) die "leg $d of $rel has no part (core or plugins)" ;;
  esac
done < <(find "$IN" -name release -type f | sort)

rc=0
for rel in $(printf '%s\n' "${!core[@]}" "${!plugins[@]}" | sort -u); do
  have=()
  for d in "${core[$rel]:-}" "${plugins[$rel]:-}"; do
    [ -n "$d" ] && [ -f "$d/opnsense-$rel.verified.json" ] && have+=("$d")
  done
  if [ "${#have[@]}" -ne 2 ]; then
    echo "::warning::$rel: $((2 - ${#have[@]})) of 2 contract test legs wrote no result; it keeps its previous one"
    continue
  fi
  tmp=$(mktemp -d)
  # merge-verified fails when a merged check failed, after writing the
  # report: the report is what counts here
  "${SPEC[@]}" merge-verified -ir "dist/$rel/opnsense-$rel.ir.json" -out "$tmp/opnsense-$rel.verified.json" \
    "${have[0]}/opnsense-$rel.verified.json" "${have[1]}/opnsense-$rel.verified.json" || true
  if [ -f "$tmp/opnsense-$rel.verified.json" ] && [ -f "$tmp/opnsense-$rel.openapi.json" ]; then
    # what the previous result of the same software confirmed and this one
    # does not; reported here, enforced by the pipeline where code is tested
    if [ -f "dist/$rel/opnsense-$rel.verified.json" ]; then
      mkdir -p "$COV/$rel"
      if lost=$("${SPEC[@]}" lost "dist/$rel/opnsense-$rel.verified.json" "$tmp/opnsense-$rel.verified.json" 2>&1); then
        echo "$rel: $lost"
      else
        echo "$lost" > "$COV/$rel/lost.txt"
        echo "::warning::$rel: $(head -5 <<<"$lost" | paste -sd";")"
      fi
    fi
    cp "$tmp/opnsense-$rel.verified.json" "$tmp/opnsense-$rel.openapi.json" "dist/$rel/"
    echo "merged contract test result of $rel (core and plugins)"
  else
    echo "::warning::$rel: the legs could not be merged; it keeps its previous one"
    rm -rf "$tmp"; continue
  fi
  rm -rf "$tmp"
  covs=()
  for d in "${have[@]}"; do [ -d "$d/cover" ] && covs+=("$d/cover"); done
  if [ "${#covs[@]}" -eq 2 ]; then
    mkdir -p "$COV/$rel"
    go tool covdata textfmt -i="$(IFS=,; echo "${covs[*]}")" -o "$COV/$rel/contract.out"
    "$COVERAGE" contract "$COV/$rel/contract.out" "$COV/$rel" || rc=1
  else
    echo "::warning::$rel: coverage data of a leg is missing; no contract coverage"
    [ "${COVERAGE_ENFORCE:-1}" = 0 ] || rc=1
  fi
done
exit "$rc"
