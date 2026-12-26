#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# The whole chain on this machine in a few minutes, without a test VM:
# this checkout's data through the client and the provider, as the
# published data would go, before anything is published.
#
#   tools/chain-check.sh [--no-rebuild]
#
#   1. data     the newest release of every series that is not frozen is
#               built again with this checkout's generator, into a copy of
#               dist/ (offline: sources from .cache; contract test results
#               stay when the composition is unchanged). --no-rebuild
#               takes dist/ as it is.
#   2. catalog  tools/ci/catalog.sh build on that copy: JSON Schema of
#               every document, determinism.
#   3. client   a copy of the client's working tree, its test data
#               refreshed from that catalog (tools/testdata.sh), go test.
#   4. provider a copy of the provider's working tree with that catalog
#               embedded, built against the client copy (go.work); the
#               levels on the releases of the test matrix (TestLevels,
#               matrix from the client's tools/ci/matrix.sh) compared with
#               the provider's committed tools/ci/levels.json, which is
#               the level of the published data it embeds
#               (tools/ci/levels-lost.sh); then go test.
#
# Fails when a step fails or an offered resource loses its level on a
# series. A release whose newest build has no contract test result is
# named: the levels then come from an older release, and only a VM run
# (tools/parallel.sh) can tell whether the change keeps them.
#
# Checkouts: CLIENT_DIR (default ../opnsense-api-go) and PROVIDER_DIR
# (default ../terraform-provider-opnsense); their working trees are copied,
# so uncommitted changes count and nothing in them is changed. Results in
# CHAIN_WORK (default .cache/chain), kept for a look after the run.
#
# Run it before every commit that changes the generator or the format of
# the data, in any of the three repositories (docs/testing.md).
set -euo pipefail
shopt -s inherit_errexit

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLIENT_DIR="$(cd "${CLIENT_DIR:-$ROOT/../opnsense-api-go}" && pwd)"
PROVIDER_DIR="$(cd "${PROVIDER_DIR:-$ROOT/../terraform-provider-opnsense}" && pwd)"
WORK="${CHAIN_WORK:-$ROOT/.cache/chain}"
DIST="${DIST:-$ROOT/dist}"
rebuild=true
[ "${1:-}" = --no-rebuild ] && rebuild=false

failed=()
step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL $*"; failed+=("$*"); }
t0=$SECONDS

rm -rf "$WORK"; mkdir -p "$WORK"
cd "$ROOT"

step "1. data"
cp -a --reflink=auto "$DIST" "$WORK/dist"
if $rebuild; then
  series=$(jq -r '[.releases[] | select(.frozen | not) | .series] | unique | join(",")' "$WORK/dist/index.json")
  go run ./cmd/opnsense-api-spec matrix -series "$series" -latest -force -offline -dist "$WORK/dist" > "$WORK/matrix.log" 2>&1 \
    || { tail -20 "$WORK/matrix.log"; echo "error: rebuild failed (log: $WORK/matrix.log; sources missing: go run ./cmd/opnsense-api-spec fetch -release R -plugins)" >&2; exit 1; }
  grep -E '^[0-9]+\.[0-9]+[^ ]* +(build|keep|skip)' "$WORK/matrix.log" || true
else
  echo "dist/ as it is ($(jq -r .generator "$WORK/dist/index.json"))"
fi

step "2. catalog"
DIST="$WORK/dist" CATALOG_OUT="$WORK/catalog" tools/ci/catalog.sh build >/dev/null || { echo "error: catalog build failed" >&2; exit 1; }
mkdir -p "$WORK/data"
cp "$WORK/catalog/catalog.json" "$WORK/data/"
zstd -dc "$WORK/catalog/capabilities.tar.zst" | tar -C "$WORK/data" -xf -
matrix=$(bash "$CLIENT_DIR/tools/ci/matrix.sh" "$WORK/data/catalog.json")
echo "test matrix: $matrix"
# the newest release of a tested series without a contract test result of its current build
jq -r --argjson m "$matrix" '(.frozen_series // []) as $frozen | .releases | group_by(.series)[]
  | max_by(.release | split(".") | map(tonumber? // 0)) | select(.series as $s | $frozen | index($s) | not)
  | . as $r | select(any($m[]; .series == $r.series and .release == $r.release) | not)
  | "note: \(.release) has no contract test result for its current build; \(.series) is judged on \(([$m[] | select(.series == $r.series) | .release] | first) // "nothing"): run tools/parallel.sh for it"' \
  "$WORK/data/catalog.json"

step "3. client"
rsync -a --delete --exclude .git --exclude /catalog "$CLIENT_DIR/" "$WORK/client/"
(cd "$WORK/client" && tools/testdata.sh "$WORK/data") || fail "client: test data refresh"
(cd "$WORK/client" && go test -count=1 ./... > "$WORK/client.log" 2>&1) \
  || { grep -E '^(\s*--- FAIL|FAIL|panic|\s+\S+_test\.go:[0-9]+:)' "$WORK/client.log" | head -40; fail "client: go test (log: $WORK/client.log)"; }
echo "client: $(grep -cE '^ok\s' "$WORK/client.log" || true) packages ok, $(grep -cE '^FAIL\s' "$WORK/client.log" || true) failed"

step "4. provider"
rsync -a --delete --exclude .git "$PROVIDER_DIR/" "$WORK/provider/"
# not the reproducible packing of the provider's tools/catalog.sh: these
# bytes are never published, only read by the tests
tar -C "$WORK/data" -czf "$WORK/provider/internal/catalog/catalog.tar.gz" .
jq . <<<"$matrix" > "$WORK/provider/tools/ci/matrix.json"
(cd "$WORK" && go work init ./client ./provider)
export GOWORK="$WORK/go.work"
cp "$WORK/provider/tools/ci/levels.json" "$WORK/levels.published.json"
(cd "$WORK/provider" && LEVELS_UPDATE=1 go test -count=1 -run '^TestLevels$' ./internal/provider/ > "$WORK/levels.log" 2>&1) \
  || { tail -20 "$WORK/levels.log"; fail "provider: TestLevels (log: $WORK/levels.log)"; }
lost=$(bash "$WORK/provider/tools/ci/levels-lost.sh" "$WORK/levels.published.json" "$WORK/provider/tools/ci/levels.json")
gained=$(bash "$WORK/provider/tools/ci/levels-lost.sh" "$WORK/provider/tools/ci/levels.json" "$WORK/levels.published.json" | grep -cv ' -> gone$' || true)
echo "levels against the published data: ${gained} raised, $(grep -c . <<<"$lost" || true) lowered"
if [ -n "$lost" ]; then
  while IFS= read -r l; do echo "  lowered: $l"; done <<<"$lost"
  fail "provider: offered resources lose their level"
fi
(cd "$WORK/provider" && go test -count=1 ./... > "$WORK/provider.log" 2>&1) \
  || { grep -E '^(\s*--- FAIL|FAIL|panic|\s+\S+_test\.go:[0-9]+:)' "$WORK/provider.log" | head -40; fail "provider: go test (log: $WORK/provider.log)"; }

step "result ($((SECONDS - t0)) s)"
if [ ${#failed[@]} -gt 0 ]; then
  printf 'FAIL %s\n' "${failed[@]}"
  exit 1
fi
echo "chain ok: data $(jq -r .data_id "$WORK/data/catalog.json") (generator $(jq -r .generator "$WORK/data/catalog.json"))"
