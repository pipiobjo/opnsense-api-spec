#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# The one pin decision Dependabot does not make: the Go minor version.
#
#   tools/ci/pins.sh check [DOCKERFILE] [MISE]   JSON list of findings,
#                                                [{pin, have, want, since, why}]
#
# Dependabot updates the Go image's patch release and digest
# (tools/pins/Dockerfile) and the Go tools (tools/pins/go.mod), but not the
# Go minor: mise.toml names it, and the image must use the same. A finding
# (the watchdog reports it, tools/ci/alerts.sh "pins") is:
#   - the image's Go minor differs from the one in mise.toml;
#   - that Go minor is no longer supported upstream (go.dev lists only the
#     two newest minors; vulncheck.sh would then report standard library
#     fixes that exist only in newer minors). About once a year: raise the
#     minor in mise.toml and the Dockerfile together.
# Reads go.dev only; a read failure fails the command, so the watchdog
# counts it as unread instead of "up to date".
set -euo pipefail
shopt -s inherit_errexit

PINS="${2:-tools/pins/Dockerfile}"
MISE="${3:-mise.toml}"
GODL="${PINS_GODL:-https://go.dev/dl/?mode=json}"

get() { curl -fsSL --retry "${PINS_RETRIES:-3}" --retry-all-errors --retry-delay 5 -m 60 "$1"; }

check() {
  [ -f "$PINS" ] || { echo "error: $PINS missing" >&2; return 1; }
  local out="[]" image have minor mise_minor supported
  image=$(sed -n 's/^FROM //p' "$PINS")
  have=$(sed -nE 's|.*/golang:([0-9]+\.[0-9]+\.[0-9]+)-.*|\1|p' <<<"$image")
  [ -n "$have" ] || { echo "error: the FROM line of $PINS has no golang:<x.y.z>- tag" >&2; return 1; }
  minor="${have%.*}"
  mise_minor=$(sed -nE 's/^go *= *"([0-9]+\.[0-9]+)(\.[0-9]+)?".*/\1/p' "$MISE")
  if [ "$mise_minor" != "$minor" ]; then
    out=$(jq -c --arg h "$have" --arg w "$mise_minor" '. + [{pin: "GO_IMAGE", have: $h, want: "Go \($w).x (mise.toml)", since: "", why: "the image and mise.toml use different Go minor versions"}]' <<<"$out")
  fi
  supported=$(get "$GODL" | jq -r --arg m "go$minor." '[.[] | select(.stable) | .version | select(startswith($m))] | first // ""')
  if [ -z "$supported" ]; then
    out=$(jq -c --arg h "$have" '. + [{pin: "GO_IMAGE", have: $h, want: "a supported Go minor (go.dev/dl)", since: "", why: "this Go minor is no longer supported; mise.toml and tools/pins/Dockerfile need the next one"}]' <<<"$out")
  fi
  echo "$out"
}

case "${1:-}" in
  check) check ;;
  *) sed -n '4,20p' "$0"; exit 2 ;;
esac
