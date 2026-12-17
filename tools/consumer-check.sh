#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# The full test of a consumer on the data of this working tree (ADR 0033, point 6).
# The contract test can only show that the data is true; whether it is enough shows
# somebody who has nothing else.
#
#   tools/consumer-check.sh [arguments of the client's tools/parallel.sh]
#
# Needs the results of a full contract test in dist/ (docs/testing.md) and the Go
# client next to this repository or in OPNSENSE_CLIENT_DIR. Starts 12 test VMs: not
# at the same time as tools/parallel.sh. Local only.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLIENT="${OPNSENSE_CLIENT_DIR:-$HERE/../opnsense-api-go}"
DATA="$HERE/.cache/consumer-data"
[ -x "$CLIENT/tools/parallel.sh" ] || { echo "error: no client with tools/parallel.sh at $CLIENT (set OPNSENSE_CLIENT_DIR)" >&2; exit 1; }
cd "$HERE"
rm -rf "$DATA"
go run ./cmd/opnsense-api-spec capabilities -out "$DATA"
# without a VM first: every key the client has to follow, every published verdict
(cd "$CLIENT" && OPNSENSE_CAPABILITIES="$DATA" go test -count=1 ./opnsense/...)
OPNSENSE_SPEC_DIR="$HERE" exec "$CLIENT/tools/parallel.sh" --data "$DATA" "$@"
