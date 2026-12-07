#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Waits until no pipeline run on main is queued or running; the promotion
# runs it right before it moves main (promote.yml):
#
#   tools/ci/wait-pipeline.sh        (GITHUB_REPOSITORY, GH_TOKEN)
#
# A live run tags the commit it built (generator v<version>, a new
# opnsense-<release>). GitHub refuses the workflow token a new tag on a
# commit whose workflow files differ from main's, so main must not move
# under a running pipeline (ADR 0012, evidence 2026-12-07). Polls every
# WAIT_INTERVAL seconds (default 300) for at most WAIT_MAX seconds
# (default 20400, 5 h 40 min, inside the job's 6 h); exits 1 when the run
# is still going then, or when GitHub cannot be read: main stays where it
# is and the next promotion tries again.
set -euo pipefail

REPO="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY not set}"
interval="${WAIT_INTERVAL:-300}"
max="${WAIT_MAX:-20400}"
[ "$interval" -ge 1 ] || { echo "error: WAIT_INTERVAL must be at least 1" >&2; exit 2; }
waited=0
while :; do
  runs=""
  for status in queued in_progress waiting pending requested; do
    out=$(gh api "repos/$REPO/actions/workflows/pipeline.yml/runs?branch=main&status=$status&per_page=20" \
      --jq '.workflow_runs[] | "\(.id) \(.event) \(.head_sha[0:12])"') || {
      echo "error: cannot read the pipeline runs of $REPO" >&2
      exit 1
    }
    runs+="$out${out:+$'\n'}"
  done
  if [ -z "$runs" ]; then
    echo "no pipeline run on main; main may move"
    exit 0
  fi
  if [ "$waited" -ge "$max" ]; then
    echo "error: a pipeline run on main is still going after ${waited}s; main stays" >&2
    printf '%s' "$runs" >&2
    exit 1
  fi
  echo "waiting for the pipeline run(s) on main (${waited}s):"
  printf '%s' "$runs" | sed 's/^/  /'
  sleep "$interval"
  waited=$((waited + interval))
done
