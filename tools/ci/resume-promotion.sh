#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Restarts a promotion that gave up waiting for this pipeline run; the last
# job of a live pipeline run calls it (pipeline.yml, "resume-promotion"):
#
#   tools/ci/resume-promotion.sh        (GITHUB_REPOSITORY, GH_TOKEN)
#
# promote.yml moves main only when no pipeline run on main is going
# (wait-pipeline.sh, ADR 0012). A pipeline run can last longer than the
# promotion waits; then the promotion fails in its job "main" although
# every test passed, and nothing would try again before the next push to
# dev. This script re-runs exactly that failed job (gh run rerun --failed:
# the dry runs keep their results) when all of these hold:
#   - main lacks the head of dev,
#   - the newest promotion run is for that head, completed and failed,
#   - only its job "main" failed, in the step that waits for the pipeline.
# Anything else (a red dry run, a run still going, main up to date) is left
# alone: a real failure stays a failure, reported by the watchdog after
# 7 days (condition "promotion"). Exits 0 in every one of these cases; 1
# only when GitHub cannot be read or the re-run is refused.
set -euo pipefail

REPO="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY not set}"
FROM="${PROMOTE_FROM:-dev}"
TO="${PROMOTE_TO:-main}"
WAIT_STEP="Wait until no pipeline run is going on main"

die() { echo "error: $*" >&2; exit 1; }

head=$(gh api "repos/$REPO/branches/$FROM" --jq .commit.sha) || die "cannot read $FROM"
status=$(gh api "repos/$REPO/compare/$TO...$head" --jq .status) || die "cannot compare $TO with $FROM"
if [ "$status" = identical ] || [ "$status" = behind ]; then
  echo "$TO has the head of $FROM (${head:0:12}); nothing to resume"
  exit 0
fi

run=$(gh api "repos/$REPO/actions/workflows/promote.yml/runs?branch=$FROM&per_page=1" \
  --jq '.workflow_runs[0] // empty | {id, head_sha, status, conclusion}') || die "cannot read the promotion runs"
if [ -z "$run" ]; then
  echo "no promotion run on $FROM; nothing to resume"
  exit 0
fi
id=$(jq -r .id <<<"$run")
[[ "$id" =~ ^[0-9]+$ ]] || die "bad run id '$id'"
if [ "$(jq -r .head_sha <<<"$run")" != "$head" ]; then
  echo "the newest promotion run $id is not for ${head:0:12}; nothing to resume"
  exit 0
fi
if [ "$(jq -r '"\(.status)/\(.conclusion)"' <<<"$run")" != completed/failure ]; then
  echo "promotion run $id is $(jq -r '"\(.status) \(.conclusion // "")"' <<<"$run"); nothing to resume"
  exit 0
fi

# failed jobs and, for "main", the failed step
failed=$(gh api "repos/$REPO/actions/runs/$id/jobs?per_page=100" \
  --jq '[.jobs[] | select(.conclusion == "failure" or .conclusion == "cancelled") | {name, steps: [.steps[]? | select(.conclusion == "failure" or .conclusion == "cancelled") | .name]}]') \
  || die "cannot read the jobs of run $id"
if [ "$(jq -c --arg s "$WAIT_STEP" '[.[] | select(.name != "main" or (.steps | index($s) | not))] | length' <<<"$failed")" != 0 ] \
  || [ "$(jq length <<<"$failed")" = 0 ]; then
  echo "promotion run $id failed in something other than the wait for the pipeline:"
  jq -r '.[] | "  \(.name): \(.steps | join(", "))"' <<<"$failed"
  echo "left for a person (watchdog condition \"promotion\")"
  exit 0
fi

echo "promotion run $id gave up waiting for the pipeline; re-running its job main"
gh run rerun "$id" --failed -R "$REPO" || die "re-run of $id refused"
