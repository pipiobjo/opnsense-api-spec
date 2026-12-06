#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# The public record of the OpenSSF Scorecard result (docs/operations.md,
# "Scorecard"):
#
#   tools/ci/scorecard.sh issues RESULTS.json [NOTES.json]
#
# Keeps one issue labelled "scorecard" per check below 10 of 10 in
# GITHUB_REPOSITORY: opens it, edits it when the result changes, closes it
# when the check reaches 10, reopens it when the check falls again. The
# issues are for readers who want to judge the repository; none asks a
# person to act, and none is a needs-you issue. A check Scorecard could
# not evaluate or that does not apply (score -1) leaves its issue as it is:
# no result is not a good result. A result file with fewer than
# MIN_CHECKS checks is refused before anything is written, so a broken run
# cannot close every issue.
#
# RESULTS.json is the JSON output of ossf/scorecard-action (results_format:
# json). NOTES.json, optional, maps a check name to a sentence on why the
# check is below 10 (a decision, or what it waits for); it is shown in the
# issue.
#
# Interface (stable; opnsense-api-go and later repositories check out this
# script at a pinned commit, as tools/ci/alerts.sh):
#
#   GITHUB_REPOSITORY   owner/repo that gets the issues
#   GH_TOKEN            a token with issues: write
#
# Tests: tools/ci/scorecard_test.sh. SCORECARD_ISSUES replaces the issue
# list read from GitHub ("gh issue list --json number,state,title,body"),
# and SCORECARD_DRY_RUN=1 prints the write calls instead of making them.
set -euo pipefail

REPO="${GITHUB_REPOSITORY:-pipiobjo/opnsense-api-spec}"
# shellcheck source=tools/ci/gh-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/gh-lib.sh"
GH_DRY_RUN="${SCORECARD_DRY_RUN:-}"
LABEL=scorecard
BEST=10
MIN_CHECKS=10
MAX_DETAILS=40

issue_list() {
  if [ -n "${SCORECARD_ISSUES+x}" ]; then
    echo "$SCORECARD_ISSUES"
  else
    gh issue list -R "$REPO" --label "$LABEL" --state all --limit 200 --json number,state,title,body
  fi
}

# body CHECK_JSON NOTE: the issue text of a check below BEST
body() {
  jq -r --arg repo "$REPO" --arg note "$2" --argjson max "$MAX_DETAILS" --argjson best "$BEST" '
    (.details // []) as $d
    | "<!-- scorecard-check: \(.name) -->",
      "[OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/\($repo)) rates **\(.name)** at **\(.score) of \($best)** for this repository.",
      "",
      "What the check looks for: \(.documentation.short // "") ([description](\(.documentation.url // "https://github.com/ossf/scorecard/blob/main/docs/checks.md")))",
      "",
      "Result:",
      "",
      "```text",
      .reason,
      ($d[:$max][]),
      (if ($d | length) > $max then "... \(($d | length) - $max) more lines" else empty end),
      "```",
      "",
      (if $note != "" then "Assessment: \($note)"
       else "Assessment: none yet. The maintainer either fixes the cause or accepts it and records the reason in `.github/scorecard-notes.json`." end),
      "",
      "This issue is a public record, so that readers can judge the repository. The weekly Scorecard workflow updates it and closes it when the check reaches \($best) of \($best)."
  ' <<<"$1"
}

issues() {
  local results="$1" notes="${2:-}"
  jq -e --argjson min "$MIN_CHECKS" '(.checks | length) >= $min and all(.checks[]; (.name | type) == "string" and (.score | type) == "number")' "$results" >/dev/null \
    || { echo "scorecard: $results is not a complete Scorecard result (fewer than $MIN_CHECKS checks, or a check without name or score); nothing written" >&2; exit 1; }
  local notes_json='{}'
  if [ -n "$notes" ]; then notes_json=$(jq -c . "$notes"); fi
  local list; list=$(issue_list)
  # the issue of each check: the open one, else the newest
  local by_check
  by_check=$(jq -c '
    [.[] | . + {check: ((.body // "") | capture("<!-- scorecard-check: (?<c>[^ ]+) -->") .c // null)} | select(.check)]
    | group_by(.check)
    | map({key: .[0].check, value: (sort_by([(.state | ascii_upcase) == "OPEN", .number]) | last)})
    | from_entries' <<<"$list")
  [ -n "$GH_DRY_RUN" ] || gh label create "$LABEL" -R "$REPO" --color 5319E7 \
    --description "OpenSSF Scorecard check below 10; opened and closed by the scorecard workflow" 2>/dev/null || true

  local tmp; tmp=$(mktemp); trap 'rm -f "$tmp"' RETURN
  local summary="| Check | Score | Issue |"$'\n'"|---|---|---|"
  local c name score issue num state action
  while IFS= read -r c; do
    name=$(jq -r .name <<<"$c"); score=$(jq -r .score <<<"$c")
    issue=$(jq -c --arg n "$name" '.[$n] // null' <<<"$by_check")
    num=$(jq -r '.number // empty' <<<"$issue"); state=$(jq -r '(.state // "") | ascii_upcase' <<<"$issue")
    action="none"
    if [ "$score" -lt 0 ]; then
      action="not evaluated, left as it is"
    elif [ "$score" -ge "$BEST" ]; then
      if [ "$state" = OPEN ]; then ghw issue close "$num" -R "$REPO" --reason completed; action="closed #$num"; fi
    else
      body "$c" "$(jq -r --arg n "$name" '.[$n] // ""' <<<"$notes_json")" > "$tmp"
      local title="Scorecard: $name $score/$BEST"
      if [ -z "$num" ]; then
        ghw issue create -R "$REPO" --title "$title" --label "$LABEL" --body-file "$tmp"; action="opened"
      else
        if [ "$state" != OPEN ]; then ghw issue reopen "$num" -R "$REPO"; action="reopened #$num"; fi
        if [ "$(jq -r .title <<<"$issue")" != "$title" ] || [ "$(jq -r .body <<<"$issue")" != "$(cat "$tmp")" ]; then
          ghw issue edit "$num" -R "$REPO" --title "$title" --body-file "$tmp"
          [ "$action" = none ] && action="updated #$num"
        elif [ "$action" = none ]; then
          action="unchanged #$num"
        fi
      fi
    fi
    summary+=$'\n'"| $name | $score | $action |"
  done < <(jq -c '.checks | sort_by(.name)[]' "$results")

  # an open issue of a check Scorecard no longer has (renamed or removed)
  for num in $(jq -r --slurpfile r "$results" '[$r[0].checks[].name] as $have | to_entries[] | select((.value.state | ascii_upcase) == "OPEN" and (.key | IN($have[]) | not)) | .value.number' <<<"$by_check"); do
    ghw issue close "$num" -R "$REPO" --reason "not planned"
    summary+=$'\n'"| (check no longer reported) | | closed #$num |"
  done
  echo "$summary"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    { echo "## Scorecard $(jq -r .score "$results")"; echo; echo "$summary"; } >> "$GITHUB_STEP_SUMMARY"
  fi
}

case "${1:-}" in
  issues) shift; [ $# -ge 1 ] || { echo "usage: $0 issues RESULTS.json [NOTES.json]" >&2; exit 2; }; issues "$@" ;;
  *) echo "usage: $0 issues RESULTS.json [NOTES.json]" >&2; exit 2 ;;
esac
