#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Tests of tools/ci/scorecard.sh without GitHub: the issue list comes from
# SCORECARD_ISSUES, write calls are printed (SCORECARD_DRY_RUN=1) and
# checked.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="$HERE/scorecard.sh"
export SCORECARD_DRY_RUN=1 GITHUB_REPOSITORY=example/repo
unset GITHUB_STEP_SUMMARY
fails=0
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT

check() { # check NAME OUTPUT TEXT [absent]; TEXT may span lines
  if [ "${4:-}" = absent ]; then
    if [[ "$2" == *"$3"* ]]; then echo "FAIL $1: unexpected '$3'"; fails=$((fails + 1)); else echo "ok   $1"; fi
  else
    if [[ "$2" == *"$3"* ]]; then echo "ok   $1"; else echo "FAIL $1: missing '$3'"; printf '     %s\n' "$2"; fails=$((fails + 1)); fi
  fi
}

# results NAME=SCORE ...: a Scorecard JSON result; ten other checks,
# at 10 unless named, so every file has at least ten checks
results() {
  local f="$dir/results-$RANDOM.json" args=("$@")
  for n in Binary-Artifacts Dangerous-Workflow License Pinned-Dependencies Token-Permissions Vulnerabilities Dependency-Update-Tool Security-Policy CI-Tests SAST; do
    printf '%s\n' "${args[@]}" | grep -q "^$n=" || args+=("$n=10")
  done
  printf '%s\n' "${args[@]}" | jq -R 'split("=") | {name: .[0], score: (.[1] | tonumber), reason: "reason of \(.[0])",
      details: ["Warn: detail of \(.[0])", "Info: a line naming @someone"], documentation: {short: "what \(.[0]) checks", url: "https://example/\(.[0])"}}' \
    | jq -s '{date: "2026-12-02", score: 5.5, checks: .}' > "$f"
  echo "$f"
}
run() { # run ISSUES RESULTS [NOTES]
  SCORECARD_ISSUES="$1" "$S" issues "${@:2}" 2>&1 || echo "scorecard.sh exited $?"
}
issue() { # issue NUMBER STATE CHECK [TITLE [BODY]]
  jq -nc --argjson n "$1" --arg s "$2" --arg c "$3" --arg t "${4:-Scorecard: $3}" --arg b "${5:-<!-- scorecard-check: $3 -->
old text}" '{number: $n, state: $s, title: $t, body: $b}'
}
list() { jq -sc . <<<"$(printf '%s\n' "$@")"; }

r=$(results Code-Review=0 Fuzzing=10 Packaging=-1 Maintained=3)
echo '{"Code-Review": "one maintainer; main moves only after promotion"}' > "$dir/notes.json"
out=$(run '[]' "$r" "$dir/notes.json")
check "below 10: one issue opened" "$out" "gh issue create -R example/repo --title Scorecard: Code-Review 0/10 --label scorecard"
check "below 10: every such check" "$out" "--title Scorecard: Maintained 3/10"
check "at 10: no issue" "$out" "Fuzzing 10/10" absent
check "not evaluated: no issue" "$out" "--title Scorecard: Packaging" absent
check "not evaluated: reported" "$out" "| Packaging | -1 | not evaluated, left as it is |"
check "body: hidden marker" "$out" "| <!-- scorecard-check: Code-Review -->"
check "body: score and link" "$out" "rates **Code-Review** at **0 of 10**"
check "body: viewer link of this repository" "$out" "uri=github.com/example/repo"
check "body: what the check looks for" "$out" "What the check looks for: what Code-Review checks ([description](https://example/Code-Review))"
check "body: details in a code block (no mentions)" "$out" $'  | ```text\n  | reason of Code-Review\n  | Warn: detail of Code-Review\n  | Info: a line naming @someone\n  | ```'
check "body: the note" "$out" "Assessment: one maintainer; main moves only after promotion"
check "body: no note for other checks" "$out" $'  | ```\n  | \n  | Assessment: none yet.'
check "body: closes itself at 10" "$out" "closes it when the check reaches 10 of 10."
check "body: claims no one must act" "$out" "nobody needs to act" absent
check "never needs-you" "$out" "needs-you" absent
check "summary table" "$out" "| Code-Review | 0 | opened |"
check "succeeds" "$out" "scorecard.sh exited" absent

# the exact body of an opened issue, to simulate an unchanged result
body=$(sed -n 's/^  | //p; s/^  |$//p' <<<"$(run '[]' "$(results Code-Review=0)")")
r=$(results Code-Review=0)
out=$(run "$(list "$(issue 4 OPEN Code-Review "Scorecard: Code-Review 0/10" "$body")")" "$r")
check "unchanged: no write" "$out" "gh issue" absent
check "unchanged: reported" "$out" "| Code-Review | 0 | unchanged #4 |"

out=$(run "$(list "$(issue 4 OPEN Code-Review "Scorecard: Code-Review 0/10")")" "$r")
check "changed result: edited" "$out" "gh issue edit 4 -R example/repo --title Scorecard: Code-Review 0/10 --body-file"
check "changed result: not reopened or created" "$out" "issue create" absent

out=$(run "$(list "$(issue 4 OPEN Code-Review)")" "$(results Code-Review=10)")
check "reached 10: closed" "$out" "gh issue close 4 -R example/repo --reason completed"
check "reached 10: nothing else" "$out" "issue edit" absent

out=$(run "$(list "$(issue 4 CLOSED Code-Review)")" "$(results Code-Review=10)")
check "closed and at 10: no write" "$out" "gh issue" absent

out=$(run "$(list "$(issue 4 CLOSED Code-Review)")" "$r")
check "fell again: reopened" "$out" "gh issue reopen 4 -R example/repo"
check "fell again: text updated" "$out" "gh issue edit 4"
check "fell again: no second issue" "$out" "issue create" absent

out=$(run "$(list "$(issue 4 OPEN Code-Review)" "$(issue 9 CLOSED Code-Review)")" "$r")
check "two issues of one check: the open one is used" "$out" "gh issue edit 4"
check "two issues of one check: the closed one stays" "$out" "reopen 9" absent
out=$(run "$(list "$(issue 4 CLOSED Code-Review)" "$(issue 9 CLOSED Code-Review)")" "$r")
check "two closed issues of one check: the newest is reopened" "$out" "gh issue reopen 9"

out=$(run "$(list "$(issue 4 OPEN Packaging)")" "$(results Packaging=-1)")
check "not evaluated: open issue left as it is" "$out" "gh issue" absent

out=$(run "$(list "$(issue 5 OPEN Old-Check)")" "$(results)")
check "check no longer reported: closed" "$out" "gh issue close 5 -R example/repo --reason not planned"

out=$(run "$(list "$(issue 6 OPEN Other "Something else" "no marker")")" "$(results)")
check "issue without marker: not touched" "$out" "gh issue" absent

jq '.checks |= .[:5]' "$(results Code-Review=0)" > "$dir/short.json"
out=$(run "$(list "$(issue 4 OPEN Code-Review)")" "$dir/short.json")
check "incomplete result: refused" "$out" "not a complete Scorecard result"
check "incomplete result: nothing written" "$out" "gh issue" absent
check "incomplete result: fails" "$out" "scorecard.sh exited 1"

jq '(.checks[] | select(.name == "Code-Review") | .details) = [range(50) | "line \(.)"]' "$r" > "$dir/long.json"
out=$(run '[]' "$dir/long.json")
check "long details: cut" "$out" "  | ... 10 more lines"
check "long details: first lines kept" "$out" "  | line 39"
check "long details: rest left out" "$out" "  | line 40" absent

if [ "$fails" -ne 0 ]; then echo; echo "$fails failed"; exit 1; fi
echo; echo "all passed"
