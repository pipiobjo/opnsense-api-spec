# Operations

The pipeline runs unattended, and nobody is expected to watch it
([ADR 0012](adr/0012-quiet-operation.md)). Watching the repository's
issues (Watch -> Custom -> Issues) is enough to be told when a person is
needed.

## When a stopped pipeline is urgent

Published releases never become wrong. When the pipeline stops, new
OPNsense releases and plugin updates are simply not described yet. For a
new hotfix or plugin update of a known series, consumers use the nearest
older data and read back every write: not urgent, and a single failed run
sends no message; the next day's run is the retry.

A **new series** (for example 27.1, twice a year) is different: consumers
refuse to write to it until data for it exists (capabilities.md,
"Selecting the fragments"). From its release, the chain must deliver data
within the time set in requirements.md (F4). The watchdog reports a
release the mirror lists but the data does not cover after 7 days (table
below).

A new series also freezes the oldest tested one ([ADR 0026](adr/0026-tested-series.md)):
from then on only the two newest series are rebuilt and tested; the
frozen one stays published as it was. Nothing to do. A frozen series keeps the
generator that built it last; when a generator fix matters for it, a
dispatch of `pipeline.yml` with `rebuild-series` (for example `25.7`)
rebuilds it once and tests its newest release.

## The one issue: `needs-you`

`watchdog.yml` runs daily and keeps at most one open issue labelled
`needs-you`. It opens it when one of these is true:

| Condition | Clears when |
|---|---|
| No successful scheduled run of `pipeline.yml` for 7 days | a scheduled run succeeds |
| `pipeline.yml` is disabled by hand (a workflow GitHub disabled for inactivity is re-enabled without a message) | it is enabled again |
| A release whose catalog state the pipeline first built in the last 14 days lost typing against the release before it (`first_seen` in the index) | 14 days later |
| A release on the mirror has had no current data for 7 days: never built (packages not served; the important case is a new series) or kept on an old build (a rebuild could not get its packages) | data for it is built |
| `dev` has had commits that `main` lacks for 7 days and no `promote.yml` run is in progress (a failed promotion, an automatic dependency merge whose dry run broke, a push that started no run, or `dev` diverged from `main`) | `main` reaches `dev` |
| A watched workflow of another repository of the project (`spec-update.yml` and `watchdog.yml` of the Go client) has had no successful scheduled run for 7 days (or the entry's own threshold, `owner/repo:file.yml:hours`, for a workflow that runs weekly or monthly), or is disabled (never re-enabled from here) | it succeeds, or is enabled, in its own repository |
| A repository that pins the spec (`WD_PIN_CATALOG`, `WD_PIN_SPEC`: the Go client's and the provider's `tools/ci/catalog-ref` and `tools/ci/spec-ref`) has not taken over a data release or a spec commit on `main` that is 7 days old. Its pin job alternates between green (a day without a new proposal) and red, so it never goes stale; this condition is the signal for a pin that keeps failing | the pin lands |
| A repository has an open decision its automation cannot take from the data (`WD_DECISIONS`: the provider's fields that may be a released field OPNsense moved) | the decision is recorded (the provider's `internal/names/names.json`) |
| The Go minor needs a person: the image's (`tools/pins/Dockerfile`) differs from `mise.toml`, or it is no longer supported, about once a year (`tools/ci/pins.sh`) | both files get the new minor on `dev` (the image by digest), promoted |
| An entry of `verify/accepted.json` covered no failure in the newest contract test of any series (the upstream fault is gone; the entry would only hide a later one) | the entry is removed and the next pipeline run rebuilt the index |
| The newest contract test of a tested series refuted an unreviewed code form of a field class (`refuted_forms` in the index, [ADR 0018](adr/0018-field-checks.md)): OPNsense changed what a field takes | the form is reviewed and the release tested again with that generator |

A condition that cannot be read (the published state, a release, a watched
workflow) is not "nothing found": the check prints a warning and fails, so
the other repository's watchdog sees a stale `watchdog.yml`.

The issue is edited while the condition lasts and closed by the watchdog
when it is over. Nobody closes it by hand. Its text has four parts: what
is stale, why (the newest scheduled run since the last success that did
not succeed: failed, cancelled, timed out or never started, with the jobs
and steps that did not succeed), what happens if nobody acts, and how to
start the fix.

Not sent: an issue per failed run, digests, notification tests, dependency
pull requests that pass their checks.

## Scorecard

`scorecard.yml` runs [OpenSSF Scorecard](https://scorecard.dev) weekly and
after a change of branch protection. It publishes the result (the badge in
the README) and keeps one issue labelled `scorecard` per check below 10 of
10 (`tools/ci/scorecard.sh`): opened, edited when the result changes,
closed when the check reaches 10, reopened when it falls again. The issues
are a public record for people who want to judge the repository; none is a
`needs-you` issue, and nobody closes them by hand. Each issue shows an
assessment from `.github/scorecard-notes.json`: what was done, why the
check is accepted below 10 (one maintainer), or when it resolves without
action (the age of the repository). An issue whose assessment reads "none
yet" is a new finding: the maintainer fixes the cause or records the
reason it is accepted. A failed Scorecard run notifies nobody; the issues
keep the last result. Other repositories of the project use the same script at a
pinned commit.

## After a new OPNsense release

The daily run derives the data of a new release, tests it on a VM of that release
and publishes both. Three things need a person, and only these:

| What happened | Where it shows | Published? | What to do |
|---|---|---|---|
| A setting is neither confirmed nor explained | `tools/open-settings.sh` lists it from the published data; release notes: "reason not known"; a warning in the run. **No issue, nobody is notified** | yes, the data says so for this setting | [Explain or confirm a setting](#explain-or-confirm-a-setting), in the next session (skill `review-new-release`) |
| The firewall behaves differently from what the data says (contract test finding) | the run's summary; `needs-you` after 7 days | as a pre-release, "not verified" | find the cause: [Fixing the cause](#fixing-the-cause); a wrong statement: the skill `fix-wrong-statement` |
| A field needs special care (its value is kept elsewhere, a change must send it, a further call makes it effective) | as a finding of the row above: "takes a value", "loses its value", "never takes a value", "does not follow" | as above | read the PHP code, then one of the lists below |

Why a setting without a reason opens no issue: the release works, the data is
honest about the one setting, and [ADR 0012](adr/0012-quiet-operation.md) asks
for nothing a person has to do on an ordinary day.

What is kept by hand, and how a missing entry shows:

| List | Holds | A missing entry shows as |
|---|---|---|
| `internal/capability/unconfirmed.json` | why a setting cannot be confirmed | "reason not known" |
| `internal/verify/samples.json` | values that make an object valid, or a field's own value decide | "reason not known", or a skipped write |
| `internal/verify/classvalues.go` | one value for a field class whose checks are not described | "reason not known" |
| `internal/verify/relations.go` | which entries a class of field names | "no entry it can name was created" |
| `internal/verify/activation.go` | what a service needs to start; what the VM cannot start | a skipped activation |
| `internal/model/elsewhere.go` | volatile fields that are kept elsewhere or used; fields own code always fills | a finding |
| `internal/ir/requests.go` | fields every change must send | a finding |
| `internal/ir/followup.go` | calls that make a change effective | `call <endpoint>` in "Not described" ([ADR 0032](adr/0032-web-pages-as-a-source.md)) |

### Something is not described

`tools/open-settings.sh` and the release notes ("Not described") also name what no
resource covers:

- `call /api/...`: a web page calls it when it saves or applies. Read the action.
  It makes a change effective: `internal/ir/followup.go`, and a test of the effect in
  `internal/verify/activation.go`. It does something else (a test, a reset): a
  reason in `unconfirmed.json`.
- `settings <model>` or `list <model> <path>`: the generator does not read how its
  controller stores it. Add the form to `internal/controller`; a reason only when
  there is no API for it.

### Explain or confirm a setting

1. `tools/open-settings.sh`: release, resource and field.
2. Confirm it if that is possible at all. In this order: a value its class takes
   (`classvalues.go`), other values it needs (`samples.json`, `with`), an entry it
   names (`relations.go`). Try it on one VM with a part of the data first.
3. It is no setting (own code always fills it): `elsewhere.go`, `made`.
4. Only then a reason in `unconfirmed.json`. It says what is missing ("the test VM
   has no wireless card"), not that the test failed.
5. `tools/parallel.sh`, then `opnsense-api-spec unconfirmed`: it has to pass. Then
   `tools/consumer-check.sh`: the client has to manage with the data alone
   ([ADR 0033](adr/0033-the-test-knows-only-the-data.md)).

The skill `review-new-release` in `.claude/skills` goes through these steps.

## Fixing the cause

Start a session in this repository with the issue link. Typical causes:

| Cause | Fix |
|---|---|
| Contract test finding | read the check in the report, then the requests that led to it in `trace.jsonl` of the run's `verified-<release>-<part>` artifact; generator bug: fix it; correct upstream behaviour: an entry in `verify/accepted.json` with reason and evidence from two runs |
| Plugin not installable on the test VM (job step "Every plugin installed"; the release was published as a pre-release with the plugin untested) | read `install-<plugin>.log` in the run's `verified-<release>-<part>` artifacts: a package fault upstream clears with its next version; a fault of the test VM (proxy, dependency) is fixed in `tools/testvm.sh` |
| Contract test coverage below its floor in `promote.yml` | code that the VM no longer reaches: cover it with a unit test, or lower the floor with the measurements in the commit message (never on the publishing path, which only reports it) |
| New series with a different layout (image name, key, ABI) | adjust `tools/testvm.sh` or the key chain |
| A contract job reached a step limit (VM start 120 min, contract test 210 min), or warned at 80 % of it | a runner without KVM is slow (up to 70 min VM; the core leg's test about 125 min, estimated from 60 % of one VM's 204 min, 2026-12); a hang shows in the VM's `console.log` in the `verified-<release>-<part>` artifact. A single failure: nothing, if the next day's run passes (only that release waited; the others were published). The warning on every run: the test grew, split the legs further (`pipeline.yml`, job `contract`) |
| GitHub platform change | update the pinned action or step |
| Typing lost | read the release's diff for the listed controllers; extend the derivation, or confirm that upstream made them custom |

Every fix goes to the branch `dev`. `promote.yml` tests it with the code
gates and two dry runs of the pipeline and then moves `main`; the next
scheduled run closes the issue.

### A field class changed its checks

When a new release changes the code of a class whose checks the data
describes ([ADR 0018](adr/0018-field-checks.md)), the generator assumes the
new form checks what the reviewed one did, marks the fields' limits with
the form (`unreviewed`), and the contract test decides:

| The probes | Published | Issue |
|---|---|---|
| confirm the form (every claim judged as predicted at least once, none otherwise) | the limits, with `unreviewed` naming the form | none |
| never judge some claim (all its probes explained, rejected for other fields, or accepted and read back otherwise) | no limits, gap `validation-unknown` | none |
| refute it (one value accepted where the form predicts refused, or the reverse) | no limits, gap `validation-unknown` | `needs-you`, naming form, release and the value |

Nothing fails because of the form. The index lists each tested release's forms and
their state (`unreviewed_forms`). A refuted form is the one to review
first; a confirmed one when a session is held anyway. To review:

```sh
OPNSENSE_FORMS=$PWD/.cache/src go test ./internal/model -run TestForms -v | grep "NOT REVIEWED"
```

Compare the new form's code with the previous one; when the checks mean
the same (or the description in `internal/model/validation.go` reads the
difference from the code), add the hash with its releases to the class's
table, bump the generator and run the contract test.

## Changes and dependency updates

- `main` changes only through `promote.yml`; a live run refuses a commit
  that did not pass it. A failed promotion notifies nobody at once; `main`
  stays where it was, and after 7 days the watchdog opens the issue.
- Dependabot opens one grouped pull request per month for Go modules and
  for actions, against `dev`, for versions at least 7 days old.
  `automerge.yml` merges it when `ci.yml` passed and starts `promote.yml`.
- The Go toolchain is the newest patch release of the minor version in
  `mise.toml`. The `golang` image the tool scripts run in
  (`tools/pins/Dockerfile`) and the CI tools (`tools/pins/go.mod`) are
  Dependabot's too: the image weekly (patch releases and digest), the
  tools monthly. Only the Go minor is a person's step; the watchdog says
  when (see the conditions above).

## Keeping the schedules alive

GitHub disables scheduled workflows of public repositories after 60 days
without repository activity, all workflows of a repository on the same
day. The pipeline re-enables itself and the watchdog on every scheduled
run, and the watchdog re-enables the pipeline. Because one repository's
workflows can stop together, the repositories of the project watch each
other with the same script: this watchdog checks the Go client's
`spec-update.yml` and `watchdog.yml`, the client's watchdog checks
`pipeline.yml` and `watchdog.yml` here (variable `WD_WATCH` of
`tools/ci/alerts.sh`; reading another public repository needs no extra
rights). A watchdog that fails, for example because the GitHub API
changed, is therefore noticed by the other repository after 7 days. Only
if every repository stops at once does it take an outside check, for
example monitoring that the newest `opnsense-*` release is not much older
than the newest OPNsense release.

## Checking by hand

```sh
GITHUB_REPOSITORY=pipiobjo/opnsense-api-spec ALERTS_DRY_RUN=1 WD_PROMOTE=promote.yml \
  WD_WATCH="pipiobjo/opnsense-api-go:spec-update.yml pipiobjo/opnsense-api-go:watchdog.yml" \
  tools/ci/alerts.sh check
tools/ci/alerts_test.sh
```

`ALERTS_DRY_RUN=1` prints the issue it would open, edit or close instead
of doing it.

The variables of `tools/ci/alerts.sh` (own workflow, watched workflows,
promotion, stale time) are listed at the top of the script; other
repositories of the project use the same script at a pinned commit.

## Publishing rights

Publishing is split by rights ([ADR 0015](adr/0015-publish-without-build-code.md)):
the job that runs the generator and its dependencies (`prepare`) has a
token that can only read; the job that writes releases and requests the
provenance attestation (`upload`) runs only `gh` and shell scripts from
the repository and starts only in live runs. A dry run therefore never
holds a token that can sign. The attestation is requested before the
upload, so each release carries it as the asset `SHA256SUMS.sigstore.json`
(`tools/ci/assets.sh`); `check-published.sh` requires it on everything the
run published and verifies it. `publish.sh` deletes release assets that no
longer belong to a release, and the check of what was published runs
before the state is saved, so a failed check is repeated by the next run.

## State

The pipeline's memory is the release `state` (`dist.tar.zst`, `index.json`;
ADR 0008): every contract test result of every release lives there. Three
checks keep it from being lost or replaced unnoticed (`tools/ci/state.sh`):

- Only a `state` release that does not exist (HTTP 404) starts a run from
  scratch. Any other read failure fails the run; the next day retries.
- The upload job attests `dist.tar.zst` and `index.json` before saving
  them, and a live run builds only on a state with that attestation
  (`pipeline.yml` on `main`). Dry runs warn and go on; they publish
  nothing.
- A run that would save fewer releases with a contract test record than
  it restored fails before publishing anything.

Each save keeps the state it replaces as `previous-dist.tar.zst` and
`previous-index.json`. To roll back one run, download those two and upload
them as `dist.tar.zst` and `index.json` (`gh release upload state
--clobber`); their attestations still match. A state that was changed in
any other way needs one manual run with `accept-unattested-state` on (a
state from before attestations existed is accepted with a warning until
2026-12-02, so the first live run attests it without a person); a deliberate loss of contract test history
(for example a reset) one with `allow-fewer-verified` on. Both are inputs
of a manual `pipeline.yml` run and never apply to the schedule. Do not
delete the `state` release once Immutable Releases are on: a release
created afterwards can never replace its assets again, and the tag name
cannot be reused.
