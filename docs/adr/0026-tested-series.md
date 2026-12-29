# 0026: The two newest series are tested; older series are frozen

Status: accepted 2026-12-12, implemented

## Context

The pipeline built and tested every series from `-series-floor` (25.7) on.
With every new OPNsense series the work grew: a new series every six
months, each with its own test VM in every run that needs one, and every
generator change rebuilt all releases of all series.

OPNsense has no long-term support. Only the newest series receives
security updates; when a new major release comes out, all earlier series
are end of life. The Business Edition is no exception: it is released in
April and October on a community release of the series before (26.4 on
26.1.6, 26.10 on 26.7.7). Firewalls that have not been upgraded yet and
Business Edition firewalls therefore run the previous series for some
months; nobody should run anything older.

Dropping old series from the data would break users of those firewalls
on the next update of a client or provider, and each removal would need a
person to release it.

## Decision

- The newest `pkgrepo.TestedSeries` (2) series on the mirror are
  **tested**: rebuilt when their packages or the generator change, and
  contract-tested on a VM. Which series those are is derived from the
  mirror and the index (`pkgrepo.FrozenSeries`), not configured.
- Older series from the floor on are **frozen**:
  - `matrix -series all` does not build them; naming one explicitly
    (`matrix -series 25.7`) still does, for a manual rebuild.
  - The index marks their releases `frozen`. The contract test plan
    (`VerifyPlan`, `Newest`, the client smoke test in the pipeline) leaves
    them out.
  - Their files, compositions, fragments and contract test results stay in
    `dist/`, in the index, in the published releases and in the
    capability data, unchanged. `catalog.json` lists them in
    `frozen_series`, so that consumers can say so.
  - `needs_verification` compares the last test's generator with the
    generator that built the release (the index entry's `generator`), not
    with the current one: a frozen release built and tested by the same
    generator stays verified. For releases that are rebuilt nothing
    changes, they are built by the current generator.
  - Where a plugin fragment is shared across series, a frozen series'
    result still counts: format 1 has one result per fragment, which
    applies to every series, and a frozen series' users must not see
    another series' pass where their own test failed. The catch: a stale
    failure on a frozen series keeps such a fragment down until a person
    tests that release again. Among the tested series only the newest
    generator's results count (an older release of a tested series is not
    tested again, and an older verifier judged by replaced rules); a frozen
    series is exempt from that, since no newer generator tests it. Refuted code forms from a frozen series do not keep
    a watchdog alert open, since no test can close it. Accepted entries
    still count as used by a frozen series' last test.
- The signing key chain still walks from the floor (25.7): the newest core
  of each series introduces the next series' key ([ADR 0005](0005-signing-key-chain.md)).
- Release notes of a frozen release say that it is frozen and name the
  generator that built it.

Frozen does not mean rebuilt without testing. A rebuild by a newer
generator changes fragments, so the release would lose its test results,
and consumers would see verification levels drop each time.

## Consequences

- At most two series need a VM per run, however many series exist.
- In January and July a new series makes the oldest tested one frozen, with
  no change to code or configuration. Consumers keep working with frozen
  data; they can tell it apart and warn.
- A frozen series does not get fixes of the generator. If a generator bug
  matters for it, a person rebuilds and tests it on purpose: a dispatch of
  `pipeline.yml` with `rebuild-series: 25.7` builds the series with the
  current generator and contract-tests its newest release (`plan
  -rebuilt`); locally `matrix -series 25.7` and a run of that release. The
  series stays frozen, on the new state.
- The newest release of a frozen series keeps the status it had at its
  last build (`provisional`, if no later patch release was built).

## Evidence

- 2026-12-12, local data (36 core versions, 25.7 to 26.7.10): the index
  with this rule differs from the previous one only in `frozen` (12
  releases of 25.7) and `generator`; the full local test run plan goes
  from 25.7.11, 26.1.11, 26.7.10 to 26.1.11, 26.7.10. The capability data
  differs only in `frozen_series`. A first version left frozen results out
  of shared fragments; it was dropped before release because it would
  show 25.7 firewalls a result of 26.1 (two fragments, os-iperf and
  os-web-proxy-sso, would have changed their source).
- Tests: `TestFrozenSeries`, `TestFrozenSeriesInIndex`,
  `TestMatrixSkipsFrozenSeries`, `TestNeedsVerification`,
  `TestVerificationPerSeries`, `publish_test.sh` ("frozen: ...").
- 2026-12-18: 25.7 was still published with the data of generator 0.18.0,
  the version that froze it; no fix of 0.19.0 to 0.40.0 reached it. Example:
  the cron jobs' `setJob` exists in the PHP code of every 25.7 release, but
  0.18.0 read it as signature-only, so the data had no `set` and consumers
  replaced a job instead of changing it. The pipeline had no way to rebuild
  a frozen series on the published state; `rebuild-series` and `plan
  -rebuilt` (`TestVerifyPlan`) were added for it, and 25.7 was rebuilt with
  0.40.0 on 2026-12-21. Locally first: the whole series built in 63 s, no
  warning; 25.7.11 on 7 VMs: 10388 ok, 23 known gaps, 1 accepted, 162
  skipped, no mismatch or error; 68 plugins installed together. Against the
  published 0.18.0 result two confirmations were lost, both wrong under
  0.18.0 and withdrawn (NetBird setupKey is never read back; stunnel's
  general.enabled is overwritten by its save).
