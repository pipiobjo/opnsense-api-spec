# 0027: Every release lists its resources and how far each was tested

Status: implemented (2026-12-15)

## Context

A user who considers this data wants to know two things: is the part of
OPNsense I use covered, and was it tested. Both were published, but only
as JSON of several megabytes (`verified.json`, the capability data).
`coverage.md` answers another question: how much of the API is typed.

## Decision

- The notes of every release `opnsense-<release>` end with an overview: a
  summary by result, then per package a table with every resource, its
  result, how many of its fields are confirmed, and the reason where a write
  is not confirmed. `releases/latest` is the fixed link to the newest
  tested release.
- The command `overview` writes it from the capability data
  (`internal/capability/overview.go`), the same data clients read. There
  is no second evaluation of the test reports.
- The result is the one of the release's own series. (The published data
  has one result per fragment, the worst of all series: of the tested
  series the newest generator's, of a frozen series its last one.) A result that
  comes from another release, because the resource is defined identically
  there, names that release.
- The results, from the statuses only, never from message text:

  | Result | Rule |
  |---|---|
  | written | the write cycle passed, and no read or probe failed |
  | nothing to write | settings without a field of their own |
  | nothing to manage | the model is kept in memory only (`:memory:`) and has no entry list (interface assignments have one, stored by own code), or nothing can add or change its entries |
  | write not confirmed | the write cycle was skipped |
  | not testable | the write cycle was skipped because the test VM lacks a device (since 0.30.0) |
  | write not tested | no write cycle ran |
  | differs | a known gap, an accepted upstream fault or a failure |
  | not tested | no result applies to this release |

- A field is confirmed when it held a value, not the empty one, and read it
  back. The first version counted every field the test had touched; in 850
  of 4273 fields of the written resources of 26.7.11 that was only the empty
  value or refused ones. Known differences of single values are named also
  for written resources.
- The overview says that the test stores values and never applies them.
- Text from the firewall is shown as a code span, so that it cannot act as
  Markdown or notify a GitHub user.
- When only the overview of a release changed, the pipeline edits its
  notes and leaves the files, the attestation and the named commit alone.

## Consequences

- Nothing to maintain: the overview follows every contract test. A test on
  one release can change the overview of others in its series.
- The table cannot be filtered. A web page could be built from the same
  data; it would be one more public service to run.
- GitHub limits notes to 125000 characters. The command fails above
  120000 instead of cutting the table.

## Evidence

- 2026-12-15, published state, 36 releases: 46 to 51 KB for 26.7.x.
  26.7.11: 394 resources in 63 packages, 268 written, 69 nothing to
  write, 39 write not confirmed, 13 write not tested, 5 differ; 4033 of
  4895 fields tried (counted as in the first version).
- Reading the published result instead of the series' own one would have
  shown 92 of these 394 resources as tested on 26.1.11 although 26.7.11
  was tested too.
- Tests: `TestOverview`, `TestOverviewLevels`, `TestOverviewCode`,
  `publish_test.sh` ("overview ...").
