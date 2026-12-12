# Requirements

What the project must achieve: this repository (the API description and
capability data), the Go client
[opnsense-api-go](https://github.com/pipiobjo/opnsense-api-go), and an
OpenTofu/Terraform provider and an MCP server, both planned. Each repository's
`docs/testing.md` traces its tests back to these IDs. How the parts work:
[concepts.md](concepts.md).

## Goal

An OpenTofu provider for OPNsense, and an MCP server that gives AI agents
safe access to it. On the way, two things that did not exist: an API
description generated from OPNsense itself, and a Go client that adapts
to the firewall it talks to.

## Functional requirements

| ID | Requirement |
|---|---|
| F1 | The provider works with the OPNsense core and with plugins. |
| F2 | It works with different OPNsense versions and different plugin versions, including plugin versions that differ on the same OPNsense version and change their API. |
| F3 | Spec, client and provider are separate and reusable on their own (a client in another language, an MCP server, a fork). |
| F4 | The spec is upgrade safe: a new OPNsense or plugin release produces and publishes a new spec automatically, with the next daily run after the mirror serves its packages. When that is not possible (a new series the derivation does not handle, packages not served), a person is told within 7 days (watchdog conditions `stale` and `missing`). |
| F5 | The client is released on its own. |
| F6 | Nothing is sent that the firewall's version does not have; a write that did not take effect is an error, never silent (OPNsense ignores unknown keys and answers "saved"). Limits, each documented where it applies: `write_only` fields (passwords, keys) cannot be read back, so their effect is not confirmed; `transformed` fields are compared after OPNsense's normalisation; the raw `Call` method bypasses these checks. |
| F7 | The client has a read-only mode: it reads everything but sends nothing that changes the firewall, for analysis and for assistants that help configure (2026-11-17). OPNsense privileges cannot express this, because each grants reading and writing together. |

## Quality requirements

| ID | Requirement |
|---|---|
| Q1 | Everything is tested automatically in CI. Tests must be able to fail: a check that cannot go red does not count. |
| Q2 | As secure as possible: small attack surface, no secrets where avoidable, verified inputs, TLS verified by default (an explicit switch to disable it exists). |
| Q3 | Documentation lets other people follow the approach, use the parts, and adapt them in a fork, without knowing OPNsense internals or the project's history. |
| Q4 | No routine maintenance: after the initial work it runs by itself. A person is told only when action is needed, with what happened and what to do. |
| Q5 | A stable implementation with a clear architecture before anything is released. |
| Q6 | Design consistency: the same problem is solved the same way; code is reused, not copied. |
| Q7 | Quality evidence is visible: coverage reports with a floor, software bills of materials, and a document per repository that says what is tested, how, and what is not. |

### Acceptance conditions

A release gate (client v0.1, a provider release, the MCP server) checks
these; each condition is either automated or a named, recorded review.

| ID | Met when |
|---|---|
| Q1 | (a) Every test is named under the claim it shows in `docs/testing.md` (`TestEveryTestIsDocumented`). (b) Coverage stays above the floor of each profile (`tools/ci/coverage.sh`; unit profiles everywhere, VM profiles in `promote.yml`). (c) Each repository's table of targeted mutants is killed on every run (`TestMutantsAreKilled`; here: signature, checksum, revoked key, version order, shape types, known-gap narrowing, root key as data, no guessed root key, accepted match, failure rule, test instance host; in opnsense-api-go: write result checks, read-back, existence, delete confirmation, both read-only layers, pin, CA, paths, values in errors, the secret rule, write verification, resolver); a new security or verdict check is added to its repository's table. (d) Every new check's commit names the break it was seen failing for. (e) Summaries count skipped and tolerated checks separately from passed ones. |
| Q3 | (a) Each repository has a README (what and how to use), a concepts or design document, `docs/testing.md`, `docs/development.md` (build, test, change) and CONTRIBUTING. (b) Every decision someone might question is an ADR with context, decision, consequences and evidence, listed in the ADR index with its status. (c) Before a release, a reader with only the public repository (no private notes, no history; a fresh agent counts) follows the README and `development.md` from a clean clone to a passing local test run, and the steps it could not follow are fixed. |
| Q4 | Measured over the 30 days before the release, from the repositories' own records: (a) no commit by a person was needed to keep the scheduled runs green or publishing: commits that only change a coverage floor, `verify/accepted.json`, a skip allowlist or a tolerance list count as needed, unless they follow a new OPNsense series or an upstream fault recorded with evidence; (b) every `needs-you` issue the watchdog opened names a cause in its text that the fix confirmed, and closed itself after the fix; (c) every tolerance entry (`verify/accepted.json`, the client's `apply-failures.json`) has a `match`, and an entry that no current test needed is reported in the `needs-you` issue, not only in a log. |
| Q5 | (a) No open high or critical finding from the most recent architecture review board, and that review is less than three months old. (b) The public surface (the client's exported API, capability format 1, the provider schema) had no breaking change in the four weeks before the release. (c) CI and the contract or acceptance tests are green on every supported series with the release candidate. (d) For the provider: the stop rule of the first slice passed (empty plan after apply, readable diffs, import) on all supported series. |
| Q6 | (a) One implementation per concept; the layout table in `docs/development.md` names where each lives (version order, PHP scanning, failure rule, signature checks), and a second copy, also in shell, jq or YAML, is a finding. When two repositories need the same rule, both test against one published table (`version-order.json`). (b) Vocabularies are typed constants with documentation (`TestEveryCodeIsDocumented` for gap codes); behaviour never depends on message text. (c) Before a release, a design review with a fresh reader finds no duplicated helper and no file over about 500 lines doing several jobs, or the findings are fixed. |

## OpenTofu/Terraform provider (planned)

| ID | Requirement |
|---|---|
| P1 | Secrets: a field the client classifies as secret (`FieldInfo.Secret` of opnsense-api-go: every `write_only` field, and free-text fields named like a password, passphrase, secret, key, token, community, credential or OTP seed, by one tested rule with a golden list over the published data) is a `Sensitive` attribute: hidden in plan output and logs, kept in state so its drift stays visible as "(sensitive value)" (P2). Only a field the firewall never returns (`write_only`, whose `get` answers it empty) is a write-only attribute, not stored in state or plan. Diagnostics never contain the values of these fields (the client's errors name fields only); values of other fields appear only where they explain a difference (sent and read back), so the user can act on it. |
| P2 | Drift: every readable field is compared on refresh. `write_only` fields cannot drift-detect; this is stated in the resource documentation. |
| P3 | Data: the provider embeds one immutable capability data state (`catalog-v1-<data_id>`), verified at build time (checksums and attestation) with opnsense-api-go's `tools/ci/catalog.sh` and embedded with `go:embed` (the client's ADR 0003), and reports its `data_id`. It does not load data at run time; a new data state reaches users with a provider release. |
| P4 | Verification is visible: a resource or field not verified on the firewall's version gives a warning in plan, not silence. |
| P5 | A firewall on a series newer than the data can be read (refresh, import, data sources) with the newest data, marked unverified; changes are refused with a message that names the data to update. |
| P6 | Apply semantics survive the process: a change saved but not applied (failure, lost answer) is applied on the next run; plan shows it. |
| P7 | Tested like the client (Q1, Q7): acceptance tests on the throwaway VM for every supported series, coverage with a floor, a `docs/testing.md`. |
| P8 | Attribute names are stable: once released, an attribute keeps its name and its state across OPNsense versions, also when OPNsense moves the field. A move is mapped to the existing attribute (one attribute, several field paths, each valid for its releases), never by a second attribute or a state upgrade. Before a mapping exists, the moved field is unavailable on the affected releases with a plan-time message ([ADR 0014](adr/0014-attribute-identity-and-moves.md)). |

## MCP server (planned)

| ID | Requirement |
|---|---|
| M1 | An MCP server gives AI agents access to OPNsense. It lives in its own repository, is released on its own, and is built on opnsense-api-go: no HTTP code and no API knowledge of its own. |
| M2 | A small, fixed set of generic tools, not one tool per resource and operation (about 390 resources): `list_resources`, `describe_resource` (fields, types, options and flags from the capability data), `get`, `list`, `add`, `set`, `delete`, `apply`, each taking the resource ID as a parameter. The tool set is the same for every OPNsense version; what exists comes from the connected firewall's data at run time. The provider's generic engine follows the same pattern. |
| M3 | The client's guarantees reach the agent (F2, F6): nothing is sent that the firewall's version does not have, every write is read back, and errors come back as tool errors whose message says what failed and what to do. |
| M4 | Read-only by default, through the client's read-only mode (F7). Writing tools exist only when the operator enables them in the configuration; `delete` and `apply` can be enabled separately; an optional allowlist limits the resources or packages a session may touch. |
| M5 | Credentials come only from the operator's environment or a file, never from tool input, and never appear in tool output or logs. TLS is verified as in the client. No generic raw-call tool: it would bypass every check. Local transport (stdio) first; a network transport only with authentication. |
| M6 | Values read from the firewall (descriptions, names, log lines) are returned as data; the tool descriptions say they are untrusted, because they can contain text that looks like instructions. |
| M7 | Secrets stay hidden: fields the client classifies as secret (`FieldInfo.Secret`, the same rule as P1) are masked in tool output unless the operator allows them; `write_only` fields are among them. |
| M8 | Every mutation is logged for the operator: tool, resource, ID and the names of the changed fields, without secret values. |
| M9 | Tested like the client (Q1, Q7): protocol tests against a fake firewall, integration tests on the throwaway VM for every supported series, coverage with a floor, a `docs/testing.md`. |

## Constraints

| ID | Constraint |
|---|---|
| C1 | Tests never run against a real firewall; only against throwaway VMs on `127.0.0.1` with keys created inside them. Code refuses other targets. |
| C2 | CI needs no secrets beyond the workflow token; credentials of real firewalls never enter a repository, a test or a log. |
| C3 | Examples and fixtures use documentation addresses only (`192.0.2.0/24`, `example.com`). |

## Decisions that refine the requirements

| Date | Decision |
|---|---|
| 2026-11-15 | Unattended operation: a stopped pipeline is stale, never wrong; one self-closing issue after 7 days without a successful run, nothing for a single failure ([ADR 0012](adr/0012-quiet-operation.md)). |
| 2026-11-15 | The client carries no data and has no data release stream of its own; the provider embeds the data. |
| 2026-11-15 | The capability format is published once the provider has used it. |
| 2026-11-16 | The client is re-tested when this repository publishes new data: daily before the first stable release, weekly or monthly after it. |
| 2026-11-17 | A firewall on a series newer than the data is refused with a typed error; a package older than all data is read-only. |
| 2026-11-18 | After the architecture review: the capability data is published before the provider uses it, as GitHub pre-releases without a stability promise: one immutable release per data state (`catalog-v1-<data_id>`) and a rolling `catalog` for the newest (capabilities.md, "Identity and releases"). Replaces the 2026-11-15 decision to wait for the provider. |
| 2026-11-18 | The provider embeds a fixed data state and can load a newer attested one at run time (P3). Replaced on 2026-11-24. |
| 2026-11-18 | A firewall on a newer series can be read with the newest data, marked unverified; writes stay refused (P5; refines 2026-11-17). |
| 2026-11-18 | Q1, Q3, Q5 and Q6 got acceptance conditions. Q1's lasting proof is a fixed table of targeted mutants run on every push (`TestMutantsAreKilled`), not a general mutation tool, whose survivors would need sorting by a person on every run ([testing.md](testing.md#how-we-know-a-test-can-fail)). |
| 2026-11-18 | Provider attributes are named once from the field path in the newest data at their first release and recorded in an append-only name table; a field move adds a path to the existing attribute. `moved_from` is not generated: OPNsense states moves only in migration code, and matching removed and added fields by name found one move in fourteen candidates (P8, [ADR 0014](adr/0014-attribute-identity-and-moves.md)). The first slice's resources need no mapping. |
| 2026-11-24 | After the architecture review: secrets are `Sensitive` attributes kept in state with drift detection; write-only only for fields the server never returns. The classification lives in the client (`FieldInfo.Secret`), not in the data format; P1 and M7 refer to it. |
| 2026-11-24 | Data is embedded only: the provider and the MCP server embed a pinned `catalog-v1-<data_id>` at build time; loading at run time is dropped from P3 (opnsense-api-go ADR 0003). |
| 2026-11-24 | After the architecture review: publishing is per release (one release's contract failure or uninstallable plugin no longer stops the others; the run stays red, ADR 0008). Coverage floors: unit profiles enforced everywhere, one point below the lowest measurement; VM profiles reported in every run, enforced only where code changes are tested (`promote.yml`, client push CI), three points below. Q4 got acceptance conditions. |
| 2026-11-17 | The provider and the MCP server build on the Go client. Code generators for other languages are not run as long as every consumer is Go ([ADR 0007](adr/0007-openapi-3-1.md)). |
| 2026-12-12 | Supported series are the two newest (the current and the previous one); they are rebuilt and contract-tested. Older series are frozen: published as last built and tested, marked in the index and the capability data ([ADR 0026](adr/0026-tested-series.md)). "Every supported series" in Q5, P7 and M9 means these two. |
