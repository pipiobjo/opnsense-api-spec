# Architecture decision records

| # | Decision | Status |
|---|---|---|
| [0001](0001-packages-as-source-of-truth.md) | Release packages, not git or docs, are the source of truth | accepted, implemented |
| [0002](0002-explicit-derivation-no-guessing.md) | Pattern-based extraction with explicit derivation levels; never guess | accepted, implemented |
| [0003](0003-fragments-by-api-content.md) | Fragments identified by API content instead of one spec per release number | accepted, implemented (superset view planned) |
| [0004](0004-contract-tests-throwaway-vm.md) | Contract tests against a throwaway, isolated VM with a snapshot-pinned package proxy | accepted, implemented |
| [0005](0005-signing-key-chain.md) | Follow signing key rotation only through OPNsense's signed key chain | accepted, implemented |
| [0006](0006-client-capability-layer.md) | Consumers need a capability layer; the server ignores unknown keys | accepted, implemented (capability data, ADR 0010; consumer: opnsense-api-go) |
| [0007](0007-openapi-3-1.md) | OpenAPI 3.1 as the only output format, with compatibility checks per build | accepted; schema validation and Go gate blocking; openapi-generator checks deferred (2026-11-17) |
| [0008](0008-pipeline-and-publishing.md) | Daily pipeline on hosted runners; GitHub releases as publication and state | accepted, implemented |
| [0009](0009-generated-write-values.md) | Generated write values, read-back and prerequisite entries in the contract test | accepted, implemented |
| [0010](0010-capability-data.md) | Capability data per package (plain JSON with variants by fragment) instead of an OpenAPI superset | accepted |
| [0011](0011-testvm-action.md) | The test VM as a composite action in this repository, used by the contract job and by other repositories | accepted, implemented |
| [0012](0012-quiet-operation.md) | Quiet operation: one self-closing signal after 7 stale days, `main` only through dry runs, dependencies update themselves | accepted, implemented |
| [0013](0013-sbom.md) | Software bills of materials: per release (OPNsense packages) and per generator version | accepted; published once `SBOM_PUBLISH` is on |
| [0014](0014-attribute-identity-and-moves.md) | Provider attribute names are fixed once; field moves are mapped in the provider's name table, `moved_from` is not generated | accepted 2026-11-18 (P8) |
| [0015](0015-publish-without-build-code.md) | Publishing rights only in a job that runs no build code; dry runs never hold an id-token | accepted, implemented |
| [0016](0016-parallel-local-runs.md) | Parallel local test runs with plugin groups and a conflict check; CI keeps every plugin on each VM (two legs per release since 2026-12-12) | accepted, implemented |
| [0017](0017-field-probes.md) | Field probes: every claim of the data about a field is tried on the firewall, with the predicted verdict | implemented |
| [0018](0018-field-checks.md) | Field checks: what a field class checks (formats, patterns, forbidden characters) as data, for reviewed code forms only | implemented |
| [0019](0019-offered-values.md) | Values the firewall offers: select fields whose accepted keys come from the firewall's configuration (interfaces, certificates, entries of other lists) | implemented |
| [0020](0020-every-claim-probed.md) | Every published rule is probed: values built from the pattern, the stored case (`ChangeCase`) as data, a gate over a whole release | implemented |
| [0021](0021-provenance-asset.md) | The provenance attestation of `SHA256SUMS` as the release asset `SHA256SUMS.sigstore.json` | implemented |
| [0022](0022-write-conversions.md) | Conversions on write (`setValue`) of reviewed forms as `limits.write`; the rest stays `custom-write` | implemented |
| [0023](0023-data-for-building-objects.md) | Settings samples, relation filters and the keys a get action adds, so consumers can build objects from the data | implemented |
| [0024](0024-activation-endpoints.md) | Activation endpoints from the service class, and further service actions (`apply_more`) | implemented |
| [0025](0025-hand-written-item-actions.md) | Hand-written item actions of older controllers typed; lists no operation writes are reported | implemented |
| [0026](0026-tested-series.md) | The two newest series are rebuilt and tested; older series are frozen and stay published | implemented |
| [0027](0027-test-overview.md) | The release notes list every resource and how far it was tested | implemented |
| [0028](0028-write-answers.md) | A write with its own code: the data says how it reports success | implemented |
| [0029](0029-activation-proven.md) | Activations are called, and proven where a service is behind them | implemented |
| [0030](0030-every-statement-refutable.md) | No statement without a check that can refute it | implemented |
| [0031](0031-evidence-per-field.md) | Every setting is confirmed, or the data says why not | implemented |
| [0032](0032-web-pages-as-a-source.md) | The web pages as a second source for what is missing | implemented |
| [0033](0033-the-test-knows-only-the-data.md) | The contract test knows only what the data says | implemented |
| [0034](0034-relations-from-field-classes.md) | Relations from the code of field classes, by reviewed forms, confirmed by the contract test | implemented |
| [0035](0035-relations-from-the-backend.md) | Relations from the backend: configd actions and device hooks, by reviewed forms | implemented |
| [0036](0036-effect-per-referring-field.md) | The effect of a delete on each referring field, from reviewed forms of the delete actions | implemented |

Format: context, decision, consequences, evidence. A superseded ADR stays
and links to its successor.
