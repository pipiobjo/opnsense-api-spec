# 0021: The provenance attestation as a release asset

Status: accepted 2026-12-06, implemented (in use from the first live run that publishes a release)

## Context

Every release has carried a build provenance attestation of its
`SHA256SUMS` since [ADR 0008](0008-pipeline-and-publishing.md) (SLSA
provenance v1, signed keylessly through Sigstore, stored by GitHub and in
the public Rekor log). A consumer checks it with `gh attestation verify`,
which looks the attestation up at GitHub. Nothing of it is visible on the
release itself, so OpenSSF Scorecard's Signed-Releases check, which looks
only at release assets, rated the repository 0 of 10 (issue labelled
`scorecard`), and a consumer could not check a release without GitHub's
attestation store.

## Decision

1. The attestation steps of the upload job run **before** the upload, and
   every release the run creates or updates carries the bundle as the
   asset `SHA256SUMS.sigstore.json` (the usual name of a Sigstore bundle
   for the file it signs). One implementation in `tools/ci/assets.sh`,
   used by `publish.sh` (OPNsense and generator releases) and `catalog.sh`
   (capability data). A live upload without the bundle fails before it
   writes anything.
2. `check-published.sh` requires the asset on every release the run
   published and verifies the attestation with it (`--bundle`). A release
   created before `PROVENANCE_SINCE` (2026-12-07 05:00 UTC, the first
   scheduled run with this change) without the asset is checked against
   GitHub's store, and its result line says so. Such releases are not
   republished or changed for the asset: a fixed capability data release
   never changes (ADR 0010).
3. The name ends in `.sigstore.json`, a signature to Scorecard (8 of 10
   per release). The bundle also holds SLSA provenance, which Scorecard
   rates 10 only for files named `*.intoto.jsonl`; a bundle is not that
   format, and the name should say what the file is.
4. Not GitHub's immutable releases (which Scorecard also rates 10): the
   release `catalog` and the OPNsense releases are replaced in place by
   design (ADR 0008, ADR 0010), which immutable releases forbid.

## Consequences

- Scorecard looks at the last five releases; the score rises as releases
  with the asset replace older ones.
- The client publishes its releases the same way (`release.yml`), so its
  first release already carries the asset.
- `SHA256SUMS` cannot list the bundle (the bundle is made from it); the
  check of what was published expects exactly the listed files,
  `SHA256SUMS` and the bundle.

## Evidence

- 2026-12-06, the attestation of `catalog-v1-1aeb579d3cf56283` taken from
  GitHub as a bundle: `gh attestation verify SHA256SUMS --bundle ...
  --signer-workflow .../pipeline.yml --source-ref refs/heads/main`
  passes (exit 0); with one line added to `SHA256SUMS` it fails (exit 1).
- 2026-12-06, a throwaway workflow in the client repository (run
  47644311515, removed again): the attestation step wrote one bundle per
  step (`attestation.json`, one line, a fresh directory per step);
  `assets.sh` of `b4c514b` put it into a draft release as
  `SHA256SUMS.sigstore.json`; downloaded, it verified offline, while the
  policy of this repository's pipeline and a changed `SHA256SUMS` were
  refused; the draft was deleted. The pipeline itself uses the asset first
  in the first live run that publishes a release.
- Scorecard v5.7.0 source (`checks/evaluation/signed_releases.go`):
  signature 8, provenance or immutable release 10, the mean over the last
  five releases.
