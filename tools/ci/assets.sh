#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Shared by publish.sh, catalog.sh, check-published.sh and roundtrip.sh
# (sourced): how the files of one release become GitHub release assets.

# The provenance attestation of a release is one of its assets too: the
# Sigstore bundle of the upload job's attestation step, under the usual
# name of a bundle for the file it signs. It signs SHA256SUMS, which lists
# every other asset (SHA256SUMS cannot list the bundle, which is made from
# it). Anyone can check it without GitHub's attestation store, binding
# the workflow that signs and the ref it ran on (without them any
# workflow of the repository with an identity token would count):
#   gh attestation verify SHA256SUMS --bundle SHA256SUMS.sigstore.json -R <repo> \
#     --signer-workflow <repo>/.github/workflows/<workflow> --source-ref <ref>
# OpenSSF Scorecard's Signed-Releases check looks for such an asset.
PROVENANCE_ASSET=SHA256SUMS.sigstore.json

# provenance_asset BUNDLE DIR [dry]: copy the Sigstore bundle BUNDLE to
# DIR/$PROVENANCE_ASSET (an asset takes its file's name) and print that
# path. Without BUNDLE only a dry run goes on, printing the path.
provenance_asset() {
  local out="$2/$PROVENANCE_ASSET"
  if [ -z "$1" ]; then
    [ -n "${3:-}" ] || { echo "error: no provenance bundle (the attestation step runs before the upload)" >&2; return 1; }
    echo "$out"; return
  fi
  jq -e '.mediaType | startswith("application/vnd.dev.sigstore.bundle")' "$1" >/dev/null \
    || { echo "error: $1 is not a Sigstore bundle" >&2; return 1; }
  mkdir -p "$2"; cp "$1" "$out"; echo "$out"
}

# asset_name NAME: the name GitHub stores an uploaded asset under:
# characters outside [A-Za-z0-9._+-] become ".", runs of dots collapse
# ("26.7.8..26.7.9.json" is stored as "26.7.8.26.7.9.json"), a leading dot
# is dropped.
asset_name() { sed -E 's/[^A-Za-z0-9._+-]/./g; s/\.{2,}/./g; s/^\.//' <<<"$1"; }

# stage_release SRC STAGE SUMS: link the files of SRC (one release
# directory, no subdirectories) into STAGE under their GitHub names and
# write SHA256SUMS over those names to SUMS. Fails when two files map to
# one name.
stage_release() {
  local src="$1" stage="$2" sums="$3" a n
  rm -rf "$stage"; mkdir -p "$stage" "$(dirname "$sums")"
  local files
  mapfile -t files < <(find "$src" -maxdepth 1 -type f | sort)
  [ "${#files[@]}" -gt 0 ] || { echo "error: no files in $src" >&2; return 1; }
  for a in "${files[@]}"; do
    n=$(asset_name "${a##*/}")
    [ ! -e "$stage/$n" ] || { echo "error: two assets of $src map to the name $n" >&2; return 1; }
    ln "$a" "$stage/$n" 2>/dev/null || cp "$a" "$stage/$n"
  done
  mapfile -t files < <(find "$stage" -maxdepth 1 -type f | sort)
  (cd "$stage" && sha256sum -- "${files[@]##*/}") > "$sums"
}
