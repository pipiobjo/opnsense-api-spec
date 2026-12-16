# shellcheck shell=bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# The pins of the scripts that run Go tools in a container, sourced by
# them: the Go image (the FROM line of Dockerfile) and the Go tools (the
# tool directives of go.mod, with go.sum). Dependabot updates both
# (.github/dependabot.yml); the watchdog checks only that the image's Go
# minor is the one in mise.toml and still supported (tools/ci/pins.sh).
#
#   GO_IMAGE            image reference with digest
#   PINS_DIR            this directory; mount it at /pins (read-only)
#   pins_install PKG    shell line that installs the tool package PKG at
#                       the version of go.mod into /tmp/bin of the container
PINS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GO_IMAGE=$(sed -n 's/^FROM //p' "$PINS_DIR/Dockerfile")
[[ "$GO_IMAGE" =~ ^docker\.io/library/golang:[0-9]+\.[0-9]+\.[0-9]+-[a-z]+@sha256:[0-9a-f]{64}$ ]] \
  || { echo "error: $PINS_DIR/Dockerfile: FROM is not golang:<x.y.z>-<distro>@sha256:<digest>" >&2; return 1; }
# (the image's own Go builds the tool: GOTOOLCHAIN may name an older one
# for the code being checked)
pins_install() { echo "GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOBIN=/tmp/bin go -C /pins install $1"; }
# go_image_pull: fetch the image before it is used. A registry that refuses
# must not fail a run of hours (2026-12-16: Docker Hub denied the sign-in the
# hosted runners come with, after all contract tests had passed). So: as
# configured, then without any sign-in, then from a mirror of Docker Hub; three
# rounds. The digest decides what is accepted, so the source does not matter.
# Sets GO_IMAGE to the reference that was pulled.
go_image_pull() {
  local round ref none digest="${GO_IMAGE##*@}"
  podman image exists "$GO_IMAGE" && return 0
  none=$(mktemp); echo '{}' > "$none"
  for round in 1 2 3; do
    if podman pull --quiet "$GO_IMAGE" >/dev/null; then rm -f "$none"; return 0; fi
    for ref in "$GO_IMAGE" "mirror.gcr.io/library/golang@$digest"; do
      if podman pull --quiet --authfile "$none" "$ref" >/dev/null; then GO_IMAGE="$ref"; rm -f "$none"; return 0; fi
    done
    [ "$round" = 3 ] || { echo "image pull failed ($round of 3), trying again" >&2; sleep $((round * ${PULL_WAIT:-60})); }
  done
  rm -f "$none"
  echo "error: $GO_IMAGE could not be pulled" >&2
  return 1
}
