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
