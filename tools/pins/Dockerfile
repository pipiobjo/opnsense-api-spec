# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# The Go image the scripts run Go tools in (tools/client-smoke.sh,
# tools/ci/sbom.sh, tools/ci/vulncheck.sh read this line through
# tools/pins/versions.sh; nothing builds this file). Dependabot updates the
# patch release and digest weekly; the Go minor follows mise.toml, which
# the watchdog compares (tools/ci/pins.sh).
FROM docker.io/library/golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e
