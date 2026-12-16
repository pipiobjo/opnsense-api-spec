#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Tests of tools/ci/pins.sh against a local web server that plays go.dev.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T=$(mktemp -d)
fails=0
check() { # check NAME OUTPUT PATTERN [absent]
  if [ "${4:-}" = absent ]; then
    if grep -qF -- "$3" <<<"$2"; then echo "FAIL $1: unexpected '$3'"; fails=$((fails + 1)); else echo "ok   $1"; fi
  else
    if grep -qF -- "$3" <<<"$2"; then echo "ok   $1"; else echo "FAIL $1: missing '$3'"; printf '     %s\n' "$2"; fails=$((fails + 1)); fi
  fi
}

W="$T/www"; mkdir -p "$W"
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
(cd "$W" && exec python3 -m http.server "$port" --bind 127.0.0.1 >/dev/null 2>&1) & srv=$!
trap 'kill $srv 2>/dev/null; rm -rf "$T"' EXIT
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$port/" && break; sleep 0.1; done

godl() { echo "$1" > "$W/dl.json"; }
printf '# comment\nFROM docker.io/library/golang:1.27.4-bookworm@sha256:00\n' > "$T/Dockerfile"
echo 'go = "1.27"  # comment' > "$T/mise.toml"
run() { env PINS_GODL="http://127.0.0.1:$port/dl.json" PINS_RETRIES=0 \
  "$HERE/pins.sh" check "$T/Dockerfile" "$T/mise.toml" 2>&1 || echo "pins.sh exited $?"; }

godl '[{"version":"go1.27.4","stable":true},{"version":"go1.26.11","stable":true}]'
out=$(run)
check "current: nothing to report" "$out" "[]"

godl '[{"version":"go1.27.5","stable":true},{"version":"go1.26.12","stable":true}]'
out=$(run)
check "a newer patch release is Dependabot's: not reported" "$out" "[]"

godl '[{"version":"go1.29.0","stable":true},{"version":"go1.28.3","stable":true}]'
out=$(run)
check "Go minor unsupported: reported" "$out" "this Go minor is no longer supported"

godl '[{"version":"go1.27.4","stable":true}]'
echo 'go = "1.28"' > "$T/mise.toml"
out=$(run)
check "image and mise.toml differ: reported" "$out" "different Go minor versions"
echo 'go = "1.27"' > "$T/mise.toml"

echo 'FROM docker.io/library/golang:latest' > "$T/Dockerfile"
out=$(run)
check "image without a version: fails" "$out" "pins.sh exited"
printf 'FROM docker.io/library/golang:1.27.4-bookworm@sha256:00\n' > "$T/Dockerfile"

rm "$W/dl.json"
out=$(run)
check "unreadable source: fails, not 'up to date'" "$out" "pins.sh exited"

# go_image_pull (tools/pins/versions.sh) with a podman that refuses some sources
mkdir -p "$T/bin"
cat > "$T/bin/podman" <<'EOS'
#!/usr/bin/env bash
[ "$1" = image ] && exit 1
echo "$*" >> "$PULL_LOG"
case "$PULL_OK" in
  mirror) [[ "$*" == *mirror.gcr.io* ]] ;;
  anonymous) [[ "$*" == *--authfile* && "$*" == *docker.io* ]] ;;
  *) false ;;
esac
EOS
chmod +x "$T/bin/podman"
pull() { : > "$T/pulls"; env PATH="$T/bin:$PATH" PULL_OK="$1" PULL_LOG="$T/pulls" PULL_WAIT=0 bash -euc '. "$1"; go_image_pull; echo "uses $GO_IMAGE"' _ "$HERE/../pins/versions.sh" 2>&1 || echo "pull exited $?"; }
out=$(pull anonymous)
check "registry denies the sign-in: pulled without one" "$out" "uses docker.io/library/golang:"
out=$(pull mirror)
check "registry down: pulled from the mirror" "$out" "uses mirror.gcr.io/library/golang@sha256:"
check "every source is asked for the same digest" "$(grep -vcF "$(sed -n 's/^FROM .*@//p' "$HERE/../pins/Dockerfile")" "$T/pulls")" "0"
out=$(pull none)
check "no source: fails" "$out" "pull exited 1"

echo
if [ "$fails" -gt 0 ]; then echo "$fails failed"; exit 1; fi
echo "all passed"
