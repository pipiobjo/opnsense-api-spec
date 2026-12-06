#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Tests of tools/ci/check-published.sh "releases" without GitHub: a fake
# curl serves the assets from files, a fake gh lists them and records the
# attestation check. The provenance asset (assets.sh) is required for what
# a run just published; a release created before PROVENANCE_SINCE without
# it is checked against GitHub's attestation store.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fails=0

check() { # check NAME OUTPUT PATTERN [absent]
  if [ "${4:-}" = absent ]; then
    if grep -qF -- "$3" <<<"$2"; then echo "FAIL $1: unexpected '$3'"; fails=$((fails + 1)); else echo "ok   $1"; fi
  else
    if grep -qF -- "$3" <<<"$2"; then echo "ok   $1"; else echo "FAIL $1: missing '$3'"; printf '     %s\n' "$2"; fails=$((fails + 1)); fi
  fi
}

# fake curl: -o FILE URL, URL .../download/<tag>/<name> served from
# $FAKE/dl/<tag>/<name>; fake gh: the release from $FAKE/rel/<tag>.json,
# "attestation verify" fails when $FAKE/forged exists
mkdir -p "$T/bin"
cat > "$T/bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""; url=""
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2 ;; -*) shift ;; *) url="$1"; shift ;; esac; done
f="$FAKE/dl/${url#*/download/}"
[ -f "$f" ] || exit 22
cp "$f" "$out"
EOF
cat > "$T/bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
F="$FAKE"; echo "gh $*" >> "$F/calls"
jqarg() { local prev="" a; for a in "$@"; do [ "$prev" = --jq ] && { echo "$a"; return; }; prev="$a"; done; echo .; }
case "$1 $2" in
  "api repos/"*) jq -r "$(jqarg "$@")" "$F/rel/${2##*/}.json" ;;
  "attestation verify") [ ! -e "$F/forged" ] ;;
  *) echo "fake gh: unexpected $*" >&2; exit 1 ;;
esac
EOF
chmod +x "$T/bin/curl" "$T/bin/gh"

TAG=opnsense-26.7.9
# release TAG CREATED NAME...: assets NAME... (SHA256SUMS over the others
# is written), created at CREATED
release() {
  local tag="$1" created="$2" d="$T/fake/dl/$1" n names=()
  shift 2; mkdir -p "$d" "$T/fake/rel"
  for n in "$@"; do
    case "$n" in
      SHA256SUMS) ;;
      SHA256SUMS.sigstore.json) echo '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}' > "$d/$n" ;;
      *.tar.zst) tar -cf - --files-from /dev/null | zstd -q > "$d/$n" ;;
      *) echo "content of $n" > "$d/$n" ;;
    esac
    names+=("$n")
  done
  (cd "$d" && find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name SHA256SUMS.sigstore.json -printf '%f\n' | sort | xargs sha256sum --) > "$d/SHA256SUMS"
  printf '%s\n' "${names[@]}" | jq -R . | jq -s --arg c "$created" '{created_at: $c, assets: map({name: .})}' > "$T/fake/rel/$tag.json"
}
setup() {
  rm -rf "$T/root" "$T/fake"; mkdir -p "$T/root/tools/ci" "$T/root/.cache/ci" "$T/fake"
  cp "$HERE/check-published.sh" "$HERE/gh-lib.sh" "$HERE/assets.sh" "$T/root/tools/ci/"
  echo 26.7.9 > "$T/root/.cache/ci/published.txt"
  : > "$T/fake/calls"
}
cp_sh() { (cd "$T/root" && env PATH="$T/bin:$PATH" FAKE="$T/fake" GITHUB_REPOSITORY=example/spec \
  GITHUB_SERVER_URL=https://example.invalid tools/ci/check-published.sh "$@" 2>&1) || echo "check-published.sh exited $?"; }

setup; release "$TAG" 2026-12-08T05:20:00Z a.json SHA256SUMS SHA256SUMS.sigstore.json
out=$(cp_sh releases)
check "with the provenance asset: passes" "$out" "ok $TAG: 1 assets, checksums and the attestation in SHA256SUMS.sigstore.json"
check "with the provenance asset: checked against it" "$(grep 'attestation verify' "$T/fake/calls")" "--bundle"
check "with the provenance asset: only from the pipeline on main" "$(grep 'attestation verify' "$T/fake/calls")" "--signer-workflow example/spec/.github/workflows/pipeline.yml --source-ref refs/heads/main"

setup; release "$TAG" 2026-12-08T05:20:00Z a.json SHA256SUMS SHA256SUMS.sigstore.json; touch "$T/fake/forged"
out=$(cp_sh releases)
check "attestation does not verify: fails" "$out" "check-published.sh exited 1"

# what a run just published must carry it, however old the release is
setup; release "$TAG" 2026-11-20T05:20:00Z a.json SHA256SUMS
out=$(cp_sh releases)
check "just published without it: fails" "$out" "error: $TAG has no SHA256SUMS.sigstore.json"
check "just published without it: exits" "$out" "check-published.sh exited 1"

setup; release "$TAG" 2026-12-08T05:20:00Z a.json SHA256SUMS SHA256SUMS.sigstore.json b.json
sed -i '/ b.json$/d' "$T/fake/dl/$TAG/SHA256SUMS"
out=$(cp_sh releases)
check "an asset SHA256SUMS does not list: fails" "$out" "assets of $TAG differ from SHA256SUMS"

# the catalog: the state the pointer names, required from PROVENANCE_SINCE
catalog() { # catalog CREATED [bundle]: fixed release catalog-v1-$ID, no legacy release
  local id=0123456789abcdef
  printf 'data_id: %s\n' "$id" > "$T/fake/pointer"
  mkdir -p "$T/root/tools/ci"
  printf '#!/usr/bin/env bash\necho %s\n' "$id" > "$T/root/tools/ci/catalog.sh"; chmod +x "$T/root/tools/ci/catalog.sh"
  local names=(catalog.json capabilities.tar.zst SHA256SUMS); [ -z "${2:-}" ] || names+=(SHA256SUMS.sigstore.json)
  release "catalog-v1-$id" "$1" "${names[@]}"
  jq '. + {draft: false}' "$T/fake/rel/catalog-v1-$id.json" > "$T/x" && mv "$T/x" "$T/fake/rel/catalog-v1-$id.json"
}
# "gh api -i" for the legacy release: not found; data_id: a fake command
sed -i 's|^case "\$1 \$2" in|case "$1 $2" in\n  "api -i") echo "HTTP/2.0 404 X"; exit 1 ;;|' "$T/bin/gh"
DID=$(printf '#!/usr/bin/env bash\necho 0123456789abcdef\n' > "$T/data-id"; chmod +x "$T/data-id"; echo "$T/data-id")
cat_check() { (cd "$T/root" && env PATH="$T/bin:$PATH" FAKE="$T/fake" GITHUB_REPOSITORY=example/spec DATA_ID="$DID" \
  GITHUB_SERVER_URL=https://example.invalid tools/ci/check-published.sh catalog 2>&1) || echo "check-published.sh exited $?"; }

setup; catalog 2026-12-02T14:14:58Z
out=$(cat_check)
check "catalog created before PROVENANCE_SINCE, without it: GitHub's store" "$out" "the attestation at GitHub (created before"
check "catalog created before: no --bundle" "$(grep 'attestation verify' "$T/fake/calls")" "--bundle" absent

setup; catalog 2026-12-08T05:20:00Z
out=$(cat_check)
check "catalog created since, without it: fails" "$out" "has no SHA256SUMS.sigstore.json"

setup; catalog 2026-12-08T05:20:00Z bundle
out=$(cat_check)
check "catalog created since, with it: checked against it" "$out" "checksums and the attestation in SHA256SUMS.sigstore.json"

echo
if [ "$fails" -gt 0 ]; then echo "$fails failed"; exit 1; fi
echo "all passed"
