#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
# SPDX-License-Identifier: BSD-2-Clause
# Tests of tools/ci/publish.sh without GitHub: a copy of the script runs in
# a scratch tree with a small dist/ and a fake gh that answers from files
# and records every call. Writes are only printed (upload --dry-run).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fails=0
SHA=0123456789abcdef0123456789abcdef01234567

check() { # check NAME OUTPUT PATTERN [absent]
  if [ "${4:-}" = absent ]; then
    if grep -qF -- "$3" <<<"$2"; then echo "FAIL $1: unexpected '$3'"; fails=$((fails + 1)); else echo "ok   $1"; fi
  else
    if grep -qF -- "$3" <<<"$2"; then echo "ok   $1"; else echo "FAIL $1: missing '$3'"; printf '     %s\n' "$2"; fails=$((fails + 1)); fi
  fi
}

# fake gh: releases from $T/fake/releases.json ([{tag_name, assets: [{name}]}]),
# published checksums from $T/fake/<tag>.SHA256SUMS, existing tags in
# $T/fake/tags; every call is appended to $T/fake/calls
mkdir -p "$T/bin" "$T/fake"
cat > "$T/bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
F="$FAKE"; echo "gh $*" >> "$F/calls"
jqarg() { local prev="" a; for a in "$@"; do [ "$prev" = --jq ] && { echo "$a"; return; }; prev="$a"; done; echo .; }
case "$1 $2" in
  "api --paginate") jq -c "$(jqarg "$@")" "$F/releases.json" ;;
  "release download") [ -f "$F/$3.SHA256SUMS" ] && cat "$F/$3.SHA256SUMS" || exit 1 ;;
  "api repos/"*)
    case "$2" in
      */git/ref/tags/*) grep -qx "${2##*/}" "$F/tags" 2>/dev/null ;;
      */releases/tags/*) jq -c --arg t "${2##*/}" '.[] | select(.tag_name == $t)' "$F/releases.json" | jq -r "$(jqarg "$@")" ;;
      *) echo "fake gh: unexpected $*" >&2; exit 1 ;;
    esac ;;
  *) echo "fake gh: unexpected $*" >&2; exit 1 ;;
esac
EOF
chmod +x "$T/bin/gh"

# a scratch repository root with the scripts under test
setup() {
  rm -rf "$T/root" "$T/fake/"*; mkdir -p "$T/root/tools/ci" "$T/root/dist/26.7.9" "$T/root/.cache/ci"
  cp "$HERE/publish.sh" "$HERE/assets.sh" "$T/root/tools/ci/"
  echo '{"openapi":"3.1.0"}' > "$T/root/dist/26.7.9/opnsense-26.7.9.openapi.json"
  echo '{}' > "$T/root/dist/26.7.9/26.7.8..26.7.9.json"
  cat > "$T/root/dist/index.json" <<'JSON'
{"generator":"0.9.3","releases":[{"release":"26.7.9","current":"c1","status":"provisional","needs_verification":false,"verified":{"instance":"26.7.9","date":"2026-11-18","failed":0}}]}
JSON
  cp "$T/root/dist/index.json" "$T/root/.cache/ci/index.prev.json"
  echo v0.9.3 > "$T/fake/tags"
  mkdir -p "$T/root/.cache/ci/overview"; overview "26 resources" > "$T/root/.cache/ci/overview/26.7.9.md"
  # what is published: exactly this dist, under GitHub's names
  local sums
  sums=$(cd "$T/root/dist/26.7.9" && printf '%s  %s\n' "$(sha256sum < 26.7.8..26.7.9.json | cut -d' ' -f1)" 26.7.8.26.7.9.json \
    "$(sha256sum < opnsense-26.7.9.openapi.json | cut -d' ' -f1)" opnsense-26.7.9.openapi.json)
  echo "$sums" > "$T/fake/opnsense-26.7.9.SHA256SUMS"
  published '"26.7.8.26.7.9.json","opnsense-26.7.9.openapi.json","SHA256SUMS"'
}
overview() { printf "%s\n" "<!-- test-overview -->" "$1" "<!-- /test-overview -->"; }
# published ASSETS [OVERVIEW]: the notes carry this overview ("": none)
published() {
  local body; body=$(echo "Commit aaaa."; echo; echo "Licence."; o="${2-26 resources}"; [ -z "$o" ] || { echo; overview "$o"; })
  echo "[{\"tag_name\":\"opnsense-26.7.9\",\"assets\":[$(sed -E 's/"([^"]+)"/{"name":"\1"}/g' <<<"$1")]}]" | jq --arg b "$body" '.[0].body = $b' > "$T/fake/releases.json"
}
pub() { (cd "$T/root" && env PATH="$T/bin:$PATH" FAKE="$T/fake" GITHUB_REPOSITORY=example/spec GITHUB_SHA=$SHA tools/ci/publish.sh "$@" 2>&1) || echo "publish.sh exited $?"; }

setup
out=$(pub plan)
check "unchanged and identical: nothing to publish" "$out" "plan: 0 release(s) to publish"
check "the stored name is used (a..b becomes a.b)" "$(cat "$T/fake/calls")" "gh release download opnsense-26.7.9"
out=$(pub upload --dry-run)
check "nothing planned: no write" "$out" "dry-run:" absent

# the provenance asset (assets.sh) is part of a published release, not a
# left-over; a release published before it existed is not republished
setup
published '"26.7.8.26.7.9.json","opnsense-26.7.9.openapi.json","SHA256SUMS","SHA256SUMS.sigstore.json"'
out=$(pub plan)
check "provenance asset: not a left-over" "$out" "plan: 0 release(s) to publish"

setup
published '"26.7.8.26.7.9.json","opnsense-26.7.9.openapi.json","SHA256SUMS","SHA256SUMS.sigstore.json","26.7.8..26.7.9.json"'
out=$(pub plan)
check "left-over asset with matching SHA256SUMS: republished" "$out" "plan: update opnsense-26.7.9"
out=$(pub upload --dry-run)
check "left-over asset: deleted after the upload" "$out" "dry-run: gh release delete-asset opnsense-26.7.9 26.7.8..26.7.9.json -R example/spec --yes"
check "left-over asset: listed assets are kept" "$out" "delete-asset opnsense-26.7.9 opnsense-26.7.9.openapi.json" absent
check "left-over asset: assets uploaded first" "$(grep -n 'release upload\|delete-asset' <<<"$out" | head -1)" "release upload opnsense-26.7.9"
check "update: provenance asset uploaded" "$(grep 'release upload' <<<"$out")" "/sums/SHA256SUMS.sigstore.json"
check "update: provenance asset kept" "$out" "delete-asset opnsense-26.7.9 SHA256SUMS.sigstore.json" absent

setup
published '"opnsense-26.7.9.openapi.json","SHA256SUMS"'
out=$(pub plan)
check "missing asset: republished" "$out" "plan: update opnsense-26.7.9"

setup
echo "0000  opnsense-26.7.9.openapi.json" > "$T/fake/opnsense-26.7.9.SHA256SUMS"
out=$(pub plan)
check "other checksums: republished" "$out" "published files differ from dist"

setup
sed -i 's/"current":"c1"/"current":"c2"/' "$T/root/dist/index.json"
out=$(pub plan)
check "changed index entry: updated" "$out" "plan: update opnsense-26.7.9"

# the test overview (ADR 0027): only the notes are edited when only it
# changed; the rest of the published notes stays
A='"26.7.8.26.7.9.json","opnsense-26.7.9.openapi.json","SHA256SUMS"'
for old in "" "25 resources"; do
  setup; published "$A" "$old"
  out=$(pub plan)
  check "overview '$old' published: notes planned, no files" "$out" "plan: 0 release(s) to publish, 1 with only new notes"
  n=$(cat "$T/root/.cache/ci/upload/notes/26.7.9.md")
  check "overview '$old' published: the new one is in the notes" "$n" "26 resources"
  check "overview '$old' published: the old one is gone" "$n" "25 resources" absent
  check "overview '$old' published: the other text stays" "$n" "Commit aaaa."
  check "overview '$old' published: once" "$(grep -c "test-overview" <<<"$n")" "2"
  out=$(pub upload --dry-run)
  check "overview '$old' published: notes edited" "$out" "dry-run: gh release edit opnsense-26.7.9 -R example/spec --notes-file"
  check "overview '$old' published: no files uploaded" "$out" "release upload" absent
  # what was edited is what the next run finds: nothing to do
  jq --rawfile b "$T/root/.cache/ci/upload/notes/26.7.9.md" '.[0].body = ($b | gsub("\n"; "\r\n"))' "$T/fake/releases.json" > "$T/r" && mv "$T/r" "$T/fake/releases.json"
  out=$(pub plan)
  check "overview '$old' published: settled after the edit" "$out" "plan: 0 release(s) to publish, 0 with only new notes"
done
setup; published "$A" ""; pub plan >/dev/null
echo "../x" > "$T/root/.cache/ci/upload/notes.tsv"
out=$(pub upload --dry-run)
check "overview: a release name that is not one is refused" "$out" "error: plan: bad release"
setup; rm "$T/root/.cache/ci/overview/26.7.9.md"
out=$(pub plan)
check "overview: a missing one fails the plan" "$out" "overview/26.7.9.md missing"
setup
sed -i 's/"current":"c1"/"current":"c2"/' "$T/root/dist/index.json"
pub plan >/dev/null
check "overview: in the notes of a published release" "$(cat "$T/root/.cache/ci/upload/26.7.9/notes.md")" "26 resources"

# a plugin the test VM could not install (ADR 0008): published as a
# pre-release that names it
setup
jq '.releases[0] += {current: "c2", needs_verification: true, verified: (.releases[0].verified + {untested_packages: ["os-caddy"], not_installable: ["os-caddy"]})}' \
  "$T/root/dist/index.json" > "$T/root/dist/index.json.new" && mv "$T/root/dist/index.json.new" "$T/root/dist/index.json"
out=$(pub plan)
check "not installable: published as a pre-release" "$out" "plan: update opnsense-26.7.9 (pre-release=true"
check "not installable: the notes name it" "$(cat "$T/root/.cache/ci/upload/26.7.9/notes.md")" "1 packages untested, not installable on the test VM: os-caddy)"

# a frozen release (ADR 0026): the notes say so and name the generator that
# built it, not the current one
setup
jq '.releases[0] += {frozen: true, series: "26.7", generator: "0.9.0"}' \
  "$T/root/dist/index.json" > "$T/root/dist/index.json.new" && mv "$T/root/dist/index.json.new" "$T/root/dist/index.json"
out=$(pub plan)
notes=$(cat "$T/root/.cache/ci/upload/26.7.9/notes.md")
check "frozen: the notes say so" "$notes" "frozen: OPNsense no longer supports series 26.7"
check "frozen: the generator that built it" "$notes" "| Generator | 0.9.0,"
check "frozen: not called provisional" "$notes" "hotfixes may still change" absent

setup
echo '[]' > "$T/fake/releases.json"
out=$(pub plan)
check "no release yet: created" "$out" "plan: create opnsense-26.7.9"
out=$(pub upload --dry-run)
check "no release yet: create with the commit" "$out" "dry-run: gh release create opnsense-26.7.9 -R example/spec --target $SHA"
check "no release yet: checksums uploaded" "$out" "/26.7.9/assets/SHA256SUMS"
check "no release yet: provenance asset uploaded" "$(grep 'release create' <<<"$out")" "/sums/SHA256SUMS.sigstore.json"
# the bundle comes from the attestation step (SUMS_BUNDLE): checked, copied
# under the asset name; a live upload without one publishes nothing
echo '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}' > "$T/bundle.json"
export SUMS_BUNDLE="$T/bundle.json"
out=$(pub upload --dry-run)
check "bundle: uploaded under the asset name" "$(grep 'release create' <<<"$out")" "/sums/SHA256SUMS.sigstore.json"
check "bundle: accepted" "$out" "error" absent
echo '{"payloadType":"x"}' > "$T/bundle.json"
out=$(pub upload --dry-run)
check "bundle: not a Sigstore bundle, refused" "$out" "is not a Sigstore bundle"
check "bundle: refused before any write" "$out" "dry-run: gh release" absent
unset SUMS_BUNDLE
out=$(pub upload)
check "bundle: none in a live upload, refused" "$out" "error: no provenance bundle"
check "bundle: none, nothing written" "$(cat "$T/fake/calls" 2>/dev/null)" "gh release create" absent
: > "$T/fake/tags"
out=$(pub plan)
check "new generator version: tag planned" "$(cat "$T/root/.cache/ci/upload/generator.env")" "new_tag=1"
out=$(pub upload --dry-run)
check "new generator version: tag created on the commit" "$out" "dry-run: gh api repos/example/spec/git/refs -f ref=refs/tags/v0.9.3 -f sha=$SHA"
check "new generator version: tag before any release (RB-30)" "$(grep -E "refs/tags/v0.9.3|gh release (create|edit|upload)" <<<"$out" | head -1)" "refs/tags/v0.9.3"
# the generator release (SBOM=1 in a live run) carries its provenance asset
mkdir -p "$T/root/.cache/ci/generator"; echo '{}' > "$T/root/.cache/ci/generator/opnsense-api-spec-v0.9.3.cdx.json"
(cd "$T/root/.cache/ci/generator" && sha256sum -- *.cdx.json > SHA256SUMS)
sed -i 's/^sbom_release=0$/sbom_release=1/' "$T/root/.cache/ci/upload/generator.env"
out=$(pub upload --dry-run)
check "generator release: provenance asset uploaded" "$(grep 'release create v0.9.3' <<<"$out")" "/generator/SHA256SUMS.sigstore.json"

# upload treats the plan as data
setup
sed -i 's/"current":"c1"/"current":"c2"/' "$T/root/dist/index.json"
pub plan >/dev/null
cp -r "$T/root/.cache/ci/upload" "$T/plan"
sed -i 's/^26.7.9\t/..\/..\/x\t/' "$T/root/.cache/ci/upload/releases.tsv"
out=$(pub upload --dry-run)
check "plan: a release name that is not one is refused" "$out" "error: plan: bad release"
rm -rf "$T/root/.cache/ci/upload"; cp -r "$T/plan" "$T/root/.cache/ci/upload"
touch "$T/root/.cache/ci/upload/26.7.9/assets/-x --clobber"
out=$(pub upload --dry-run)
check "plan: an asset name that is not one is refused" "$out" "error: plan: bad asset"
rm -rf "$T/root/.cache/ci/upload"; cp -r "$T/plan" "$T/root/.cache/ci/upload"
ln -s /etc/passwd "$T/root/.cache/ci/upload/26.7.9/assets/passwd"
out=$(pub upload --dry-run)
check "plan: a link is refused" "$out" "error: plan: bad asset"
rm -rf "$T/root/.cache/ci/upload"; cp -r "$T/plan" "$T/root/.cache/ci/upload"
echo 1111111111111111111111111111111111111111 > "$T/root/.cache/ci/upload/commit"
out=$(pub upload --dry-run)
check "plan: made for another commit is refused" "$out" "plan is for 1111111111111111111111111111111111111111"
rm -rf "$T/root/.cache/ci/upload"
out=$(pub upload --dry-run)
check "no plan: refused" "$out" "error: no plan"

# unpack-input.sh: the hand-over archive of prepare may only add files
# below .cache/ci (a build dependency must not replace a script that the
# write job runs next; ADR 0015)
U="$T/unpack"; mkdir -p "$U/src/.cache/ci/upload/26.7.9" "$U/src/.cache/ci/sums" "$U/src/tools/ci"
echo x > "$U/src/.cache/ci/upload/26.7.9/a"; echo y > "$U/src/.cache/ci/published.txt"; echo evil > "$U/src/tools/ci/publish.sh"
(cd "$U/src" && tar -cf ../good.tar .cache/ci/upload .cache/ci/published.txt && tar -cf ../script.tar .cache/ci/upload tools/ci/publish.sh)
ln -s /etc/passwd "$U/src/.cache/ci/sums/link"; (cd "$U/src" && tar -cf ../link.tar .cache/ci/sums)
(cd "$U/src" && tar -cf ../dots.tar --transform 's,^\.cache/ci/upload,.cache/ci/upload/../../tools,' .cache/ci/upload)
(cd "$U/src" && tar -cf ../other.tar --transform 's,^\.cache/ci/upload,.cache/ci/other,' .cache/ci/upload)
unpack() { rm -rf "$U/out"; mkdir -p "$U/out"; (cd "$U/out" && "$HERE/unpack-input.sh" "$U/$1.tar" 2>&1) || echo "unpack exited $?"; }
out=$(unpack good); check "unpack: hand-over files" "$out" "exited" absent
if [ -f "$U/out/.cache/ci/upload/26.7.9/a" ]; then echo "ok   unpack: file is there"; else echo "FAIL unpack: file missing"; fails=$((fails + 1)); fi
out=$(unpack script); check "unpack: a script is refused" "$out" "'tools/ci/publish.sh' is outside the hand-over paths"
if [ ! -e "$U/out/tools" ]; then echo "ok   unpack: nothing written when refused"; else echo "FAIL unpack: wrote despite refusal"; fails=$((fails + 1)); fi
out=$(unpack link); check "unpack: a link is refused" "$out" "is not a plain file or directory"
out=$(unpack dots); check "unpack: .. is refused" "$out" "outside the hand-over paths"
out=$(unpack other); check "unpack: another .cache/ci path is refused" "$out" "'.cache/ci/other/' is outside the hand-over paths"

echo
if [ "$fails" -gt 0 ]; then echo "$fails failed"; exit 1; fi
echo "all passed"
