#!/bin/sh
# Signs and publishes a release that CI built, on the computer that holds the release key.
#   scripts/sign-release.sh v0.1.0             verify the draft's provenance, sign, publish
#   scripts/sign-release.sh --refresh v0.1.0   renew the 180-day release information
# Keys: $SIMPLE_VAULT_RELEASE_KEYS or ~/.config/simple-vault-release (active.key, active.key.pub).
# Needs: gh (signed in), node, `npm ci`, unzip, and a Mozilla API key in amo.env beside the keys.
set -eu
cd "$(dirname "$0")/.."
refresh=
[ "$1" != --refresh ] || { refresh=1; shift; }
tag=$1
repo=fleetwoodjohnr/simple-vault
keys=${SIMPLE_VAULT_RELEASE_KEYS:-$HOME/.config/simple-vault-release}
[ -f "$keys/active.key" ] || { echo "no release key in $keys" >&2; exit 1; }
cmp -s "$keys/active.key.pub" src-tauri/update-keys/active.pub || { echo "the key in $keys is not the one built into the app" >&2; exit 1; }
work=$(mktemp -d "${TMPDIR:-/var/tmp}/simple-vault-sign.XXXXXX")
trap 'rm -rf "$work"' EXIT
sign() { npx tauri signer sign -f "$keys/active.key" -p '' "$@" > /dev/null; }

# The update feeds live at fixed places: stable on the latest full release, beta on one
# permanent pre-release that every release updates.
publish_feed() {
  gh release view channel-beta --repo "$repo" > /dev/null 2>&1 || gh release create channel-beta --repo "$repo" --prerelease \
    --title "Beta update feed" --notes "Update information for the app's beta channel. Not a release: download from the releases above."
  gh release upload channel-beta --repo "$repo" --clobber "$work/latest.json" "$work/release-meta.json" "$work/release-meta.json.sig"
}

if [ -n "$refresh" ]; then
  gh release download "$tag" --repo "$repo" --dir "$work" -p latest.json -p release-meta.json
  node scripts/release-manifest.mjs --refresh "$work/release-meta.json"
  sign "$work/release-meta.json"
  gh release upload "$tag" --repo "$repo" --clobber "$work/release-meta.json" "$work/release-meta.json.sig"
  publish_feed
  echo "Renewed the release information for $tag."
  exit 0
fi

[ "$(gh release view "$tag" --repo "$repo" --json isDraft -q .isDraft)" = true ] || { echo "$tag is not a draft release" >&2; exit 1; }
gh release download "$tag" --repo "$repo" --dir "$work"
(cd "$work" && sha256sum --check --quiet SHA256SUMS)
# Every file must have been built by this repository's release workflow from this tag.
for f in "$work"/*; do
  [ "$(basename "$f")" = SHA256SUMS ] && continue
  gh attestation verify "$f" --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag" > /dev/null
done
echo "Provenance verified."
for f in "$work"/Simple-Vault_*.AppImage "$work"/Simple-Vault_*.deb "$work"/Simple-Vault_*.rpm "$work"/Simple-Vault_*-setup.exe "$work"/Simple-Vault_*.msi "$work"/Simple-Vault_*.app.tar.gz; do
  [ -f "$f" ] && sign --app-version "${tag#v}" "$f"
done
node scripts/release-manifest.mjs "$work" "$tag" "$keys/active.key.pub"
sign "$work/release-meta.json"
sign "$work/SHA256SUMS"
base64 -d "$work/SHA256SUMS.sig" > "$work/SHA256SUMS.minisig"
rm "$work/SHA256SUMS.sig"

# Firefox keeps only an extension that Mozilla has signed (unlisted: not in their store). The
# signed copy is kept here, because Mozilla signs each version once.
firefox=$keys/firefox/simple-vault-${tag#v}.xpi
if [ ! -f "$firefox" ]; then
  [ -f "$keys/amo.env" ] || { echo "no Mozilla API key in $keys/amo.env (see BUILD.md)" >&2; exit 1; }
  unzip -q "$work/Simple-Vault-extension_${tag#v}.zip" -d "$work/extension"
  (set -a; . "$keys/amo.env"; NODE_OPTIONS=--dns-result-order=ipv4first npx --no-install web-ext sign --channel unlisted --source-dir "$work/extension" --artifacts-dir "$work/signed")
  mkdir -p "$keys/firefox"
  cp "$work"/signed/*.xpi "$firefox"
fi
cp "$firefox" "$work/simple-vault.xpi"
# What installed copies ask for, to update themselves.
printf '{"addons":{"browser@simplevault.dev":{"updates":[{"version":"%s","update_link":"https://github.com/%s/releases/download/%s/simple-vault.xpi","update_hash":"sha256:%s"}]}}}\n' \
  "${tag#v}" "$repo" "$tag" "$(sha256sum "$work/simple-vault.xpi" | cut -d' ' -f1)" > "$work/firefox-updates.json"

gh release upload "$tag" --repo "$repo" --clobber "$work"/*.sig "$work/SHA256SUMS" "$work/SHA256SUMS.minisig" "$work/latest.json" "$work/release-meta.json" \
  "$work/simple-vault.xpi" "$work/firefox-updates.json"
case "${tag#v}" in
  0.*) gh release edit "$tag" --repo "$repo" --draft=false --prerelease ;;
  *) gh release edit "$tag" --repo "$repo" --draft=false --latest ;;
esac
publish_feed
echo "Published https://github.com/$repo/releases/tag/$tag"
