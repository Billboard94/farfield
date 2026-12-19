#!/usr/bin/env bash
# Release, step 2 of 3 (see .github/workflows/release.yml), on the
# maintainer's Mac: builds the universal macOS binary at the tag, signs it
# with the Developer ID (hardened runtime, secure timestamp), notarises it,
# builds Farfield Shield with scripts/shield-macos.sh (signed, notarised,
# stapled), and adds the tarball and FarfieldShield-<version>.zip to the
# draft release. As for Meditor, the signing key
# stays in this Mac's keychain and the notary password in a Keychain item.
#
#   APPLE_ID=<your Apple ID> scripts/release-macos.sh v0.1.0
#
# One-time setup: the "Developer ID Application" certificate in the login
# keychain, and an app-specific password for the Apple ID, stored under the
# Keychain service Meditor already uses:
#   security add-generic-password -a "$APPLE_ID" -s meditor-apple-notary-pw -w
# and, for the Shield, xcodegen and its provisioning profiles (shield-macos.sh).
set -euo pipefail

tag=${1:?usage: APPLE_ID=... scripts/release-macos.sh vX.Y.Z}
: "${APPLE_ID:?set APPLE_ID to the Apple ID that notarises (as for Meditor)}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "not a version tag: $tag"; exit 1; }
v=${tag#v}
identity=${SIGN_IDENTITY:-"Developer ID Application: Valmir Ganiu (2363CD2MP7)"}
team=${TEAM_ID:-2363CD2MP7}
keychain_item=${NOTARY_KEYCHAIN_ITEM:-meditor-apple-notary-pw}
repo=Billboard94/farfield

cd "$(git rev-parse --show-toplevel)"
[ "$(git rev-parse HEAD)" = "$(git rev-parse "$tag^{commit}")" ] || { echo "check out $tag first: git switch --detach $tag"; exit 1; }
# NEW-18: untracked files are auto-discovered by Cargo and xcodegen and would
# ship signed, so the tree must be fully clean, not just free of tracked edits.
[ -z "$(git status --porcelain)" ] || { echo "the tree has uncommitted or untracked changes"; exit 1; }
[ "$(gh release view "$tag" -R "$repo" --json isDraft --jq .isDraft 2>/dev/null)" = true ] || { echo "no draft release $tag yet: release.yml makes it when the tag is pushed"; exit 1; }
security find-identity -v -p codesigning | grep -qF "$identity" || { echo "no signing identity: $identity"; exit 1; }
shield_v=$(sed -n 's/^ *MARKETING_VERSION: *//p' shield/project.yml)
[ "$shield_v" = "$v" ] || { echo "shield/project.yml has MARKETING_VERSION $shield_v, not $v"; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "== build (universal)"
for t in aarch64-apple-darwin x86_64-apple-darwin; do
  cargo build --release --locked --target "$t" --bin farfield
done
lipo -create -output "$work/farfield" target/aarch64-apple-darwin/release/farfield target/x86_64-apple-darwin/release/farfield
scripts/privacy-check.sh "$work/farfield"

echo "== sign"
codesign --force --options runtime --timestamp --identifier com.nearfield.farfield --sign "$identity" "$work/farfield"
codesign --verify --strict --verbose=2 "$work/farfield"

echo "== notarise"
password=$(security find-generic-password -a "$APPLE_ID" -s "$keychain_item" -w)
ditto -c -k "$work/farfield" "$work/farfield.zip"
xcrun notarytool submit "$work/farfield.zip" --apple-id "$APPLE_ID" --team-id "$team" --password "$password" --wait | tee "$work/notary.log"
unset password
grep -q "status: Accepted" "$work/notary.log" || { echo "notarisation was not accepted"; exit 1; }
# A bare executable can't be stapled: Gatekeeper fetches the ticket online.

echo "== tarball (with the ASN table from the draft's Linux tarball)"
mkdir "$work/linux"
gh release download "$tag" -R "$repo" --pattern "farfield-$v-linux-x86_64.tar.gz" --dir "$work/linux"
tar -xzf "$work/linux/farfield-$v-linux-x86_64.tar.gz" -C "$work/linux" "farfield-$v-linux-x86_64/share/farfield/asn.bin"
root="farfield-$v-macos-universal"
mkdir -p "$work/$root/bin" "$work/$root/share/farfield"
cp "$work/farfield" "$work/$root/bin/"
cp "$work/linux/farfield-$v-linux-x86_64/share/farfield/asn.bin" "$work/$root/share/farfield/"
cp README.md LICENSE-* docs/shield.md "$work/$root/"
tar -czf "$work/$root.tar.gz" -C "$work" "$root"
"$work/$root/bin/farfield" --version

echo "== Farfield Shield"
shield_zip="shield/build/FarfieldShield-$v.zip"
rm -f "$shield_zip"
scripts/shield-macos.sh
[ -f "$shield_zip" ] || { echo "scripts/shield-macos.sh did not write $shield_zip"; exit 1; }

gh release upload "$tag" -R "$repo" "$work/$root.tar.gz" "$shield_zip" --clobber
echo "Added $root.tar.gz and FarfieldShield-$v.zip to the $tag draft. Next: gh workflow run seal.yml -R $repo -f tag=$tag"
