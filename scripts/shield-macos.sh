#!/usr/bin/env bash
# Builds Farfield Shield signed with the Developer ID, notarises and staples
# it, and leaves shield/build/FarfieldShield-<version>.zip, ready to unzip
# into /Applications (system extensions only load from there).
#
#   APPLE_ID=<your Apple ID> scripts/shield-macos.sh
#
# One-time setup, besides what scripts/release-macos.sh needs (certificate,
# notary password in the Keychain): the Developer ID provisioning profiles
# "Farfield Shield DevID" and "Farfield Shield Filter DevID" installed in
# ~/Library/Developer/Xcode/UserData/Provisioning Profiles (docs/shield.md).
set -euo pipefail

: "${APPLE_ID:?set APPLE_ID to the Apple ID that notarises (as for release-macos.sh)}"
team=${TEAM_ID:-2363CD2MP7}
keychain_item=${NOTARY_KEYCHAIN_ITEM:-meditor-apple-notary-pw}

cd "$(git rev-parse --show-toplevel)/shield"
command -v xcodegen >/dev/null || { echo "xcodegen is missing: brew install xcodegen"; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "== build (signed)"
xcodegen generate --quiet
xcodebuild -project FarfieldShield.xcodeproj -scheme FarfieldShield -configuration Release \
  -destination "generic/platform=macOS" -derivedDataPath "$work/dd" -quiet build
app="$work/dd/Build/Products/Release/FarfieldShield.app"
filter="$app/Contents/Library/SystemExtensions/com.nearfield.farfield.shield.filter.systemextension"
bridge="$app/Contents/MacOS/farfield-shield-bridge"

echo "== check"
codesign --verify --deep --strict --verbose=2 "$app"
for c in "$app" "$filter" "$bridge"; do
  info=$(codesign -dv "$c" 2>&1)
  grep -qx "TeamIdentifier=$team" <<<"$info" || { echo "$c: not signed by team $team"; exit 1; }
  grep -q "flags=.*runtime" <<<"$info" || { echo "$c: no hardened runtime"; exit 1; }
  grep -q "^Timestamp=" <<<"$info" || { echo "$c: no secure timestamp"; exit 1; }
  # L-P7: capture the entitlement dump first so a codesign failure aborts
  # (set -e) instead of grepping empty input and passing vacuously.
  ent=$(codesign -d --entitlements - --xml "$c")
  if grep -q get-task-allow <<<"$ent"; then
    echo "$c: has get-task-allow"
    exit 1
  fi
done
codesign -d --entitlements - --xml "$filter" 2>/dev/null | grep -q content-filter-provider-systemextension \
  || { echo "the filter lacks the content filter entitlement"; exit 1; }
# The bridge reads the filter's Mach service from its own embedded Info.plist.
otool -P "$bridge" | grep -q "<string>$team.com.nearfield.farfield.shield.filter</string>" \
  || { echo "the bridge has no FarfieldShieldMachService for team $team"; exit 1; }

echo "== notarise"
password=$(security find-generic-password -a "$APPLE_ID" -s "$keychain_item" -w)
ditto -c -k --keepParent "$app" "$work/submit.zip"
xcrun notarytool submit "$work/submit.zip" --apple-id "$APPLE_ID" --team-id "$team" --password "$password" --wait | tee "$work/notary.log"
unset password
grep -q "status: Accepted" "$work/notary.log" || { echo "notarisation was not accepted (xcrun notarytool log <id> shows why)"; exit 1; }
xcrun stapler staple "$app"
spctl -a -vv -t exec "$app"

version=$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")
mkdir -p build
out="build/FarfieldShield-$version.zip"
rm -f "$out"
ditto -c -k --keepParent "$app" "$out"
echo "Wrote shield/$out. Install: unzip it into /Applications, open Farfield Shield, approve the extension."
