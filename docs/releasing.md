# Releasing

A release is a draft until a person checks and publishes it. Four steps:

1. Pushing a version tag runs `.github/workflows/release.yml`. It builds the
   offline ASN table (from iptoasn), then Linux tarballs, `.deb` and `.rpm`
   (x86_64, aarch64) with farfieldd, its systemd unit and the `farfield`
   group (the unit is installed but not enabled), and opens the draft.
2. On the maintainer's Mac, `APPLE_ID=… scripts/release-macos.sh vX.Y.Z`
   builds the universal macOS binary, signs it with the Developer ID,
   notarises it and adds it to the draft. The signing key never leaves
   that keychain.
3. `gh workflow run seal.yml -f tag=vX.Y.Z` first checks the draft: exactly
   the expected assets, build provenance from `release.yml` for every
   Linux one, and a notarised macOS binary signed by the Developer ID team.
   Then it writes `SHA256SUMS`, signs it keyless with Sigstore, and
   adds the Homebrew formula (`contrib/homebrew/farfield.rb`) and the
   release notes, which give the `cosign verify-blob` command.
4. A person checks the draft and publishes it, then updates
   [Billboard94/homebrew-tap](https://github.com/Billboard94/homebrew-tap):
   the release's `farfield.rb` goes to `Formula/farfield.rb`, and in
   `Casks/farfield-shield.rb` the `version` and `sha256` are set to the new
   release and the `FarfieldShield-X.Y.Z.zip` line of `SHA256SUMS`.
