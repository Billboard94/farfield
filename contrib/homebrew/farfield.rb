# Homebrew formula for a nearfield tap (`brew tap nearfield-hq/tap`).
# The release workflow fills in `version`, `url` and `sha256` for each tag.
class Farfield < Formula
  desc "Shows which services talk to the internet, and lets you silence them"
  homepage "https://nearfield-hq.de/farfield"
  version "0.1.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    url "https://github.com/Billboard94/farfield/releases/download/v#{version}/farfield-#{version}-macos-universal.tar.gz"
    sha256 "REPLACED_BY_RELEASE_WORKFLOW"
  end

  def install
    bin.install "bin/farfield"
    (share/"farfield").install "share/farfield/asn.bin" if File.exist?("share/farfield/asn.bin")
    doc.install "README.md"
  end

  def caveats
    <<~EOS
      farfield watches without privileges. To silence services, install
      Farfield Shield (a separate, notarised app) and run `farfield doctor`.
    EOS
  end

  test do
    assert_match "farfield #{version}", shell_output("#{bin}/farfield --version")
    # P1: the self-check finds no far-field socket of its own.
    assert_match "\"far\": 0", shell_output("#{bin}/farfield doctor --json")
  end
end
