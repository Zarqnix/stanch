# SPDX-License-Identifier: Apache-2.0
# For Zarqnix/homebrew-tap, as Formula/stanch.rb. The version and both SHA-256
# values are filled in from a release's SHA256SUMS. No release exists yet.
class Stanch < Formula
  desc "Sandbox for AI coding agents, with signed receipts of each run"
  homepage "https://github.com/Zarqnix/stanch"
  version "0.0.0"
  license "Apache-2.0"

  # On Ubuntu 24.04 a copy outside /usr cannot create a sandbox, so this formula is
  # for macOS only. On Linux, use the release archive and its install.sh.
  depends_on :macos

  on_arm do
    url "https://github.com/Zarqnix/stanch/releases/download/v#{version}/stanch-#{version}-macos-arm64.tar.gz"
    sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  end
  on_intel do
    url "https://github.com/Zarqnix/stanch/releases/download/v#{version}/stanch-#{version}-macos-x86_64.tar.gz"
    sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  end

  def install
    bin.install "stanch"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/stanch --version")
    # A receipt that does not exist cannot be read: exit code 2.
    assert_match "cannot open", shell_output("#{bin}/stanch verify missing.json 2>&1", 2)
  end
end
