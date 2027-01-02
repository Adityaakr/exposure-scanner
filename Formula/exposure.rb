# The Homebrew formula for exposure. This repository is its own tap:
#
#   brew tap Adityaakr/exposure-scanner https://github.com/Adityaakr/exposure-scanner
#   brew install adityaakr/exposure-scanner/exposure
#
# It builds the scanner from the source of the latest release tag. When that
# release carries ready-made binaries, a `bottle do` block lists them here,
# and Homebrew pours the one for the machine instead: in seconds, with no
# compiler. On a machine no bottle is for, it builds from source as before.
#
# A release changes `tag`, `revision` (the full commit the tag points at, so
# a moved tag fails the install) and the bottles, and `brew upgrade` sees
# it. None of the three is edited by hand: `cargo xtask formula` writes
# them, and the release workflow attaches the formula it wrote to the
# release (docs/releasing.md).
# `brew install --HEAD exposure` builds the latest commit on main instead.
class Exposure < Formula
  desc "Show which companies' SDKs your apps ship, with the evidence for each"
  homepage "https://github.com/Adityaakr/exposure-scanner"
  url "https://github.com/Adityaakr/exposure-scanner.git",
      tag:      "v0.4.0",
      revision: "e0b805100c1ba934030d12ff9a6bf96317272277"
  # The code, and the rule pack compiled into the binary.
  license all_of: ["Apache-2.0", "CC-BY-4.0"]
  head "https://github.com/Adityaakr/exposure-scanner.git", branch: "main"

  bottle do
    root_url "https://github.com/Adityaakr/exposure-scanner/releases/download/v0.4.0"
    sha256 cellar: :any_skip_relocation, arm64_big_sur: "9e782d6694ddf48a941529d0411ae7b12d53e40907bb731188c3a96cd6e96c94"
    sha256 cellar: :any_skip_relocation, big_sur:       "bbc185bb7148e9e15bd4ea1caf58477afcff52697f5553868df630cf8212f904"
    sha256 cellar: :any_skip_relocation, arm64_linux:   "0bdc8d3813faf70ec731957e18197e7f126b829b2be7a1886944d2dd3742e4f3"
    sha256 cellar: :any_skip_relocation, x86_64_linux:  "3560bd98e0c63826ed97964347ac88380a54615166916b91134d1bba842db52b"
  end

  depends_on "rust" => :build

  def install
    # `--locked`, from std_cargo_args, builds with the dependency versions
    # the project tests.
    system "cargo", "install", *std_cargo_args(path: "crates/xs-cli")
  end

  test do
    assert_equal "exposure #{version}\n", shell_output("#{bin}/exposure --version")
    # The rule pack compiled into the binary passes its signature check.
    assert_match(/^\d+ rules$/, shell_output("#{bin}/exposure rules show"))
    (testpath/"apps").mkpath
    report = shell_output("#{bin}/exposure scan --no-cache --json - #{testpath}/apps")
    assert_match "\"schema\":\"exposure-report/1\"", report
  end
end
