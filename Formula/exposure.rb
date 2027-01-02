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
      tag:      "v0.3.0",
      revision: "11f4698303f2dc8450d9c3658db3e87b4153b430"
  # The code, and the rule pack compiled into the binary.
  license all_of: ["Apache-2.0", "CC-BY-4.0"]
  head "https://github.com/Adityaakr/exposure-scanner.git", branch: "main"

  bottle do
    root_url "https://github.com/Adityaakr/exposure-scanner/releases/download/v0.3.0"
    sha256 cellar: :any_skip_relocation, arm64_big_sur: "c9708cae9e0ebf317d732bd2d1bbc51768e5f7bc05ba7fdf2f64cd5222a76dfe"
    sha256 cellar: :any_skip_relocation, big_sur:       "aea1ae3344dc2d460368c95f11c8c5df43151a061fedda7e321a387c5f688b06"
    sha256 cellar: :any_skip_relocation, arm64_linux:   "4b3c2976ce87fdc721ad4ad1fc8aed8f91df7b2c0095e7a5052f7ccf7b8c2912"
    sha256 cellar: :any_skip_relocation, x86_64_linux:  "784ae580875c4ec81283b2c991a0a5e956549db9080f2ac98b34c5faf187710a"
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
