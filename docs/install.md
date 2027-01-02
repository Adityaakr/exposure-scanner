# Install

## Ways to install

`exposure` is one file of about 4 MB that needs nothing installed beside it.
There are three ways to get it. The first two install a ready-made binary,
with no compiler; the last builds it from source.

**With Homebrew**, on macOS (Apple silicon is the first supported platform)
or Linux:

```console
$ brew tap Adityaakr/exposure-scanner https://github.com/Adityaakr/exposure-scanner
$ brew install adityaakr/exposure-scanner/exposure
```

The repository is its own tap: the formula is
[`Formula/exposure.rb`](../Formula/exposure.rb).

- The two lines download the binary the release carries for your machine
  and are done in seconds, with no compiler and whatever the age of your
  Command Line Tools: macOS 11 or later on Apple silicon or Intel, and
  Linux on x86-64 or arm64.
- Homebrew builds from source, with `cargo install --locked`, on a machine
  there is no binary for and when you ask it to with `--build-from-source`.
  The build takes a minute or two, and Homebrew brings the Rust compiler for
  it; on a Mac it needs up-to-date Command Line Tools
  (`xcode-select --install`, or Software Update).
- The full name, `adityaakr/exposure-scanner/exposure`, is what Homebrew 7
  asks for: it trusts the tap on that install. `brew install exposure` works
  once the tap is trusted, with `brew trust adityaakr/exposure-scanner`, and
  on older versions of Homebrew without that step.
- `brew upgrade` installs a new release once the formula names it.
  `brew install --HEAD adityaakr/exposure-scanner/exposure` builds the
  latest commit on `main` instead.

**Without Homebrew**, on macOS or Linux:

```console
$ curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/Adityaakr/exposure-scanner/releases/latest/download/install.sh
$ less install.sh
$ sh install.sh
```

[`install.sh`](../install.sh) is short, so that you can read it before you run
it. It works out which binary your machine needs, downloads that archive
and the release's `SHA256SUMS` from this repository's releases over HTTPS,
stops unless the archive matches its SHA-256, and copies `exposure` to
`~/.local/bin` and the licences to `~/.local/share/doc/exposure`. It prints
each of those steps. It never asks for a password or uses `sudo`, changes
no shell profile, and writes nowhere else; if `~/.local/bin` is not on your
`PATH`, it tells you the line to add and leaves adding it to you.
`sh install.sh --version X.Y.Z` installs that release and `--to DIR` puts
the binary in another folder. To remove it, delete the file and the folder.

The same in one line, for those who would rather not read the script first:
`curl --proto '=https' --tlsv1.2 -fsSL https://github.com/Adityaakr/exposure-scanner/releases/latest/download/install.sh | sh`.
A script that arrives cut short does nothing, because nothing in it runs
before its last line. Know what the checksum does and does not tell you: it
comes from the same release as the binary, so it catches a damaged or
swapped download, not a release that was itself tampered with. For that,
[build the release again](#releases-and-verifying-a-build) and compare.

**By hand**, which is all the installer does:

```console
$ curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/Adityaakr/exposure-scanner/releases/download/v0.3.0/exposure-0.3.0-aarch64-apple-darwin.tar.gz
$ curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/Adityaakr/exposure-scanner/releases/download/v0.3.0/SHA256SUMS
$ shasum -a 256 --check --ignore-missing SHA256SUMS
exposure-0.3.0-aarch64-apple-darwin.tar.gz: OK
$ tar -xzf exposure-0.3.0-aarch64-apple-darwin.tar.gz
$ ./exposure-0.3.0-aarch64-apple-darwin/exposure --version
```

| Machine | Archive |
|---|---|
| macOS on Apple silicon | `exposure-0.3.0-aarch64-apple-darwin.tar.gz` |
| macOS on Intel | `exposure-0.3.0-x86_64-apple-darwin.tar.gz` |
| Linux on x86-64 | `exposure-0.3.0-x86_64-unknown-linux-musl.tar.gz` |
| Linux on arm64 | `exposure-0.3.0-aarch64-unknown-linux-musl.tar.gz` |

On Linux, `sha256sum --check --ignore-missing SHA256SUMS` does the check.
The archive holds `exposure` and the licences; put the binary anywhere on
your `PATH`. The Mac binaries are not signed with an Apple developer
identity or notarized. A file fetched with `curl`, as above, runs as it is;
one downloaded with a browser may be held back by macOS as coming from an
unidentified developer.

**With cargo**, from source:

1. On a Mac, install Apple's command-line tools, which hold the linker and
   `git`:

   ```console
   $ xcode-select --install
   ```

2. Install Rust 1.97 or later with [rustup](https://rustup.rs):

   ```console
   $ curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   $ source "$HOME/.cargo/env"
   ```

   If Rust is already installed, `rustup update stable` brings it up to date.

3. Install `exposure`:

   ```console
   $ cargo install --git https://github.com/Adityaakr/exposure-scanner --locked exposure
   ```

   `--locked` builds with the exact dependency versions the project tests.
   The build takes a minute or two, and puts `exposure` in `~/.cargo/bin`.
   To install the release tag rather than the latest commit, add
   `--tag v0.3.0`.

To build from a clone instead, `cargo build --release --package exposure`
gives `target/release/exposure`; the clone's
[`rust-toolchain.toml`](../rust-toolchain.toml) pins the exact toolchain.

## Releases and verifying a build

Releases are tagged commits of source; [CHANGELOG.md](../CHANGELOG.md) lists
what each one changed. From v0.3.0 on, a release also carries ready-made
binaries for macOS (Apple silicon and Intel) and Linux (x86-64
and arm64, linked statically), a `SHA256SUMS` file, the Homebrew formula
that installs them and the installer. A scanner that reads the list of your
apps is only as credible as the source you can read, so the source stays
the reference and a binary is something you can check against it:

- The [release workflow](../.github/workflows/release.yml) builds each binary
  twice from a clean export of the tag, stops unless the two are the same
  byte for byte, runs it over the committed fixtures, and only then attaches
  it. No binary is built or uploaded by hand
  ([docs/releasing.md](releasing.md)).
- `cargo xtask dist --rev vX.Y.Z --target TRIPLE --out DIR` does the same
  build on your machine and prints the SHA-256 of the binary, to compare
  with `shasum -a 256` of the one in the archive you downloaded. Expect
  the same only from the same kind of machine and toolchain as the release
  workflow uses: the toolchain [`rust-toolchain.toml`](../rust-toolchain.toml)
  pins, Linux on x86-64 for the x86-64 Linux binary, Linux on arm64 for the
  arm64 one, and for the Mac binaries a Mac on Apple silicon with the same
  version of Apple's command-line tools, whose linker writes the version of
  its SDK into the binary. A binary built on another kind of machine is not
  the same bytes: the x86-64 Linux binary built on a Mac differed from the
  one built on Linux.
- Building from source yourself stays as easy as it was:
  [Install](#install).

Two clean builds of one commit give the same binary, byte for byte.
`cargo xtask repro [REV]` checks it: it exports the commit twice, to two
folders at different paths, builds each in release mode with its own target
folder, and compares the two `exposure` binaries. CI runs it nightly on macOS
and Linux. A build on another machine of the same kind, with the same
operating system and processor, gives the same bytes with the same
toolchain (the one [`rust-toolchain.toml`](../rust-toolchain.toml) pins), target
and cargo home folder; `cargo xtask dist` takes the cargo home folder out of
the binary as well. A build made on one kind of machine for another does
not give the bytes of one made there. When Homebrew builds from source it uses its own Rust,
not the pinned one, so that binary is not byte for byte the one these
commands check.

The binary is kept small on purpose. `cargo xtask weight`, which CI runs on
every change, fails when the release binary is over 4.4 MB; today it is
3.5 MB on Apple silicon and at most 4.1 MB on the other machines a release
is built for. The size on each machine, and how many crates the binary is
built from, are in
[docs/testing.md](testing.md#light-to-get-and-to-run).

The [threat model](threat-model.md) says what the scanner protects,
against whom, and where the protection ends. If a report names your app or
your company and you believe a finding is wrong, use the
[dispute form](https://github.com/Adityaakr/exposure-scanner/issues/new?template=dispute.yml);
[docs/disputes.md](disputes.md) says how a dispute is settled.
