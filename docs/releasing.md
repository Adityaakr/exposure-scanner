# Releasing

A release is a tagged commit of `main`. From v0.3.0 on it
also carries ready-made binaries, which the `release` workflow
([`.github/workflows/release.yml`](../.github/workflows/release.yml)) builds
from the tag and attaches. Nobody builds or uploads a binary by hand.

## What a release carries

| File | What it is |
|---|---|
| `exposure-X.Y.Z-aarch64-apple-darwin.tar.gz` | macOS on Apple silicon |
| `exposure-X.Y.Z-x86_64-apple-darwin.tar.gz` | macOS on Intel |
| `exposure-X.Y.Z-aarch64-unknown-linux-musl.tar.gz` | Linux on arm64, linked statically |
| `exposure-X.Y.Z-x86_64-unknown-linux-musl.tar.gz` | Linux on x86-64, linked statically |
| `exposure-X.Y.Z.<machine>.bottle.tar.gz`, four of them | The same four binaries as Homebrew bottles: `arm64_big_sur`, `big_sur`, `arm64_linux`, `x86_64_linux` |
| `SHA256SUMS` | The SHA-256 of each of the eight archives |
| `exposure.rb` | The Homebrew formula of this release: its tag, its commit and its bottles |
| `install.sh` | The installer for people without Homebrew |

Each archive for a person holds one folder with `exposure`, `LICENSE`,
`NOTICE`, `LICENSES/` and `THIRD-PARTY-LICENSES.txt`, the licence of every
crate compiled into that binary. A bottle holds the same files where
Homebrew looks for them.

The Mac binaries run on macOS 11 and later. They are signed ad hoc by the
linker, as every binary built on Apple silicon is, and are neither signed
with an Apple developer identity nor notarized.

## Steps

1. **Cut the release**, in a pull request: set the version in `Cargo.toml`
   (`[workspace.package]`), bring the two lock files and the committed
   fixture reports up to date, give the changelog's `Unreleased` section
   the heading `## X.Y.Z (date)`, and write the formula for the new tag:

   ```console
   $ cargo xtask formula --tag vX.Y.Z
   ```

   That leaves a formula that builds the tag from source: the commit the tag
   will point at is not known yet, and the bottles of the release before are
   not this one's. The `brew` workflow builds the pull request's commit
   under that tag, and the `release` workflow does a dry run of it.

2. **Tag the merge commit** on `main` and push the tag:

   ```console
   $ git tag -a vX.Y.Z -m "exposure X.Y.Z" <merge commit>
   $ git push origin vX.Y.Z
   ```

   The `release` workflow refuses a tag that is not `v` and the version in
   `Cargo.toml`, or that is not a commit of `main`. It then builds, checks
   and attaches everything in the table above. If the release does not exist
   yet, it makes it as a draft, with the changelog's section as its text; if
   it exists, it adds the files and leaves the text alone. It never replaces
   a file a release already has.

3. **Publish the draft**, once you have read it. Until then nobody can
   download its files.

4. **Commit the release's formula**, in a pull request. This is the one
   step that switches Homebrew from building to pouring:

   ```console
   $ gh release download vX.Y.Z --pattern exposure.rb --dir Formula --clobber
   ```

   The `brew` workflow runs on that pull request: it audits the formula,
   builds the tag from source, and then installs again the way a user does,
   which must pour the binary from the release. From the merge on,
   `brew install` and `brew upgrade` take seconds and need no compiler.

Between steps 1 and 2 the formula names a tag that does not exist yet, so
tag as soon as the pull request is merged. Between steps 2 and 4 Homebrew
builds the new tag from source, as it did for every release up to v0.2.0.

The pictures in the README show a real scan. They are made from the text that
scan printed, which is kept in `docs/images/claude.txt`, and the one in the
guide from the code, by one command that needs Node 22 and Chrome. Run it when
the text or the report page has changed, and look at each picture before you
commit it. To change the text, scan the app again with the command on its
second line, and read all of it first: it is published.

```sh
node docs/images/make.mjs
```

The website describes the current release: `site/README.md` says what to
change there in step 1, and [deploy.md](deploy.md) how to publish it after
step 3.

## What the workflow checks before it attaches anything

- **One result.** `cargo xtask dist` exports the tagged commit twice, to
  two folders at different paths, builds each with its own target folder
  and the locked dependencies, and stops unless the two binaries are the
  same, byte for byte.
- **Nothing of the build machine.** A binary that names the home folder,
  the cargo folder or the build folder of the machine is refused.
- **Within the budget.** A binary over the size budget of
  `cargo xtask weight` is refused.
- **It runs.** Each binary says its version, lists the rules, and gives the
  committed report for each committed fixture, byte for byte, on its own
  kind of machine: the Intel Mac binary under Rosetta, the Linux binaries
  on an x86-64 and an arm64 runner.
- **It installs.** `install.sh` installs it from the folder of built files,
  and refuses an archive that does not match its checksum. Homebrew pours
  the bottle from a formula written for those files, on macOS and on Linux
  where the runner has Homebrew.

On a pull request that changes the workflow, `xtask/src/dist.rs`,
`xtask/src/formula.rs`, `install.sh`, `Cargo.toml` or the toolchain, every
night on `main`, and on demand, all of that runs on the commit at hand and
the job that attaches files does not: a dry run. What it built is kept for a
week as the run's `release` artifact. A nightly dry run that fails opens an
issue.

## Building a release again

```console
$ rustup target add aarch64-apple-darwin
$ cargo xtask dist --rev vX.Y.Z --target aarch64-apple-darwin --out /tmp/dist
```

does on your machine what the workflow does, prints the SHA-256 of the
binary, and leaves the archive and the bottle in the folder. Expect the
SHA-256 of the binary in a downloaded archive only from the same kind of
machine and toolchain as the release workflow uses:

- the toolchain [`rust-toolchain.toml`](../rust-toolchain.toml) pins;
- Linux on x86-64 for the x86-64 Linux binary, and Linux on arm64 for the
  arm64 one;
- for the Mac binaries, a Mac on Apple silicon with the same version of
  Apple's command-line tools, whose linker writes the version of its SDK
  into the binary.

A binary built on another kind of machine is not the same bytes, although
`dist` builds it: the x86-64 Linux binary built on a Mac differed from the
one the workflow built on Linux, with the same toolchain. Each build is
still the same twice on its own machine, which is what the workflow checks.
The archives differ from a rebuilt one only if the files inside do: file
times are the commit's, and the order is fixed.
