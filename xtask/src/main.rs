//! Developer tooling for the exposure scanner: `cargo xtask <command>`.
//!
//! Nothing here ships. The scanner itself may not read the environment, run
//! a process or open a socket; this crate does all three on purpose, to
//! build the rule pack and to prove the scanner's guarantees from outside.
#![allow(clippy::print_stdout, clippy::print_stderr, reason = "a command-line tool for developers")]

mod bench;
mod difftest;
mod dist;
mod fixtures;
mod formula;
mod guard;
mod key;
mod net;
mod pack;
mod repro;
mod symbols;
mod weight;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Errors are messages for a developer's terminal.
type Result<T> = std::result::Result<T, String>;

const USAGE: &str = "\
usage: cargo xtask <command>

rule pack
  pack compile            compile rules/core into rules/dist/core.pack.json
  pack sign --key FILE    sign the compiled pack with a minisign secret key
  pack check              verify the committed pack is fresh, reproducible and signed
  key generate --dir DIR  create a rule-pack signing key outside the repository

fixtures
  fixtures fetch --dir DIR  download the real apps pinned in tests/fixtures/real-apps.txt
  fixtures negatives --dir DIR [--all]
                          download and unpack the negative-control apps pinned in
                          tests/fixtures/negative-apps.txt: those CI scans on every
                          change, or with --all every one

guarantees
  guardrails              prove the guardrails bite: banned crates and APIs are refused
  no-network [--strict]   prove a scan opens no socket (--strict: no check may be skipped)
  audit-symbols FILE      list socket functions a binary imports
  netprobe                control program: exits 0 if it can open a socket, 3 if blocked

release
  repro [REV]             build the exposure binary twice from REV (default HEAD), each
                          from its own copy of the commit, and check the binaries are
                          the same bytes
  dist [--rev REV] --target TRIPLE [--target TRIPLE]... --out DIR
                          make the ready-made binary of a release: build REV (default
                          HEAD) for each TRIPLE twice, from two copies of the commit,
                          require one binary that names no folder of this machine and
                          is within the size budget, and write to DIR, each with its
                          .sha256: exposure-VERSION-TRIPLE.tar.gz for a person, and the
                          same files as a Homebrew bottle.
                          TRIPLE: aarch64-apple-darwin, x86_64-apple-darwin,
                          x86_64-unknown-linux-musl or aarch64-unknown-linux-musl
  formula [--tag TAG] [--revision COMMIT] [--dir DIR [--root-url URL]] [--out FILE] [FILE]
                          write what a release changes in the Homebrew formula FILE
                          (default Formula/exposure.rb), to FILE or to --out: the tag
                          (default: the one it names), the commit the tag points at,
                          and the bottles `dist` left in DIR, found at URL (default:
                          the release of the tag). What is not given is left out: with
                          --tag alone the formula builds that tag from source

weight
  weight [FILE]           fail if the release binary is over its size budget, or if
                          more crates are built into it than the budget allows, and
                          print both. Without a FILE: the release build of the
                          working tree for this machine

speed
  bench [--strict] [PATH...]  time a scan at 1, 2, 4 and 8 threads, with an empty
                          results cache and with nothing changed since the last one,
                          and measure its peak memory; gates: under 60 s cold, 3x at
                          8 threads, under 200 MB, under 5 s when nothing changed,
                          one report; a folder of packages made to cost memory
                          under 600 MB at 1 thread and 1.5 GB at one per core, and
                          the same packages with DEX files of zeros under 150 MB.
                          Without a PATH: the apps installed on this machine.
                          --strict: no gate may be skipped
  difftest [--base REV | --base-bin FILE] [--keep] [--expect-changes] [PATH...]
                          build REV (default origin/main) and the working tree, scan
                          the committed fixtures, a corpus made from the rule pack and
                          each PATH with both, without the cache, on one thread and
                          with the cache empty and full, and fail unless every report
                          equals the base build's (scanner.version aside);
                          --expect-changes: list the differences and succeed
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let outcome = match args.as_slice() {
        ["pack", "compile"] => pack::compile_to_dist(),
        ["pack", "sign", "--key", key] => pack::sign(Path::new(key)),
        ["pack", "check"] => pack::check(),
        ["key", "generate", "--dir", dir] => key::generate(Path::new(dir)),
        ["fixtures", "fetch", "--dir", dir] => fixtures::fetch(Path::new(dir)),
        ["fixtures", "negatives", "--dir", dir] => {
            fixtures::fetch_negatives(Path::new(dir), fixtures::Set::EveryChange)
        }
        ["fixtures", "negatives", "--dir", dir, "--all"] => {
            fixtures::fetch_negatives(Path::new(dir), fixtures::Set::All)
        }
        ["guardrails"] => guard::run(),
        ["no-network"] => net::run(false),
        ["no-network", "--strict"] => net::run(true),
        ["audit-symbols", file] => symbols::report(Path::new(file)),
        ["netprobe"] => return net::probe(),
        ["bench", rest @ ..] => bench::run_all(rest),
        ["difftest", rest @ ..] => difftest::run(rest),
        ["repro"] => repro::run("HEAD"),
        ["repro", rev] => repro::run(rev),
        ["dist", rest @ ..] => dist::run(rest),
        ["formula", rest @ ..] => formula::run(rest),
        ["weight", rest @ ..] => weight::run(rest),
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("xtask: {message}");
            ExitCode::FAILURE
        }
    }
}

/// The repository root: the parent of this crate's directory.
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// The cargo that is running this xtask, so nested builds use the pinned
/// toolchain.
fn cargo() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| String::from("cargo"))
}

fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))
}

fn read_text(path: &Path) -> Result<String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes).map_err(|error| format!("cannot write {}: {error}", path.display()))
}
