//! The lightness guard: the release binary stays small, and what it is built
//! from is counted.
//!
//! `exposure` is one file that a person downloads to find out what the apps
//! on their machine ship. It should stay a small thing to fetch and to read
//! about, so two numbers are held here, and a change that moves either past
//! its budget fails CI until the budget is raised in the same change, where
//! a reviewer sees it:
//!
//! * the size of the release binary, on every platform;
//! * the number of crates from crates.io that the binary is built from.
//!
//! The size is what found that the Public Suffix List was compiled into the
//! binary twice, a megabyte that one wrong `use` could bring back.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Result, cargo, repo_root};

/// The most a release binary of `exposure` may weigh, whatever it is built
/// for. The largest today is the one for Linux on x86-64, linked statically,
/// at 4.08 MB; on macOS on Apple silicon it is 3.49 MB.
pub(crate) const MAX_BINARY_BYTES: u64 = 4_400_000;

/// The most crates from crates.io that the binary may be built from, over
/// the machines a release is built for. Exactly today's number, so that a
/// new dependency is a decision and not a side effect: raise it in the
/// change that adds one.
pub(crate) const MAX_CRATES: usize = 48;

/// The machines a release is built for. Each has a dependency graph of its
/// own: a crate can be used on one and not on another.
pub(crate) const RELEASE_TARGETS: [&str; 4] = [
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
];

/// A crate from crates.io that the binary is built from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Crate {
    pub(crate) name: String,
    pub(crate) version: String,
    /// The licence its manifest states, as an SPDX expression.
    pub(crate) licence: String,
    /// Whether it is only used while compiling: a procedural macro, which
    /// runs in the compiler and writes code, or a crate only such a macro
    /// is built from. Its own code is not linked into the binary.
    pub(crate) compile_time: bool,
}

/// `weight [FILE]`
pub(crate) fn run(args: &[&str]) -> Result<()> {
    let root = repo_root();
    let binary = match args {
        [] => build(&root)?,
        [file] if !file.starts_with("--") => PathBuf::from(file),
        _ => return Err(String::from("weight takes at most one FILE, a built exposure binary")),
    };
    let bytes = fs::metadata(&binary)
        .map_err(|error| format!("cannot read {}: {error}", binary.display()))?
        .len();
    let size = check_size(bytes, &binary.display().to_string());
    let count = check_count(&linked_crates(&root, &RELEASE_TARGETS)?);
    for line in [&size, &count] {
        match line {
            Ok(line) | Err(line) => println!("{line}"),
        }
    }
    if size.is_ok() && count.is_ok() {
        Ok(())
    } else {
        Err(String::from(
            "over budget. If the weight is worth it, raise the budget in xtask/src/weight.rs in \
             this change and say why",
        ))
    }
}

/// Builds the release binary of the working tree for this machine, as
/// `cargo xtask bench` and the other checks do, and returns where it is.
fn build(root: &Path) -> Result<PathBuf> {
    let build = Command::new(cargo())
        .args(["build", "--release", "--locked", "--package", "exposure"])
        .current_dir(root)
        .status()
        .map_err(|error| format!("cannot run cargo: {error}"))?;
    if !build.success() {
        return Err(String::from("the release build failed"));
    }
    let target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);
    Ok(target.join("release/exposure"))
}

/// Megabytes, to two places, for people. In whole numbers: the scanner's
/// ban on floating point is kept by its tooling too.
fn megabytes(bytes: u64) -> String {
    let hundredths = (bytes + 5_000) / 10_000;
    format!("{}.{:02} MB", hundredths / 100, hundredths % 100)
}

/// Whether a binary of `bytes` is within the budget. The line says what was
/// measured either way; it is the error when it is not.
pub(crate) fn check_size(bytes: u64, what: &str) -> std::result::Result<String, String> {
    let line = format!(
        "{what}: {bytes} bytes ({}), budget {MAX_BINARY_BYTES} ({})",
        megabytes(bytes),
        megabytes(MAX_BINARY_BYTES)
    );
    if bytes <= MAX_BINARY_BYTES {
        Ok(format!("ok: {line}"))
    } else {
        Err(format!("too heavy: {line}, {} over", megabytes(bytes - MAX_BINARY_BYTES)))
    }
}

/// Whether the crates the binary is built from are within the budget.
fn check_count(crates: &[Crate]) -> std::result::Result<String, String> {
    let compile_time = crates.iter().filter(|one| one.compile_time).count();
    let line = format!(
        "the binary is built from {} crates from crates.io, budget {MAX_CRATES}: {} linked in, \
         {compile_time} used only while compiling",
        crates.len(),
        crates.len() - compile_time,
    );
    if crates.len() > MAX_CRATES {
        return Err(format!("too many: {line}"));
    }
    if crates.len() < MAX_CRATES {
        return Ok(format!("ok: {line}. Fewer than the budget: lower MAX_CRATES to hold the gain"));
    }
    Ok(format!("ok: {line}"))
}

/// The crates from crates.io that `exposure` is built from when it is built
/// for any of `targets`, in the workspace at `dir`: what its build depends
/// on, and not what only its tests or the other tools of the workspace use.
///
/// `cargo tree` is asked, and not `cargo metadata`, because only it resolves
/// the features of the one package: the metadata of a workspace turns on
/// every feature any member asks for, here the rule compiler's.
pub(crate) fn linked_crates(dir: &Path, targets: &[&str]) -> Result<Vec<Crate>> {
    let mut command = Command::new(cargo());
    command
        .args(["tree", "--locked", "--package", "exposure", "--edges", "normal"])
        // Every crate with all it depends on each time it is met, and how
        // deep it is: what a procedural macro is built from is below it.
        .args(["--no-dedupe", "--prefix", "depth", "--format", "{p}\t{l}"])
        .current_dir(dir);
    for target in targets {
        command.args(["--target", target]);
    }
    let output = command.output().map_err(|error| format!("cannot run cargo tree: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo tree failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let crates = crates_of(&String::from_utf8_lossy(&output.stdout));
    if crates.is_empty() {
        return Err(String::from("cargo tree listed no crate that exposure is built from"));
    }
    Ok(crates)
}

/// Reads what `cargo tree --no-dedupe --prefix depth --format "{p}\t{l}"`
/// prints: the crates from crates.io, each once, in order of name. A crate
/// is used only while compiling when every place it is met is a procedural
/// macro or below one.
fn crates_of(listing: &str) -> Vec<Crate> {
    // By name and version: the licence, and whether it is linked in.
    let mut crates: BTreeMap<(String, String), (String, bool)> = BTreeMap::new();
    // The depth of the procedural macro the lines are below, if any.
    let mut macro_depth: Option<usize> = None;
    for line in listing.lines() {
        let digits = line.bytes().take_while(u8::is_ascii_digit).count();
        let (Some(Ok(depth)), Some(rest)) =
            (line.get(..digits).map(str::parse::<usize>), line.get(digits..))
        else {
            continue;
        };
        if macro_depth.is_some_and(|above| depth <= above) {
            macro_depth = None;
        }
        let Some(package) = package_of(rest) else { continue };
        if package.proc_macro && macro_depth.is_none() {
            macro_depth = Some(depth);
        }
        let Some(name) = package.from_crates_io else { continue };
        let linked = macro_depth.is_none();
        let entry = crates
            .entry((name.to_owned(), package.version.to_owned()))
            .or_insert_with(|| (package.licence.to_owned(), false));
        entry.1 |= linked;
    }
    crates
        .into_iter()
        .map(|((name, version), (licence, linked))| Crate {
            name,
            version,
            licence,
            compile_time: !linked,
        })
        .collect()
}

/// One line of the tree, without its depth.
struct Package<'a> {
    /// The name, unless the crate is one of this workspace.
    from_crates_io: Option<&'a str>,
    version: &'a str,
    licence: &'a str,
    proc_macro: bool,
}

/// Reads `name vVERSION [(PATH)] [(proc-macro)]`, a tab and the licence,
/// with `(*)` at the very end when the crate was listed before. A crate with
/// a path is one of this workspace. `None` for what is no crate.
fn package_of(line: &str) -> Option<Package<'_>> {
    let line = line.strip_suffix(" (*)").unwrap_or(line);
    let (package, licence) = line.split_once('\t')?;
    let (package, proc_macro) = match package.strip_suffix(" (proc-macro)") {
        Some(package) => (package, true),
        None => (package, false),
    };
    let (name, rest) = package.split_once(' ')?;
    let (version, path) = match rest.split_once(' ') {
        Some((version, path)) => (version, Some(path)),
        None => (rest, None),
    };
    let version = version.strip_prefix('v')?;
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some(Package {
        from_crates_io: path.is_none().then_some(name),
        version,
        licence: licence.trim(),
        proc_macro,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `cargo tree` prints for a workspace like this one, cut down.
    const TREE: &str = "\
0exposure v0.2.0 (/home/some one/exposure-scanner/crates/xs-cli)\tApache-2.0
1lexopt v0.3.2\tMIT
1serde v1.0.230\tMIT OR Apache-2.0
2serde_core v1.0.230\tMIT OR Apache-2.0
2serde_derive v1.0.230 (proc-macro)\tMIT OR Apache-2.0
3proc-macro2 v1.0.107\tMIT OR Apache-2.0
4unicode-ident v1.0.27\t(MIT OR Apache-2.0) AND Unicode-3.0
3quote v1.0.47\tMIT OR Apache-2.0
4proc-macro2 v1.0.107\tMIT OR Apache-2.0
5unicode-ident v1.0.27\t(MIT OR Apache-2.0) AND Unicode-3.0
1xs-model v0.2.0 (/home/some one/exposure-scanner/crates/xs-model)\tApache-2.0
2serde v1.0.230\tMIT OR Apache-2.0 (*)
2memchr v2.8.3\tUnlicense OR MIT
0exposure v0.2.0 (/home/some one/exposure-scanner/crates/xs-cli)\tApache-2.0
1memchr v2.8.3\tUnlicense OR MIT (*)
1unicode-ident v1.0.27\t(MIT OR Apache-2.0) AND Unicode-3.0

not a line of the tree
";

    #[test]
    fn the_tree_gives_each_crate_from_crates_io_once_and_what_is_only_for_compiling() {
        let crates = crates_of(TREE);
        let names: Vec<(&str, bool)> =
            crates.iter().map(|one| (one.name.as_str(), one.compile_time)).collect();
        assert_eq!(
            names,
            [
                ("lexopt", false),
                ("memchr", false),
                ("proc-macro2", true),
                ("quote", true),
                ("serde", false),
                ("serde_core", false),
                ("serde_derive", true),
                // Below a macro in one place and linked in at another.
                ("unicode-ident", false),
            ]
        );
        let serde = crates.iter().find(|one| one.name == "serde").unwrap();
        assert_eq!(serde.version, "1.0.230");
        assert_eq!(serde.licence, "MIT OR Apache-2.0");
        assert!(crates_of("").is_empty());
        assert!(crates_of("0exposure v0.2.0 (/x/crates/xs-cli)\tApache-2.0\n").is_empty());
    }

    #[test]
    fn a_binary_is_weighed_against_the_budget() {
        let ok = check_size(MAX_BINARY_BYTES, "exposure").unwrap();
        assert!(ok.starts_with("ok: exposure: 4400000 bytes (4.40 MB), budget"), "{ok}");
        let heavy = check_size(MAX_BINARY_BYTES + 1_048_576, "exposure").unwrap_err();
        assert!(heavy.starts_with("too heavy: exposure: "), "{heavy}");
        assert!(heavy.ends_with(", 1.05 MB over"), "{heavy}");
        assert_eq!(megabytes(3_490_416), "3.49 MB");
        assert_eq!(megabytes(0), "0.00 MB");
    }

    #[test]
    fn the_crates_are_counted_against_the_budget() {
        let one = |name: &str, compile_time| Crate {
            name: name.to_owned(),
            version: "1.0.0".into(),
            licence: "MIT".into(),
            compile_time,
        };
        let at_budget: Vec<Crate> =
            (0..MAX_CRATES).map(|n| one(&format!("c{n}"), n == 0)).collect();
        let line = check_count(&at_budget).unwrap();
        assert!(line.ends_with("linked in, 1 used only while compiling"), "{line}");
        let mut over = at_budget.clone();
        over.push(one("one-more", false));
        assert!(check_count(&over).unwrap_err().starts_with("too many: "));
        let under = at_budget.get(1..).unwrap_or_default();
        assert!(check_count(under).unwrap().contains("lower MAX_CRATES"));
    }

    /// The budgets hold for this workspace as it is: the count is exactly
    /// today's, so this fails with the change that adds or drops a crate.
    #[test]
    fn the_workspace_is_built_from_exactly_the_budgeted_number_of_crates() {
        let crates = linked_crates(&repo_root(), &RELEASE_TARGETS).unwrap();
        assert_eq!(
            crates.len(),
            MAX_CRATES,
            "{:?}",
            crates.iter().map(|one| one.name.as_str()).collect::<Vec<_>>()
        );
        for expected in ["serde_derive", "syn", "quote", "proc-macro2"] {
            let one = crates.iter().find(|one| one.name == expected).unwrap();
            assert!(one.compile_time, "{expected}");
        }
        for expected in ["psl", "rayon", "sha2", "aho-corasick", "linux-raw-sys", "libc"] {
            let one = crates.iter().find(|one| one.name == expected).unwrap();
            assert!(!one.compile_time, "{expected}");
        }
    }
}
