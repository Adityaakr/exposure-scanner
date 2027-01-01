//! The release build: the ready-made binaries a release carries, and how
//! anyone can make the same ones.
//!
//! `cargo xtask dist --target TRIPLE --out DIR` does for one commit what the
//! release workflow does for a tag, and the workflow does nothing else:
//!
//! 1. The commit is exported with `git archive`, twice, into two folders at
//!    different paths. Nothing of the working tree is built.
//! 2. Each export is built in release mode, `--locked`, by the toolchain
//!    `rust-toolchain.toml` pins. The two binaries must be the same bytes,
//!    or there is no release: the reproducible-build check is part of the
//!    build, not a promise beside it.
//! 3. The binary must name no folder of the machine that built it, and must
//!    be within the size budget of [`crate::weight`].
//! 4. It is packed with the licences twice: into
//!    `exposure-VERSION-TRIPLE.tar.gz`, a folder for a person to unpack,
//!    and into `exposure-VERSION.MACHINE.bottle.tar.gz`, the same files
//!    where Homebrew looks for them, so that `brew install` pours the
//!    binary instead of building it (`cargo xtask formula` writes the
//!    formula that lists them). The bytes of both depend on the binary and
//!    the commit alone, and the SHA-256 of each is written beside it.
//!
//! What differs from a plain `cargo build --release`, and why:
//!
//! * The folder of the cargo home is rewritten to `/cargo` in the file names
//!   the compiler keeps for panic messages (`--remap-path-prefix`). Those
//!   names otherwise hold the home folder of whoever built the binary, and
//!   are the one thing that made two machines of the same kind disagree.
//! * The Linux binaries are built for musl and linked statically by the
//!   linker that comes with the Rust toolchain (`rust-lld`), so they run on
//!   any Linux, whatever C library it has, and no linker or C library of
//!   the build machine is used. They can be built on macOS as well, but
//!   not to the same bytes: the x86-64 binary built on a Mac differed from
//!   the one built on Linux. The same bytes need the same kind of machine
//!   as the release workflow builds on, as well as the same toolchain.
//! * On macOS the linker is Apple's, from its command-line tools, and it
//!   writes the version of its SDK into the binary (`otool -l` shows it
//!   under `LC_BUILD_VERSION`). The same bytes therefore need the same
//!   command-line tools as well as the same toolchain.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use xs_model::Sha256Digest;

use crate::repro::{BUILD_FOLDERS, export, git, path_text, run_tool, short, unpack};
use crate::weight::{self, Crate, RELEASE_TARGETS};
use crate::{Result, cargo, read, read_text, repo_root, write};

/// musl, the C library the Linux binaries are linked with statically, is
/// under this licence. The Rust toolchain ships it built, without the text.
const MUSL_NOTICE: &str = "\
musl libc (https://musl.libc.org/), linked statically into this binary.
Its full COPYRIGHT file is https://git.musl-libc.org/cgit/musl/tree/COPYRIGHT

musl as a whole is licensed under the following standard MIT license:

Copyright (c) 2005-2020 Rich Felker, et al.

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
\"Software\"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
";

const RULE: &str = "========================================================================";

struct Options<'a> {
    rev: &'a str,
    targets: Vec<&'a str>,
    out: PathBuf,
}

impl<'a> Options<'a> {
    fn parse(args: &[&'a str]) -> Result<Self> {
        let mut rev = "HEAD";
        let mut targets = Vec::new();
        let mut out = None;
        let mut args = args.iter();
        while let Some(&arg) = args.next() {
            let mut value = || args.next().copied().ok_or_else(|| format!("{arg} needs a value"));
            match arg {
                "--rev" => rev = value()?,
                "--out" => out = Some(PathBuf::from(value()?)),
                "--target" => {
                    let target = value()?;
                    if !RELEASE_TARGETS.contains(&target) {
                        return Err(format!(
                            "no release is built for `{target}`; the targets are {}",
                            RELEASE_TARGETS.join(", ")
                        ));
                    }
                    if !targets.contains(&target) {
                        targets.push(target);
                    }
                }
                _ => return Err(format!("dist does not know `{arg}`")),
            }
        }
        if targets.is_empty() {
            return Err(format!(
                "dist needs --target TRIPLE, one or more of {}",
                RELEASE_TARGETS.join(", ")
            ));
        }
        let out = out.ok_or("dist needs --out DIR, the folder to write the archives to")?;
        Ok(Self { rev, targets, out })
    }
}

/// `dist [--rev REV] --target TRIPLE [--target TRIPLE]... --out DIR`
pub(crate) fn run(args: &[&str]) -> Result<()> {
    let options = Options::parse(args)?;
    let root = repo_root();
    let commit = git(&root, &["rev-parse", "--verify", &format!("{}^{{commit}}", options.rev)])?;
    fs::create_dir_all(&options.out)
        .map_err(|error| format!("cannot create {}: {error}", options.out.display()))?;
    let work = std::env::temp_dir().join(format!("exposure-dist-{}", std::process::id()));
    fs::create_dir_all(&work)
        .map_err(|error| format!("cannot create {}: {error}", work.display()))?;
    let outcome = release(&root, &commit, &work, &options);
    match &outcome {
        Ok(()) => {
            let _ = fs::remove_dir_all(&work);
        }
        Err(_) => println!("the builds are kept for a look in {}", work.display()),
    }
    outcome
}

fn release(root: &Path, commit: &str, work: &Path, options: &Options<'_>) -> Result<()> {
    let archive = export(root, commit, work)?;
    let sources =
        [unpack(&archive, work, BUILD_FOLDERS[0])?, unpack(&archive, work, BUILD_FOLDERS[1])?];
    let [source, _] = &sources;
    let version = workspace_version(&read_text(&source.join("Cargo.toml"))?)?;
    let seconds = git(root, &["show", "--no-patch", "--format=%ct", commit])?;
    let mtime: u64 =
        seconds.parse().map_err(|_| format!("git gave `{seconds}` as the commit's time"))?;
    let builder = Machine::here()?;

    for target in &options.targets {
        let mut digests = Vec::new();
        for source in &sources {
            println!("building {} for {target} in {}", short(commit), source.display());
            let binary = build(source, target, &builder)?;
            let digest = Sha256Digest::of(&read(&binary)?).to_hex();
            println!("sha256 {digest}  {}", binary.display());
            digests.push(digest);
        }
        match digests.as_slice() {
            [first, second] if first == second => {}
            _ => {
                return Err(format!(
                    "two clean builds of {} for {target} gave different binaries",
                    short(commit)
                ));
            }
        }

        let binary = read(&binary_path(source, target))?;
        builder.must_not_be_named_in(&binary, work)?;
        let size = u64::try_from(binary.len()).unwrap_or(u64::MAX);
        println!("{}", weight::check_size(size, &format!("exposure for {target}"))?);

        let crates = weight::linked_crates(source, &[target])?;
        let mut papers = Vec::new();
        for file in ["LICENSE", "NOTICE"] {
            papers.push((file.to_owned(), read(&source.join(file))?));
        }
        for file in listed(&source.join("LICENSES"))? {
            let bytes = read(&source.join("LICENSES").join(&file))?;
            papers.push((format!("LICENSES/{file}"), bytes));
        }
        let third_party = third_party(source, &version, target, &crates)?;
        papers.push((String::from("THIRD-PARTY-LICENSES.txt"), third_party.into_bytes()));

        // For a person: one folder, the binary at its top.
        let name = format!("exposure-{version}-{target}");
        let archive =
            pack(mtime, &format!("{name}/exposure"), &binary, &format!("{name}/"), &papers)?;
        // For Homebrew: the same files where a bottle has them, under the
        // formula's name and version, so that it is poured, not built.
        let keg = format!("exposure/{version}/");
        let bottle = pack(mtime, &format!("{keg}bin/exposure"), &binary, &keg, &papers)?;
        let bottle_name = format!("exposure-{version}.{}.bottle.tar.gz", bottle_tag(target)?);
        for (file, packed) in [(format!("{name}.tar.gz"), archive), (bottle_name, bottle)] {
            let digest = Sha256Digest::of(&packed).to_hex();
            write(&options.out.join(&file), &packed)?;
            // The form `shasum -a 256 --check` and `sha256sum --check` read.
            write(
                &options.out.join(format!("{file}.sha256")),
                format!("{digest}  {file}\n").as_bytes(),
            )?;
            println!(
                "ok: {} ({} bytes), sha256 {digest}",
                options.out.join(&file).display(),
                packed.len()
            );
        }
        println!(
            "ok: two clean builds of {} for {target} gave one binary, sha256 {}",
            short(commit),
            digests.first().map_or("", String::as_str)
        );
    }
    Ok(())
}

/// The name Homebrew gives the bottle of a machine, in the order it lists
/// them in a formula. A bottle for one version of macOS is poured on every
/// later one, so each is named for the oldest Homebrew knows: the binaries
/// run on macOS 11 and later.
pub(crate) const BOTTLE_TAGS: [(&str, &str); 4] = [
    ("aarch64-apple-darwin", "arm64_big_sur"),
    ("x86_64-apple-darwin", "big_sur"),
    ("aarch64-unknown-linux-musl", "arm64_linux"),
    ("x86_64-unknown-linux-musl", "x86_64_linux"),
];

fn bottle_tag(target: &str) -> Result<&'static str> {
    BOTTLE_TAGS
        .iter()
        .find(|(triple, _)| *triple == target)
        .map(|(_, tag)| *tag)
        .ok_or_else(|| format!("Homebrew has no bottle for {target}"))
}

/// A `.tar.gz` of the binary at `binary_at` and of each of `papers` under
/// `papers_in`, every folder listed before what it holds. The bytes depend
/// on the arguments alone.
fn pack(
    mtime: u64,
    binary_at: &str,
    binary: &[u8],
    papers_in: &str,
    papers: &[(String, Vec<u8>)],
) -> Result<Vec<u8>> {
    let mut files = vec![(binary_at.to_owned(), 0o755, binary)];
    for (name, bytes) in papers {
        files.push((format!("{papers_in}{name}"), 0o644, bytes.as_slice()));
    }
    let mut tar = Tar::new(mtime);
    let mut folders: Vec<&str> = Vec::new();
    for (path, mode, bytes) in &files {
        // Every folder above the file, outermost first, once.
        for (slash, _) in path.match_indices('/') {
            let Some(folder) = path.get(..=slash) else { continue };
            if !folders.contains(&folder) {
                folders.push(folder);
                tar.folder(folder)?;
            }
        }
        tar.file(path, *mode, bytes)?;
    }
    Ok(gzip(&tar.finish()))
}

/// Where cargo leaves the binary of a build for `target`.
fn binary_path(source: &Path, target: &str) -> PathBuf {
    source.join("target").join(target).join("release/exposure")
}

/// Builds the export at `source` for `target` and returns the binary.
fn build(source: &Path, target: &str, builder: &Machine) -> Result<PathBuf> {
    let mut flags = vec![format!("--remap-path-prefix={}=/cargo", path_text(&builder.cargo_home)?)];
    if target.ends_with("-linux-musl") {
        // The linker of the toolchain, on every machine: no linker, C
        // library or start-up code of the build machine is used.
        flags.push(String::from("-Clinker=rust-lld"));
    }
    let built = run_tool(
        Command::new(cargo())
            .args(["build", "--release", "--locked", "--quiet", "--package", "exposure"])
            .args(["--target", target])
            .current_dir(source)
            .env("CARGO_TARGET_DIR", source.join("target"))
            // Flags for what is built for the target, and only these.
            .env("CARGO_ENCODED_RUSTFLAGS", flags.join("\u{1f}"))
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_BUILD_RUSTFLAGS")
            // The oldest macOS the binary runs on is the compiler's choice
            // for the target, not whatever the build machine has set.
            .env_remove("MACOSX_DEPLOYMENT_TARGET"),
        "cargo build",
    );
    built.map_err(|error| {
        format!("{error} for {target}. If the target is not installed: rustup target add {target}")
    })?;
    Ok(binary_path(source, target))
}

/// The folders of the machine that builds, which a binary must not name.
struct Machine {
    cargo_home: PathBuf,
    home: Option<PathBuf>,
}

impl Machine {
    fn here() -> Result<Self> {
        let home = std::env::var_os("HOME").map(PathBuf::from).filter(|home| home.is_absolute());
        let cargo_home = std::env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|home| home.join(".cargo")))
            .ok_or("neither CARGO_HOME nor HOME is set: where is the cargo home folder?")?;
        Ok(Self { cargo_home, home })
    }

    /// Fails if `binary` holds the path of the cargo home, of the home
    /// folder or of the folder it was built in.
    fn must_not_be_named_in(&self, binary: &[u8], work: &Path) -> Result<()> {
        let mut folders = Vec::new();
        for folder in [Some(&self.cargo_home), self.home.as_ref()].into_iter().flatten() {
            folders.push(folder.clone());
        }
        folders.push(work.to_path_buf());
        // And each under its real name, where the one above is a link.
        let real: Vec<PathBuf> =
            folders.iter().filter_map(|folder| fs::canonicalize(folder).ok()).collect();
        folders.extend(real);
        for folder in &folders {
            let needle = path_text(folder)?.as_bytes();
            // A home folder of `/` would be found in any binary.
            if needle.len() > 3 && binary.windows(needle.len()).any(|window| window == needle) {
                return Err(format!(
                    "the binary names {}, a folder of the machine that built it",
                    folder.display()
                ));
            }
        }
        Ok(())
    }
}

/// The version of the workspace, from its `Cargo.toml`.
fn workspace_version(manifest: &str) -> Result<String> {
    let (_, package) = manifest
        .split_once("[workspace.package]")
        .ok_or("Cargo.toml has no [workspace.package] table")?;
    package
        .lines()
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .find_map(|line| line.strip_prefix("version = \"")?.strip_suffix('"'))
        .filter(|version| {
            !version.is_empty()
                && version
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".-+".contains(&byte))
        })
        .map(str::to_owned)
        .ok_or_else(|| String::from("Cargo.toml states no workspace version"))
}

/// The names of the files in `dir`, in order.
fn listed(dir: &Path) -> Result<Vec<String>> {
    let entries =
        fs::read_dir(dir).map_err(|error| format!("cannot list {}: {error}", dir.display()))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot list {}: {error}", dir.display()))?;
        if entry.file_type().is_ok_and(|kind| kind.is_file()) {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// Whether a file at the top of a crate is one of its licence texts.
fn is_licence_file(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    ["LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE"]
        .iter()
        .any(|start| name.starts_with(start))
}

/// The licences of what the binary is built from: the crates, and the
/// licence texts as the crates ship them, which is what the MIT and BSD
/// licences ask of whoever hands on a binary. A text that several crates
/// ship word for word, as most do the Apache License, is given once.
fn third_party(source: &Path, version: &str, target: &str, crates: &[Crate]) -> Result<String> {
    let folders = crate_folders(source)?;
    let mut text = format!(
        "Third-party software in exposure {version} for {target}\n\n\
         exposure is built from the crates listed below, each under the licence its\n\
         authors state, which is given in brackets after it.\n\n\
         It is linked with the Rust standard library, which is under MIT OR Apache-2.0\n\
         (https://www.rust-lang.org/policies/licenses). The Public Suffix List and the\n\
         rule pack compiled into it are covered in the NOTICE file.\n\n\
         The crates, from https://crates.io/crates/NAME/VERSION:\n\n"
    );
    // Each distinct text, with the crates that ship it and under which name.
    let mut texts: Vec<(String, Vec<String>)> = Vec::new();
    for one in crates {
        let Crate { name, version, licence, compile_time } = one;
        let note = if *compile_time { ", used only while compiling" } else { "" };
        text.push_str(&format!("  {name} {version} ({licence}){note}\n"));
        let folder = folders
            .iter()
            .find(|(crate_name, crate_version, _)| crate_name == name && crate_version == version)
            .map(|(_, _, folder)| folder)
            .ok_or_else(|| format!("cargo metadata does not say where {name} {version} is"))?;
        for file in listed(folder)?.into_iter().filter(|file| is_licence_file(file)) {
            let body = String::from_utf8_lossy(&read(&folder.join(&file))?).replace("\r\n", "\n");
            let body = body.trim().to_owned();
            let shipped_as = format!("{name} {version} ({file})");
            match texts.iter_mut().find(|(known, _)| *known == body) {
                Some((_, crates)) => crates.push(shipped_as),
                None => texts.push((body, vec![shipped_as])),
            }
        }
    }
    text.push_str(
        "\nTheir licence texts follow. A text that several crates ship word for word is\n\
         given once, under the names of all of them.\n",
    );
    if target.ends_with("-linux-musl") {
        text.push_str(&format!("\n{RULE}\n{MUSL_NOTICE}"));
    }
    for (body, crates) in texts {
        text.push_str(&format!("\n{RULE}\n"));
        for shipped_as in crates {
            text.push_str(&format!("{shipped_as}\n"));
        }
        text.push_str(&format!("{RULE}\n\n{body}\n"));
    }
    Ok(text)
}

/// Where the source of each crate is, by name and version, as `cargo
/// metadata` says for the workspace at `source`.
fn crate_folders(source: &Path) -> Result<Vec<(String, String, PathBuf)>> {
    let output = Command::new(cargo())
        .args(["metadata", "--locked", "--format-version", "1"])
        .current_dir(source)
        .output()
        .map_err(|error| format!("cannot run cargo metadata: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("cargo metadata did not print JSON: {error}"))?;
    let packages = metadata
        .get("packages")
        .and_then(serde_json::Value::as_array)
        .ok_or("cargo metadata lists no packages")?;
    let mut folders = Vec::new();
    for package in packages {
        let field = |name: &str| package.get(name).and_then(serde_json::Value::as_str);
        if let (Some(name), Some(version), Some(manifest)) =
            (field("name"), field("version"), field("manifest_path"))
            && let Some(folder) = Path::new(manifest).parent()
        {
            folders.push((name.to_owned(), version.to_owned(), folder.to_path_buf()));
        }
    }
    Ok(folders)
}

/// A tar archive (POSIX ustar) whose bytes depend only on what is put in
/// it: one time for every entry, no user, no group. The system's `tar`
/// writes the two in, and writes differently on macOS and on Linux.
struct Tar {
    bytes: Vec<u8>,
    mtime: u64,
}

impl Tar {
    const fn new(mtime: u64) -> Self {
        Self { bytes: Vec::new(), mtime }
    }

    fn folder(&mut self, name: &str) -> Result<()> {
        self.header(name, 0o755, 0, b'5')
    }

    fn file(&mut self, name: &str, mode: u32, content: &[u8]) -> Result<()> {
        self.header(name, mode, content.len(), b'0')?;
        self.bytes.extend_from_slice(content);
        self.bytes.resize(self.bytes.len().next_multiple_of(512), 0);
        Ok(())
    }

    fn header(&mut self, name: &str, mode: u32, size: usize, kind: u8) -> Result<()> {
        if name.len() > 100 || !name.is_ascii() {
            return Err(format!("`{name}` is not a name this archive can hold"));
        }
        let mut header = [0_u8; 512];
        let mut put = |at: usize, text: &[u8]| {
            if let Some(field) = header.get_mut(at..at + text.len()) {
                field.copy_from_slice(text);
            }
        };
        put(0, name.as_bytes());
        put(100, format!("{mode:07o}\0").as_bytes());
        put(108, b"0000000\0");
        put(116, b"0000000\0");
        put(124, format!("{size:011o}\0").as_bytes());
        put(136, format!("{:011o}\0", self.mtime).as_bytes());
        // The checksum is taken with its own field as spaces.
        put(148, b"        ");
        put(156, &[kind]);
        put(257, b"ustar\0");
        put(263, b"00");
        let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        if let Some(field) = header.get_mut(148..156) {
            field.copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        }
        self.bytes.extend_from_slice(&header);
        Ok(())
    }

    /// The archive, closed by its two empty blocks.
    fn finish(mut self) -> Vec<u8> {
        self.bytes.resize(self.bytes.len() + 1024, 0);
        self.bytes
    }
}

/// `bytes` as a gzip file with no name and no time in its header.
fn gzip(bytes: &[u8]) -> Vec<u8> {
    // Deflate, no flags, time 0, no extra flags, operating system unknown.
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    out.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(bytes, 9));
    out.extend_from_slice(&crc32(bytes).to_le_bytes());
    // The length modulo 2^32, as the format has it.
    let length = u64::try_from(bytes.len()).unwrap_or(0) & 0xffff_ffff;
    out.extend_from_slice(&u32::try_from(length).unwrap_or(0).to_le_bytes());
    out
}

/// CRC-32 as gzip uses it, bit by bit: a few megabytes, once.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 0 { crc >> 1 } else { (crc >> 1) ^ 0xedb8_8320 };
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dist_takes_release_targets_a_commit_and_a_folder() {
        let options =
            Options::parse(&["--target", "aarch64-apple-darwin", "--out", "dist"]).unwrap();
        assert_eq!(options.rev, "HEAD");
        assert_eq!(options.targets, ["aarch64-apple-darwin"]);
        assert_eq!(options.out, Path::new("dist"));
        let options = Options::parse(&[
            "--rev",
            "v0.2.0",
            "--target",
            "x86_64-unknown-linux-musl",
            "--target",
            "aarch64-unknown-linux-musl",
            "--target",
            "x86_64-unknown-linux-musl",
            "--out",
            "/tmp/out",
        ])
        .unwrap();
        assert_eq!(options.rev, "v0.2.0");
        assert_eq!(options.targets, ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"]);
        for refused in [
            &[][..],
            &["--out", "dist"],
            &["--target", "aarch64-apple-darwin"],
            &["--target", "x86_64-pc-windows-msvc", "--out", "dist"],
            &["--target", "aarch64-apple-darwin", "--out"],
            &["--target", "aarch64-apple-darwin", "--out", "dist", "--fast"],
        ] {
            assert!(Options::parse(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn the_version_is_the_workspace_s() {
        let manifest = "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"1.2.3\"\n\
                        edition = \"2024\"\n\n[workspace.dependencies]\nversion = \"9.9.9\"\n";
        assert_eq!(workspace_version(manifest).as_deref(), Ok("1.2.3"));
        for none in [
            "[package]\nversion = \"1.0.0\"\n",
            "[workspace.package]\nedition = \"2024\"\n[other]\nversion = \"1.0.0\"\n",
            "[workspace.package]\nversion = \"1.0/../x\"\n",
        ] {
            assert!(workspace_version(none).is_err(), "{none}");
        }
        // The workspace this tool is part of states one.
        let own = read_text(&repo_root().join("Cargo.toml")).unwrap();
        assert_eq!(workspace_version(&own).as_deref(), Ok(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn licence_files_are_told_by_their_names() {
        for yes in [
            "LICENSE",
            "LICENSE-MIT",
            "license-apache",
            "LICENCE.md",
            "COPYING",
            "UNLICENSE",
            "NOTICE",
        ] {
            assert!(is_licence_file(yes), "{yes}");
        }
        for no in ["README.md", "Cargo.toml", "src", "CHANGELOG.md"] {
            assert!(!is_licence_file(no), "{no}");
        }
    }

    #[test]
    fn the_checksum_is_the_standard_crc32() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
    }

    /// The archive is read back by the system's own `tar`, which is what
    /// Homebrew and the install script unpack it with.
    #[test]
    fn the_archive_is_one_the_system_s_tar_reads_and_always_the_same_bytes() {
        let pack = || {
            let mut tar = Tar::new(1_700_000_000);
            tar.folder("exposure-1.2.3-test/").unwrap();
            tar.file("exposure-1.2.3-test/exposure", 0o755, b"#!/bin/sh\necho hello\n").unwrap();
            tar.file("exposure-1.2.3-test/LICENSE", 0o644, &[b'x'; 1300]).unwrap();
            tar.file("exposure-1.2.3-test/empty", 0o644, b"").unwrap();
            gzip(&tar.finish())
        };
        let packed = pack();
        assert_eq!(packed, pack());
        assert!(Tar::new(0).file(&"n".repeat(101), 0o644, b"").is_err());

        let dir = std::env::temp_dir().join(format!("exposure-dist-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let archive = dir.join("a.tar.gz");
        fs::write(&archive, &packed).unwrap();
        let listing = Command::new("tar").arg("-tvzf").arg(&archive).output().unwrap();
        let unpacked =
            Command::new("tar").arg("-xzf").arg(&archive).arg("-C").arg(&dir).status().unwrap();
        let folder = dir.join("exposure-1.2.3-test");
        let binary = fs::read(folder.join("exposure"));
        let licence = fs::read(folder.join("LICENSE"));
        let empty = fs::read(folder.join("empty"));
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt as _;
            fs::metadata(folder.join("exposure")).map(|file| file.permissions().mode() & 0o777)
        };
        let _ = fs::remove_dir_all(&dir);

        assert!(listing.status.success(), "{}", String::from_utf8_lossy(&listing.stderr));
        assert!(listing.stderr.is_empty(), "{}", String::from_utf8_lossy(&listing.stderr));
        assert_eq!(String::from_utf8_lossy(&listing.stdout).lines().count(), 4);
        assert!(unpacked.success());
        assert_eq!(binary.unwrap(), b"#!/bin/sh\necho hello\n");
        assert_eq!(licence.unwrap(), [b'x'; 1300]);
        assert_eq!(empty.unwrap(), b"");
        #[cfg(unix)]
        assert_eq!(mode.unwrap(), 0o755);
    }

    /// Both archives hold the same files: one as a folder for a person, one
    /// where Homebrew looks for a formula's files when it pours a bottle.
    #[test]
    fn the_binary_is_packed_for_a_person_and_as_a_homebrew_bottle() {
        let papers = vec![
            (String::from("LICENSE"), b"licence".to_vec()),
            (String::from("LICENSES/CC-BY-4.0.txt"), b"cc".to_vec()),
        ];
        let names = |packed: &[u8]| {
            let tar = miniz_oxide::inflate::decompress_to_vec(packed.get(10..).unwrap()).unwrap();
            let mut names = Vec::new();
            let mut at = 0;
            while let Some(header) = tar.get(at..at + 512).filter(|header| header[0] != 0) {
                let name = header[..100].split(|&byte| byte == 0).next().unwrap();
                let size = std::str::from_utf8(&header[124..135]).unwrap();
                let size = usize::from_str_radix(size, 8).unwrap();
                names.push(String::from_utf8(name.to_vec()).unwrap());
                at += 512 + size.next_multiple_of(512);
            }
            names
        };
        let archive = pack(7, "exposure-1.2.3-t/exposure", b"bin", "exposure-1.2.3-t/", &papers);
        assert_eq!(
            names(&archive.unwrap()),
            [
                "exposure-1.2.3-t/",
                "exposure-1.2.3-t/exposure",
                "exposure-1.2.3-t/LICENSE",
                "exposure-1.2.3-t/LICENSES/",
                "exposure-1.2.3-t/LICENSES/CC-BY-4.0.txt",
            ]
        );
        let bottle = pack(7, "exposure/1.2.3/bin/exposure", b"bin", "exposure/1.2.3/", &papers);
        assert_eq!(
            names(&bottle.unwrap()),
            [
                "exposure/",
                "exposure/1.2.3/",
                "exposure/1.2.3/bin/",
                "exposure/1.2.3/bin/exposure",
                "exposure/1.2.3/LICENSE",
                "exposure/1.2.3/LICENSES/",
                "exposure/1.2.3/LICENSES/CC-BY-4.0.txt",
            ]
        );
        // Every machine a release is built for has a bottle of its own.
        for target in RELEASE_TARGETS {
            assert!(bottle_tag(target).is_ok(), "{target}");
        }
        assert_eq!(bottle_tag("aarch64-apple-darwin"), Ok("arm64_big_sur"));
        assert!(bottle_tag("x86_64-pc-windows-msvc").is_err());
    }

    #[test]
    fn a_binary_that_names_a_folder_of_the_build_machine_is_refused() {
        let machine = Machine {
            cargo_home: PathBuf::from("/home/builder/.cargo"),
            home: Some(PathBuf::from("/home/builder")),
        };
        let work = Path::new("/tmp/exposure-dist-1");
        let clean =
            b"\x7fELF /cargo/registry/src/index.crates.io-1949cf8c6b5b557f/x-1.0.0/src/lib.rs";
        assert!(machine.must_not_be_named_in(clean, work).is_ok());
        for leak in [
            &b"at /home/builder/.cargo/registry/src/x-1.0.0/src/lib.rs"[..],
            b"/home/builder/notes",
            b"built in /tmp/exposure-dist-1/a/exposure-scanner",
        ] {
            assert!(machine.must_not_be_named_in(leak, work).is_err());
        }
    }
}
