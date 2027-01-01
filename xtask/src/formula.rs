//! Writes the part of the Homebrew formula that a release changes.
//!
//! `Formula/exposure.rb` builds `exposure` from the source of a release tag.
//! A release that carries ready-made binaries also carries them as Homebrew
//! bottles, and a formula that lists those is installed by pouring one: in
//! seconds, with no compiler and no Command Line Tools. Homebrew builds from
//! source, as before, on a machine no bottle is for.
//!
//! Three things in the formula belong to a release, and this command writes
//! all three, so that none is edited by hand:
//!
//! * the tag the source is built from;
//! * the commit that tag points at, so that a moved tag fails the install;
//! * the `bottle do` block: where the bottles are, and the SHA-256 of each.
//!
//! What is not given is left out. Before a release is tagged the formula
//! names the tag alone (`formula --tag v1.2.3`): the commit is not known
//! yet, and the bottles of the release before are not this one's. Once the
//! release workflow has built the tag, it writes the whole formula
//! (`formula --tag … --revision … --dir …`) and attaches it to the release.

use std::fs;
use std::path::{Path, PathBuf};

use crate::dist::BOTTLE_TAGS;
use crate::{Result, read_text, repo_root, write};

const REPOSITORY: &str = "https://github.com/Adityaakr/exposure-scanner";

/// The first line of the formula's `url`: the lines after it, indented
/// further, name the tag and the commit.
const URL_LINE: &str = "  url \"https://github.com/Adityaakr/exposure-scanner.git\",";

struct Options<'a> {
    tag: Option<&'a str>,
    revision: Option<&'a str>,
    dir: Option<PathBuf>,
    root_url: Option<&'a str>,
    out: Option<PathBuf>,
    file: Option<PathBuf>,
}

impl<'a> Options<'a> {
    fn parse(args: &[&'a str]) -> Result<Self> {
        let mut options =
            Self { tag: None, revision: None, dir: None, root_url: None, out: None, file: None };
        let mut args = args.iter();
        while let Some(&arg) = args.next() {
            let mut value = || args.next().copied().ok_or_else(|| format!("{arg} needs a value"));
            match arg {
                "--tag" => options.tag = Some(value()?),
                "--revision" => options.revision = Some(value()?),
                "--dir" => options.dir = Some(PathBuf::from(value()?)),
                "--root-url" => options.root_url = Some(value()?),
                "--out" => options.out = Some(PathBuf::from(value()?)),
                _ if arg.starts_with("--") => {
                    return Err(format!("formula does not know `{arg}`"));
                }
                _ if options.file.is_none() => options.file = Some(PathBuf::from(arg)),
                _ => return Err(String::from("formula takes one FILE")),
            }
        }
        if options.root_url.is_some() && options.dir.is_none() {
            return Err(String::from("--root-url says where the bottles of --dir DIR are"));
        }
        Ok(options)
    }
}

/// `formula [--tag TAG] [--revision COMMIT] [--dir DIR [--root-url URL]] [--out FILE] [FILE]`
pub(crate) fn run(args: &[&str]) -> Result<()> {
    let options = Options::parse(args)?;
    let file = options.file.clone().unwrap_or_else(|| repo_root().join("Formula/exposure.rb"));
    let formula = read_text(&file)?;
    let tag = match options.tag {
        Some(tag) => tag.to_owned(),
        None => tag_of(&formula)?,
    };
    let version = version_of(&tag)?;
    let bottles = match &options.dir {
        Some(dir) => {
            let root_url = options
                .root_url
                .map_or_else(|| format!("{REPOSITORY}/releases/download/{tag}"), str::to_owned);
            Some((root_url, bottles_in(dir, version)?))
        }
        None => None,
    };
    let written = rewrite(&formula, &tag, options.revision, bottles.as_ref())?;
    let out = options.out.as_ref().unwrap_or(&file);
    write(out, written.as_bytes())?;
    println!(
        "ok: {} installs {tag}{}{}",
        out.display(),
        options.revision.map_or_else(String::new, |revision| format!(", pinned to {revision}")),
        bottles.map_or_else(
            || String::from(", from source on every machine"),
            |(root_url, bottles)| format!(
                ", by pouring a bottle from {root_url} on {} and from source elsewhere",
                bottles.iter().map(|(tag, _)| *tag).collect::<Vec<_>>().join(", ")
            )
        )
    );
    Ok(())
}

/// The tag the formula names.
fn tag_of(formula: &str) -> Result<String> {
    let lines: Vec<&str> = formula.lines().collect();
    let (start, end) = url_lines(&lines)?;
    lines
        .get(start..end)
        .unwrap_or_default()
        .iter()
        .find_map(|line| line.trim().strip_prefix("tag:"))
        .and_then(|rest| rest.trim().strip_prefix('"'))
        .and_then(|rest| rest.split('"').next())
        .map(str::to_owned)
        .ok_or_else(|| String::from("the formula's url names no tag"))
}

/// The version a release tag stands for: `v1.2.3` is `1.2.3`.
fn version_of(tag: &str) -> Result<&str> {
    let version = tag.strip_prefix('v').unwrap_or_default();
    let numbers: Vec<&str> = version.split('.').collect();
    let plain = numbers.len() == 3
        && numbers.iter().all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    if plain { Ok(version) } else { Err(format!("`{tag}` is not a release tag such as v1.2.3")) }
}

/// Where the formula's `url` is: the index of its first line and of the
/// line after its last.
fn url_lines(lines: &[&str]) -> Result<(usize, usize)> {
    let start = lines
        .iter()
        .position(|line| *line == URL_LINE)
        .ok_or_else(|| format!("the formula has no line `{URL_LINE}`"))?;
    let more = lines
        .iter()
        .skip(start + 1)
        .take_while(|line| line.starts_with("      ") && !line.trim().is_empty())
        .count();
    if more == 0 {
        return Err(String::from("the formula's url names no tag on the lines after it"));
    }
    Ok((start, start + 1 + more))
}

/// The bottles `dist` left in `dir` for `version`: Homebrew's name for the
/// machine and the SHA-256 of the file, in the order a formula lists them.
fn bottles_in(dir: &Path, version: &str) -> Result<Vec<(&'static str, String)>> {
    let mut bottles = Vec::new();
    for (_, tag) in BOTTLE_TAGS {
        let name = format!("exposure-{version}.{tag}.bottle.tar.gz");
        let checksum = dir.join(format!("{name}.sha256"));
        if !checksum.is_file() {
            continue;
        }
        let line = read_text(&checksum)?;
        let digest = line.split_whitespace().next().unwrap_or_default();
        if !is_hex(digest, 64) || !line.trim_end().ends_with(&format!("  {name}")) {
            return Err(format!("{} is not the checksum of {name}", checksum.display()));
        }
        // The file itself must be there and be what the checksum says: a
        // formula that names a wrong sum cannot be installed by anyone.
        let bytes = fs::read(dir.join(&name))
            .map_err(|error| format!("cannot read {}: {error}", dir.join(&name).display()))?;
        if xs_model::Sha256Digest::of(&bytes).to_hex() != digest {
            return Err(format!("{name} is not the file {} was made for", checksum.display()));
        }
        bottles.push((tag, digest.to_owned()));
    }
    if bottles.is_empty() {
        return Err(format!(
            "{} holds no bottle of {version} (exposure-{version}.TAG.bottle.tar.gz and its \
             .sha256, as `cargo xtask dist` writes them)",
            dir.display()
        ));
    }
    Ok(bottles)
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The `bottle do` block, laid out as `brew style` asks: the checksums in
/// one column.
fn bottle_block(root_url: &str, bottles: &[(&str, String)]) -> Vec<String> {
    let width = bottles.iter().map(|(tag, _)| tag.len()).max().unwrap_or(0);
    let mut block = vec![String::from("  bottle do"), format!("    root_url \"{root_url}\"")];
    for (tag, digest) in bottles {
        let pad = " ".repeat(width - tag.len());
        block.push(format!("    sha256 cellar: :any_skip_relocation, {tag}: {pad}\"{digest}\""));
    }
    block.push(String::from("  end"));
    block
}

/// The formula with its release part written anew: the tag, the commit if
/// one is given, and the bottles if any are given. Everything else is kept.
fn rewrite(
    formula: &str,
    tag: &str,
    revision: Option<&str>,
    bottles: Option<&(String, Vec<(&str, String)>)>,
) -> Result<String> {
    version_of(tag)?;
    if let Some(revision) = revision
        && !is_hex(revision, 40)
    {
        return Err(format!("`{revision}` is not a full commit id, 40 hexadecimal digits"));
    }
    if let Some((root_url, _)) = bottles
        && (root_url.contains(['"', '\\', '#', '\n']) || !root_url.contains("://"))
    {
        return Err(format!("`{root_url}` is not a URL a formula can name"));
    }
    let mut lines: Vec<String> = formula.lines().map(str::to_owned).collect();

    // The bottles of the release before, with the empty line after them.
    if let Some(start) = lines.iter().position(|line| line == "  bottle do") {
        let length = lines
            .iter()
            .skip(start)
            .position(|line| line == "  end")
            .ok_or("the formula's `bottle do` block has no `end`")?;
        let mut end = start + length + 1;
        if lines.get(end).is_some_and(String::is_empty) {
            end += 1;
        }
        lines.drain(start..end);
    }

    let borrowed: Vec<&str> = lines.iter().map(String::as_str).collect();
    let (start, end) = url_lines(&borrowed)?;
    let named = match revision {
        Some(revision) => {
            vec![format!("      tag:      \"{tag}\","), format!("      revision: \"{revision}\"")]
        }
        None => vec![format!("      tag: \"{tag}\"")],
    };
    lines.splice(start + 1..end, named);

    if let Some((root_url, bottles)) = bottles {
        // After `head`, where Homebrew's own formulae have the block.
        let head = lines
            .iter()
            .position(|line| line.starts_with("  head \""))
            .ok_or("the formula has no `head` line to put the bottles after")?;
        let mut block = vec![String::new()];
        block.extend(bottle_block(root_url, bottles));
        lines.splice(head + 1..head + 1, block);
    }
    Ok(lines.join("\n") + "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE_ONLY: &str = "\
# A comment that stays.
class Exposure < Formula
  desc \"Show which companies' SDKs your apps ship, with the evidence for each\"
  homepage \"https://github.com/Adityaakr/exposure-scanner\"
  url \"https://github.com/Adityaakr/exposure-scanner.git\",
      tag:      \"v0.2.0\",
      revision: \"517b72ab111f21b06523f323ec3053416b86a5c4\"
  license all_of: [\"Apache-2.0\", \"CC-BY-4.0\"]
  head \"https://github.com/Adityaakr/exposure-scanner.git\", branch: \"main\"

  depends_on \"rust\" => :build

  def install
    system \"cargo\", \"install\", *std_cargo_args(path: \"crates/xs-cli\")
  end
end
";

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    fn bottles() -> (String, Vec<(&'static str, String)>) {
        (
            format!("{REPOSITORY}/releases/download/v0.3.0"),
            vec![("arm64_big_sur", A.to_owned()), ("x86_64_linux", B.to_owned())],
        )
    }

    #[test]
    fn before_the_tag_exists_the_formula_names_it_alone() {
        let cut = rewrite(SOURCE_ONLY, "v0.3.0", None, None).unwrap();
        assert!(cut.contains(
            "  url \"https://github.com/Adityaakr/exposure-scanner.git\",\n      tag: \"v0.3.0\"\n  license"
        ));
        assert!(!cut.contains("revision"), "{cut}");
        assert!(!cut.contains("bottle"), "{cut}");
        assert_eq!(tag_of(&cut).as_deref(), Ok("v0.3.0"));
        // Nothing else moved.
        assert_eq!(cut.lines().count(), SOURCE_ONLY.lines().count() - 1);
        assert!(cut.starts_with("# A comment that stays.\nclass Exposure < Formula\n"));
        assert!(cut.ends_with("  end\nend\n"));
    }

    #[test]
    fn a_release_pins_its_commit_and_lists_its_bottles() {
        let bottles = bottles();
        let released = rewrite(SOURCE_ONLY, "v0.3.0", Some(COMMIT), Some(&bottles)).unwrap();
        let expected = SOURCE_ONLY
            .replace("v0.2.0", "v0.3.0")
            .replace("517b72ab111f21b06523f323ec3053416b86a5c4", COMMIT)
            .replace(
                "branch: \"main\"\n",
                &format!(
                    "branch: \"main\"\n\n  bottle do\n    root_url \"{REPOSITORY}/releases/download/v0.3.0\"\n    \
                     sha256 cellar: :any_skip_relocation, arm64_big_sur: \"{A}\"\n    \
                     sha256 cellar: :any_skip_relocation, x86_64_linux:  \"{B}\"\n  end\n"
                ),
            );
        assert_eq!(released, expected);

        // Written again for the release after, nothing of this one is left,
        // and written twice it is the same.
        assert_eq!(rewrite(&released, "v0.3.0", Some(COMMIT), Some(&bottles)).unwrap(), released);
        let next = rewrite(&released, "v0.4.0", None, None).unwrap();
        assert_eq!(next, rewrite(SOURCE_ONLY, "v0.4.0", None, None).unwrap());
        // The committed formula is one this command can write.
        let own = read_text(&repo_root().join("Formula/exposure.rb")).unwrap();
        let tag = tag_of(&own).unwrap();
        assert!(rewrite(&own, &tag, Some(COMMIT), Some(&bottles)).is_ok());
    }

    #[test]
    fn what_a_formula_cannot_name_is_refused() {
        let bottles = bottles();
        for (tag, revision) in [
            ("0.3.0", None),
            ("v0.3", None),
            ("v0.3.0-rc1", None),
            ("v0.3.0\"", None),
            ("v0.3.0", Some("0123456")),
            ("v0.3.0", Some("0123456789ABCDEF0123456789abcdef01234567")),
        ] {
            assert!(
                rewrite(SOURCE_ONLY, tag, revision, Some(&bottles)).is_err(),
                "{tag} {revision:?}"
            );
        }
        let bad_url = (String::from("https://x/\"\n  system \"id"), bottles.1.clone());
        assert!(rewrite(SOURCE_ONLY, "v0.3.0", None, Some(&bad_url)).is_err());
        assert!(rewrite("class Exposure < Formula\nend\n", "v0.3.0", None, None).is_err());
    }

    #[test]
    fn the_bottles_of_a_folder_are_read_with_their_checksums_checked() {
        let dir =
            std::env::temp_dir().join(format!("exposure-formula-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let put = |tag: &str, bytes: &[u8], digest: Option<&str>| {
            let name = format!("exposure-1.2.3.{tag}.bottle.tar.gz");
            let digest =
                digest.map_or_else(|| xs_model::Sha256Digest::of(bytes).to_hex(), str::to_owned);
            fs::write(dir.join(&name), bytes).unwrap();
            fs::write(dir.join(format!("{name}.sha256")), format!("{digest}  {name}\n")).unwrap();
            digest
        };
        let none = bottles_in(&dir, "1.2.3");
        let linux = put("x86_64_linux", b"linux", None);
        let mac = put("arm64_big_sur", b"mac", None);
        let found = bottles_in(&dir, "1.2.3");
        let other_version = bottles_in(&dir, "1.2.4");
        put("big_sur", b"intel", Some(A));
        let wrong_sum = bottles_in(&dir, "1.2.3");
        let _ = fs::remove_dir_all(&dir);

        assert!(none.is_err());
        // In Homebrew's order, not the folder's.
        assert_eq!(found.unwrap(), [("arm64_big_sur", mac), ("x86_64_linux", linux)]);
        assert!(other_version.is_err());
        assert!(wrong_sum.unwrap_err().contains("is not the file"));
    }

    #[test]
    fn the_command_line_is_read() {
        let options = Options::parse(&[
            "--tag",
            "v0.3.0",
            "--revision",
            COMMIT,
            "--dir",
            "dist",
            "--out",
            "x.rb",
            "f.rb",
        ])
        .unwrap();
        assert_eq!(options.tag, Some("v0.3.0"));
        assert_eq!(options.revision, Some(COMMIT));
        assert_eq!(options.dir.as_deref(), Some(Path::new("dist")));
        assert_eq!(options.out.as_deref(), Some(Path::new("x.rb")));
        assert_eq!(options.file.as_deref(), Some(Path::new("f.rb")));
        assert!(Options::parse(&[]).is_ok());
        for refused in
            [&["--tag"][..], &["--root-url", "file:///x"], &["a.rb", "b.rb"], &["--fast"]]
        {
            assert!(Options::parse(refused).is_err(), "{refused:?}");
        }
    }
}
