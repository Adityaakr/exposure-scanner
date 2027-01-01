//! `AGENTS.md`, at the root of the repository, tells an AI agent which
//! commands and options to use. It is only worth reading while it is true
//! of the binary, so what it names is checked against what the binary
//! itself prints: every option, every command, and every category and
//! company it gives as an id. The other way round, an option or a command
//! the binary has must be in the file, so a new one cannot be left out.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "test code")]
#![allow(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    reason = "tests run the binary and may read the environment"
)]

use std::collections::BTreeSet;
use std::process::Command;

const AGENTS_MD: &str = include_str!("../../../AGENTS.md");

/// The made-up macOS apps of this repository.
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/macos");

/// Options the file names that are not the scanner's: those of `cargo`,
/// `brew`, and the one made up to show what a usage error looks like.
const OF_OTHER_PROGRAMS: &[&str] = &[
    "--all",
    "--all-features",
    "--all-targets",
    "--check",
    "--git",
    "--locked",
    "--no-such-option",
    "--package",
    "--release",
    "--tag",
    "--target",
    "--workspace",
];

/// What the binary prints on standard output for `args`.
fn exposure(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_exposure")).args(args).output().unwrap();
    assert!(output.status.success(), "exposure {args:?}: {:?}", output.status.code());
    String::from_utf8(output.stdout).unwrap()
}

/// The text from `start` on, for as long as `part` holds.
fn leading(start: &str, part: impl Fn(char) -> bool) -> &str {
    let end = start.find(|character| !part(character)).unwrap_or(start.len());
    &start[..end]
}

/// Every long option in `text`: two hyphens that begin a word, a lower-case
/// letter, then lower-case letters, digits and hyphens. A rule of a table
/// (`|---|`) and a lone `--` are not options.
fn options(text: &str) -> BTreeSet<&str> {
    let mut found = BTreeSet::new();
    for (at, _) in text.match_indices("--") {
        let before = text[..at].chars().next_back();
        if before.is_some_and(|character| character == '-' || character.is_alphanumeric()) {
            continue;
        }
        let name = leading(&text[at + 2..], |character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
        });
        if name.starts_with(|character: char| character.is_ascii_lowercase()) {
            found.insert(&text[at..at + 2 + name.len()]);
        }
    }
    found
}

/// The ids of one `field` (`category` or `company`) that `text` names, in
/// each of the three forms the file uses: a condition of `--fail-on`
/// (`category:analytics`), a comparison in a `jq` filter
/// (`.category == "analytics"`), and a field of a report
/// (`"category": "analytics"`). A placeholder in capitals, as in
/// `category:ID`, is not an id.
fn ids<'a>(text: &'a str, field: &str) -> BTreeSet<&'a str> {
    let forms = [format!("{field}:"), format!("{field} == \""), format!("\"{field}\": \"")];
    let mut found = BTreeSet::new();
    for before in &forms {
        for (at, _) in text.match_indices(before.as_str()) {
            let id = leading(&text[at + before.len()..], |character| {
                character.is_ascii_lowercase()
                    || character.is_ascii_digit()
                    || character == '_'
                    || character == '-'
            });
            if !id.is_empty() {
                found.insert(id);
            }
        }
    }
    found
}

/// The words that follow `exposure` where a command line starts: after the
/// prompt of an example, or inside a code span. Each is given with the word
/// after it. The output of `--version`, `exposure 0.2.0`, is not a command.
fn commands(text: &str) -> BTreeSet<(&str, &str)> {
    let mut found = BTreeSet::new();
    for opener in ["$ exposure ", "`exposure ", "  exposure "] {
        for (at, _) in text.match_indices(opener) {
            let rest = leading(&text[at + opener.len()..], |character| {
                character != '`' && character != '\n' && character != '|'
            });
            let mut words = rest.split_whitespace();
            let command = words.next().unwrap_or_default();
            if command.starts_with(|character: char| character.is_ascii_digit()) {
                continue;
            }
            found.insert((command, words.next().unwrap_or_default()));
        }
    }
    found
}

/// The first word of each line: the id, in a listing of `exposure rules show`.
fn first_words(lines: &str) -> BTreeSet<&str> {
    lines.lines().filter_map(|line| line.split_whitespace().next()).collect()
}

#[test]
fn every_option_the_file_names_is_one_the_binary_takes_and_none_is_left_out() {
    let usage = exposure(&["--help"]);
    let taken = options(&usage);
    assert!(taken.contains("--json") && taken.contains("--fail-on"), "{taken:?}");
    let named = options(AGENTS_MD);
    let others: BTreeSet<&str> = OF_OTHER_PROGRAMS.iter().copied().collect();

    let unknown: Vec<_> =
        named.difference(&taken).filter(|option| !others.contains(*option)).collect();
    assert!(
        unknown.is_empty(),
        "AGENTS.md names options that `exposure --help` does not have: {unknown:?}"
    );
    let left_out: Vec<_> = taken.difference(&named).collect();
    assert!(
        left_out.is_empty(),
        "`exposure --help` has options AGENTS.md does not name: {left_out:?}"
    );
    // The list above stays what it says it is.
    for other in &others {
        assert!(!taken.contains(other), "{other} is an option of exposure");
        assert!(named.contains(other), "AGENTS.md no longer names {other}");
    }
}

#[test]
fn every_command_the_file_names_is_one_the_binary_has_and_none_is_left_out() {
    let usage = exposure(&["--help"]);
    // The usage text lists each form of the command line on a line of its
    // own that starts with the program's name.
    let has: BTreeSet<(&str, &str)> = commands(&usage)
        .into_iter()
        .map(|(command, next)| (command, if command == "rules" { next } else { "" }))
        .collect();
    assert!(has.contains(&("scan", "")) && has.contains(&("rules", "verify")), "{has:?}");

    let named = commands(AGENTS_MD);
    assert!(named.len() > 10, "{named:?}");
    for (command, next) in &named {
        // An option in the place of a command is checked with the options.
        if command.starts_with('-') {
            continue;
        }
        let action = if *command == "rules" { *next } else { "" };
        assert!(
            has.contains(&(*command, action)),
            "AGENTS.md names the command `{command} {action}`, which `exposure --help` does not have"
        );
    }
    for (command, action) in &has {
        if command.starts_with('-') {
            continue;
        }
        assert!(
            named
                .iter()
                .any(|(named, next)| { named == command && (action.is_empty() || next == action) }),
            "`exposure --help` has the command `{command} {action}`, which AGENTS.md does not name"
        );
    }
}

/// The ids in the examples of `--fail-on` and in the recipes are ones the
/// built-in rule pack has, so an example does not outlive a category or a
/// company.
#[test]
fn every_category_and_company_the_file_names_is_in_the_rule_pack() {
    let listing = exposure(&["rules", "show"]);
    let (_, rest) = listing.split_once("\ncategories, for --fail-on category:ID").unwrap();
    let (categories, companies) = rest.split_once("\ncompanies, for --fail-on company:ID").unwrap();
    let (categories, companies) = (first_words(categories), first_words(companies));
    assert!(categories.contains("analytics") && companies.contains("google"));

    let named = ids(AGENTS_MD, "category");
    for expected in ["analytics", "cloaked_host", "fraud_detection"] {
        assert!(named.contains(expected), "{expected} is not among {named:?}");
    }
    for category in named {
        assert!(
            categories.contains(category),
            "AGENTS.md names the category `{category}`, which `exposure rules show` does not list"
        );
    }
    let named = ids(AGENTS_MD, "company");
    for expected in ["google", "sift"] {
        assert!(named.contains(expected), "{expected} is not among {named:?}");
    }
    for company in named {
        assert!(
            companies.contains(company),
            "AGENTS.md names the company `{company}`, which `exposure rules show` does not list"
        );
    }
}

/// An id the rule pack does not have is found in each form the file writes
/// ids in, so the check above cannot pass by overlooking one.
#[test]
fn a_category_or_a_company_the_rule_pack_lacks_is_found_in_every_form() {
    let listing = exposure(&["rules", "show"]);
    let known = first_words(&listing);
    let text = concat!(
        "`--fail-on category:adware`, `select(.category == \"stalking\")`, ",
        "`\"category\": \"made_up\"`, `category:ID`, `--fail-on company:acme-corp`, ",
        "`select(.company == \"nobody\")`, `\"company\": \"no-one\"`, `.company != null`",
    );
    let categories = ids(text, "category");
    assert_eq!(categories, BTreeSet::from(["adware", "made_up", "stalking"]));
    let companies = ids(text, "company");
    assert_eq!(companies, BTreeSet::from(["acme-corp", "no-one", "nobody"]));
    for id in categories.iter().chain(&companies) {
        assert!(!known.contains(id), "the rule pack has `{id}`: pick another made-up id");
    }
}

/// The schema tag an agent is told to expect is the one a report carries:
/// the `schema` field of the JSON report a scan of the made-up apps prints.
#[test]
fn the_file_names_the_schema_of_a_report() {
    let printed = exposure(&["scan", FIXTURES, "--no-cache", "--no-open", "--json", "-"]);
    let report: serde_json::Value = serde_json::from_str(&printed).unwrap();
    let schema = report["schema"].as_str().expect("a report has a `schema` that is a string");
    assert!(
        AGENTS_MD.contains(&format!("`{schema}`")),
        "a report has the schema `{schema}`, which AGENTS.md does not name"
    );
}
