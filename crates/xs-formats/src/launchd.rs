//! Reading what a launchd job file starts, and which helper tools an app
//! names.
//!
//! macOS starts a program without the app being opened when a property list
//! in a `LaunchAgents` or `LaunchDaemons` folder says so (Apple, "Creating
//! Launch Daemons and Agents"). The scanner wants to know one thing of such
//! a file: which app the program belongs to. So this reader takes the few
//! keys that say it and nothing else:
//!
//! | Key | What is taken |
//! |---|---|
//! | `Label` | the text: the name of the job |
//! | `Program` | the text: the path of the program |
//! | `ProgramArguments` | its first text entry: the path of the program when `Program` is absent. The arguments after it are not read |
//! | `AssociatedBundleIdentifiers` | the text, or the text entries: the apps the job says it belongs to |
//!
//! The environment a job sets, its arguments and every other key are passed
//! over and never kept.
//!
//! [`helpers`] reads the other side: the labels an app's `Info.plist` lists
//! under `SMPrivilegedExecutables`, the helper tools it may install to run
//! as the system (Apple, "SMJobBless").
//!
//! Like the other property lists, the file is consumed as a stream of
//! events and never built into a tree, with the same budgets.

use std::io::Cursor;

use plist::stream::{Event, Reader};

use crate::{Budget, FormatError};

/// Largest job file the reader accepts, in bytes. Real ones are a few
/// kilobytes.
pub const MAX_BYTES: usize = 1 << 20;
/// Deepest nesting the reader accepts.
pub const MAX_DEPTH: u32 = crate::info_plist::MAX_DEPTH;
/// Most values the reader looks at before giving up.
pub const MAX_ITEMS: u32 = 100_000;
/// Most app ids or helper labels kept from one file.
pub const MAX_NAMES: usize = 64;
/// Longest text kept, in bytes. A longer one is not kept at all: a cut path
/// would name another file.
pub const MAX_TEXT_BYTES: usize = 4096;

/// The key of an `Info.plist` that names the helper tools an app may
/// install.
pub const PRIVILEGED_EXECUTABLES_KEY: &str = "SMPrivilegedExecutables";

/// What a job file says about the program it starts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Job {
    /// `Label`.
    pub label: Option<String>,
    /// The path of the program: `Program`, or else the first entry of
    /// `ProgramArguments`.
    pub program: Option<String>,
    /// `AssociatedBundleIdentifiers`, in file order.
    pub associated: Vec<String>,
}

/// The top-level keys the reader takes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    Label,
    Program,
    Arguments,
    Associated,
    Other,
}

impl Key {
    fn of(name: &str) -> Self {
        match name {
            "Label" => Self::Label,
            "Program" => Self::Program,
            "ProgramArguments" => Self::Arguments,
            "AssociatedBundleIdentifiers" => Self::Associated,
            _ => Self::Other,
        }
    }
}

fn kept(text: &str) -> Option<String> {
    (!text.is_empty() && text.len() <= MAX_TEXT_BYTES).then(|| text.to_owned())
}

/// The top-level dictionary of a property list, event by event: what
/// [`parse`] and [`helpers`] share.
///
/// `value` is called for every text directly under a top-level key, with
/// the key; `entry` for every text or key one level below one, with the
/// top-level key and whether it is a key of a dictionary.
fn walk(
    bytes: &[u8],
    max_bytes: usize,
    mut value: impl FnMut(&str, &str),
    mut entry: impl FnMut(&str, &str, bool) -> Result<(), FormatError>,
) -> Result<(), FormatError> {
    if bytes.len() > max_bytes {
        return Err(FormatError::OverBudget(Budget::Bytes));
    }
    let mut events = Reader::new(Cursor::new(bytes));
    match events.next() {
        Some(Ok(Event::StartDictionary(_))) => {}
        _ => return Err(FormatError::Malformed),
    }
    // The key a value at depth 1 belongs to; `None` while a key is awaited.
    let mut key: Option<String> = None;
    // For each open collection below the root, whether it is a dictionary
    // that awaits a key.
    let mut awaits_key: Vec<Option<bool>> = Vec::new();
    let mut items: u32 = 0;
    for event in events {
        let event = event.map_err(|_| FormatError::Malformed)?;
        items = items.saturating_add(1);
        if items > MAX_ITEMS {
            return Err(FormatError::OverBudget(Budget::Items));
        }
        let depth = awaits_key.len();
        match event {
            Event::StartArray(_) | Event::StartDictionary(_) => {
                if depth == 0 && key.is_none() {
                    // A collection where a key belongs.
                    return Err(FormatError::Malformed);
                }
                if let Some(Some(awaits)) = awaits_key.last_mut() {
                    *awaits = true;
                }
                let is_dictionary = matches!(event, Event::StartDictionary(_));
                awaits_key.push(is_dictionary.then_some(true));
                if u32::try_from(awaits_key.len()).unwrap_or(u32::MAX) >= MAX_DEPTH {
                    return Err(FormatError::OverBudget(Budget::Depth));
                }
            }
            Event::EndCollection => {
                if awaits_key.pop().is_none() {
                    // End of the root dictionary. Anything after it is not ours.
                    return Ok(());
                }
                if awaits_key.is_empty() {
                    key = None;
                }
            }
            Event::String(text) if depth == 0 => match key.take() {
                None => key = Some(text.into_owned()),
                Some(name) => value(&name, &text),
            },
            Event::String(text) if depth == 1 => {
                let is_key = match awaits_key.last_mut() {
                    Some(Some(awaits)) => std::mem::replace(awaits, !*awaits),
                    _ => false,
                };
                if let Some(name) = &key {
                    entry(name, &text, is_key)?;
                }
            }
            _ if depth == 0 => {
                if key.take().is_none() {
                    // A scalar that is not text where a key belongs.
                    return Err(FormatError::Malformed);
                }
            }
            _ => {
                // A scalar inside a dictionary is the value of its key.
                if let Some(Some(awaits)) = awaits_key.last_mut() {
                    *awaits = true;
                }
            }
        }
    }
    // The stream ended before the root dictionary closed.
    Err(FormatError::Malformed)
}

/// Reads a launchd job file.
///
/// A key of an unexpected type is passed over. Of a repeated key the first
/// value is kept.
///
/// # Errors
///
/// [`FormatError::OverBudget`] if the input is larger than [`MAX_BYTES`],
/// nests deeper than [`MAX_DEPTH`] or holds more than [`MAX_ITEMS`] values.
/// [`FormatError::Malformed`] if it is not a property list whose root is a
/// dictionary.
pub fn parse(bytes: &[u8]) -> Result<Job, FormatError> {
    let mut job = Job::default();
    let mut first_argument: Option<String> = None;
    let mut associated: Vec<String> = Vec::new();
    let mut single: Option<String> = None;
    let mut label: Option<String> = None;
    let mut program: Option<String> = None;
    let mut arguments_seen = false;
    walk(
        bytes,
        MAX_BYTES,
        |key, text| {
            let slot = match Key::of(key) {
                Key::Label => &mut label,
                Key::Program => &mut program,
                Key::Associated => &mut single,
                Key::Arguments | Key::Other => return,
            };
            if slot.is_none() {
                *slot = kept(text);
            }
        },
        |key, text, is_key| {
            match Key::of(key) {
                Key::Arguments if !is_key => {
                    if !arguments_seen {
                        arguments_seen = true;
                        first_argument = kept(text);
                    }
                }
                Key::Associated if !is_key && associated.len() < MAX_NAMES => {
                    associated.extend(kept(text));
                }
                _ => {}
            }
            Ok(())
        },
    )?;
    job.label = label;
    job.program = program.or(first_argument);
    job.associated = single.into_iter().chain(associated).collect();
    Ok(job)
}

/// What [`helpers`] read of an `Info.plist`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Helpers {
    /// The labels, in file order: all of them, or those read before the
    /// reader stopped.
    pub labels: Vec<String>,
    /// Why the reader stopped before the end of the list, if it did. The
    /// caller reports it as coverage: the labels are then not all of them.
    pub stopped: Option<FormatError>,
}

/// The labels an `Info.plist` lists under `SMPrivilegedExecutables`: the
/// helper tools the app may install. None when the key is absent or holds
/// no dictionary.
///
/// The byte budget is the one an `Info.plist` is read with,
/// [`crate::info_plist::MAX_BYTES`]. The reader stops with
/// [`FormatError::OverBudget`] at that budget, at [`MAX_DEPTH`], at
/// [`MAX_ITEMS`] values and after [`MAX_NAMES`] labels, and with
/// [`FormatError::Malformed`] where the input is not a property list whose
/// root is a dictionary. The labels read until then are kept.
#[must_use]
pub fn helpers(bytes: &[u8]) -> Helpers {
    let mut labels: Vec<String> = Vec::new();
    let stopped = walk(
        bytes,
        crate::info_plist::MAX_BYTES,
        |_, _| {},
        |key, text, is_key| {
            if key == PRIVILEGED_EXECUTABLES_KEY && is_key {
                if labels.len() >= MAX_NAMES {
                    return Err(FormatError::OverBudget(Budget::Items));
                }
                labels.extend(kept(text));
            }
            Ok(())
        },
    )
    .err();
    Helpers { labels, stopped }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const HEAD: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
"#;

    fn job(body: &str) -> Result<Job, FormatError> {
        parse(format!("{HEAD}<dict>{body}</dict></plist>").as_bytes())
    }

    #[test]
    fn reads_the_keys_that_name_the_program_and_nothing_else() {
        let found = job(r"
            <key>Label</key><string>com.example.agent</string>
            <key>EnvironmentVariables</key>
            <dict><key>TOKEN</key><string>not-read</string><key>Label</key><string>x</string></dict>
            <key>ProgramArguments</key>
            <array>
                <string>/Applications/Example.app/Contents/MacOS/agent</string>
                <string>--secret=not-read</string>
            </array>
            <key>RunAtLoad</key><true/>
            <key>AssociatedBundleIdentifiers</key>
            <array><string>com.example.app</string><string>com.example.other</string></array>
        ")
        .unwrap();
        assert_eq!(found.label.as_deref(), Some("com.example.agent"));
        assert_eq!(
            found.program.as_deref(),
            Some("/Applications/Example.app/Contents/MacOS/agent")
        );
        assert_eq!(found.associated, ["com.example.app", "com.example.other"]);
    }

    #[test]
    fn program_wins_over_the_first_argument_and_one_app_id_may_be_plain_text() {
        let found = job(r"
            <key>ProgramArguments</key><array><string>argv0</string></array>
            <key>Program</key><string>/usr/local/bin/tool</string>
            <key>BundleProgram</key><string>Contents/Library/LoginItems/Helper.app/Contents/MacOS/Helper</string>
            <key>AssociatedBundleIdentifiers</key><string>com.example.app</string>
            <key>Label</key><string>first</string>
            <key>Label</key><string>second</string>
        ")
        .unwrap();
        assert_eq!(found.program.as_deref(), Some("/usr/local/bin/tool"));
        assert_eq!(found.associated, ["com.example.app"]);
        assert_eq!(found.label.as_deref(), Some("first"));
    }

    #[test]
    fn odd_types_are_passed_over_and_an_empty_job_is_fine() {
        let found = job(r"
            <key>Label</key><integer>7</integer>
            <key>Program</key><array><string>not a path</string></array>
            <key>ProgramArguments</key><string>not a list</string>
            <key>ProgramArguments</key><array><dict><key>a</key><string>b</string></dict></array>
        ")
        .unwrap();
        assert_eq!(found, Job::default());
        assert_eq!(job("").unwrap(), Job::default());
        let long = "a".repeat(MAX_TEXT_BYTES + 1);
        let found = job(&format!("<key>Program</key><string>{long}</string>")).unwrap();
        assert_eq!(found.program, None);
    }

    #[test]
    fn reads_the_binary_encoding() {
        let mut dict = plist::Dictionary::new();
        dict.insert("Label".into(), plist::Value::String("com.example.agent".into()));
        dict.insert(
            "ProgramArguments".into(),
            plist::Value::Array(vec![plist::Value::String("/opt/x".into())]),
        );
        let mut out = Vec::new();
        plist::Value::Dictionary(dict).to_writer_binary(&mut out).unwrap();
        assert!(out.starts_with(b"bplist00"));
        let found = parse(&out).unwrap();
        assert_eq!(found.label.as_deref(), Some("com.example.agent"));
        assert_eq!(found.program.as_deref(), Some("/opt/x"));
    }

    #[test]
    fn lists_the_helper_tools_an_app_names() {
        let info = format!(
            "{HEAD}<dict>
            <key>CFBundleIdentifier</key><string>com.example.app</string>
            <key>SMPrivilegedExecutables</key>
            <dict>
                <key>com.example.helper</key>
                <string>identifier \"com.example.helper\" and anchor apple generic</string>
                <key>com.example.other</key>
                <string>anchor apple</string>
            </dict>
            <key>Other</key><dict><key>com.example.decoy</key><string>x</string></dict>
            </dict></plist>"
        );
        let read = helpers(info.as_bytes());
        assert_eq!(read.labels, ["com.example.helper", "com.example.other"]);
        assert_eq!(read.stopped, None);
        let none = format!(
            "{HEAD}<dict><key>SMPrivilegedExecutables</key><string>x</string></dict></plist>"
        );
        assert_eq!(helpers(none.as_bytes()), Helpers { labels: vec![], stopped: None });
    }

    #[test]
    fn rejects_what_is_not_a_job_and_stops_at_its_budgets() {
        assert_eq!(parse(b""), Err(FormatError::Malformed));
        assert_eq!(parse(b"\x00\x01 not a property list"), Err(FormatError::Malformed));
        assert_eq!(
            parse(format!("{HEAD}<array><string>x</string></array></plist>").as_bytes()),
            Err(FormatError::Malformed)
        );
        // A key without a value names nothing.
        assert_eq!(job("<key>Label</key>"), Ok(Job::default()));
        assert_eq!(job("<integer>7</integer><string>x</string>"), Err(FormatError::Malformed));
        assert_eq!(parse(&vec![b' '; MAX_BYTES + 1]), Err(FormatError::OverBudget(Budget::Bytes)));
        let deep = format!("<key>a</key>{}{}", "<array>".repeat(70), "</array>".repeat(70));
        assert_eq!(job(&deep), Err(FormatError::OverBudget(Budget::Depth)));
        let many: String =
            (0..=MAX_NAMES).map(|n| format!("<key>l{n}</key><string>r</string>")).collect();
        let info = format!(
            "{HEAD}<dict><key>SMPrivilegedExecutables</key><dict>{many}</dict></dict></plist>"
        );
        let read = helpers(info.as_bytes());
        let first: Vec<String> = (0..MAX_NAMES).map(|n| format!("l{n}")).collect();
        assert_eq!(read.labels, first);
        assert_eq!(read.stopped, Some(FormatError::OverBudget(Budget::Items)));
    }

    #[test]
    fn a_helper_tool_named_past_the_budget_of_a_job_file_is_still_read() {
        let padding = "a".repeat(MAX_BYTES);
        let info = format!(
            "{HEAD}<dict><key>Padding</key><string>{padding}</string>\
             <key>SMPrivilegedExecutables</key>\
             <dict><key>com.example.helper</key><string>anchor apple</string></dict>\
             </dict></plist>"
        );
        assert!(info.len() > MAX_BYTES);
        let read = helpers(info.as_bytes());
        assert_eq!(read.labels, ["com.example.helper"]);
        assert_eq!(read.stopped, None);
        let cut = helpers(info.as_bytes().get(..MAX_BYTES / 2).unwrap());
        assert_eq!(cut, Helpers { labels: vec![], stopped: Some(FormatError::Malformed) });
        let oversized = vec![b' '; crate::info_plist::MAX_BYTES + 1];
        assert_eq!(helpers(&oversized).stopped, Some(FormatError::OverBudget(Budget::Bytes)));
    }

    proptest! {
        #[test]
        fn never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
            let _ = parse(&bytes);
            let _ = helpers(&bytes);
        }

        #[test]
        fn never_panics_on_damaged_files(cut in 0usize..400, flip in 0usize..400, bit in 0u8..8) {
            let whole = format!(
                "{HEAD}<dict><key>Label</key><string>l</string><key>ProgramArguments</key>\
                 <array><string>/a/b</string></array><key>SMPrivilegedExecutables</key>\
                 <dict><key>h</key><string>r</string></dict></dict></plist>"
            );
            let mut bytes = whole.into_bytes();
            bytes.truncate(cut.min(bytes.len()));
            if let Some(byte) = bytes.get_mut(flip) {
                *byte ^= 1 << bit;
            }
            let _ = parse(&bytes);
            let _ = helpers(&bytes);
        }
    }
}
