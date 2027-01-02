//! The command line.

use std::ffi::OsString;
use std::path::PathBuf;

use lexopt::prelude::*;

/// Shown by `--help`. Its first paragraph, the command lines, is shown after
/// a usage error: see [`synopsis`].
pub(crate) const USAGE: &str = "\
usage:
  exposure scan [PATH...] [--html FILE] [--json FILE] [--no-open] [--threads N] [--no-cache]
                [--installed-items] [--app-cache [--show-titles]]
                [--no-table | --table-only] [--fail-on CONDITION]...
  exposure report FILE [--html FILE] [--json FILE] [--fail-on CONDITION]...
  exposure diff OLD NEW [--json FILE] [--fail-on CONDITION]...
  exposure rules show
  exposure rules verify PACK --sig SIGNATURE
  exposure --help | --version

Start with `exposure scan`. It reads the apps installed on this Mac and the
browser extensions in your profiles, prints what it found as a table, app by
app, writes the full report to a private folder, prints what needs your
attention first and opens the report in your browser.

commands:
  scan     Read the apps at each PATH (a macOS .app bundle, an Android .apk
           or .aab file, or a folder that holds any of them) and report
           which SDKs they ship. A PATH may also be a browser extension (a Firefox .xpi
           file, or a Chromium <id>/<version> folder) or a folder of them:
           the report says what each asks the browser for and which SDKs
           its scripts hold. Without a PATH, on macOS: the apps installed
           in /Applications and in your own Applications folder, but not
           Apple's own apps in
           /System/Applications, and the extensions installed in your
           profiles of the Chromium-family browsers and Firefox. Of an
           extension its manifest, the message catalogue its name refers to
           and its scripts are read, never your history, cookies or pages.
           A PATH replaces those folders: when any PATH is given,
           only what the PATHs name is scanned. An app, an extension or a
           browser that cannot be read is reported as such and does not stop
           the scan. Nothing scanned is changed or executed, and nothing is
           sent anywhere.
           The findings are printed as a table: under each app the companies
           whose code or servers were found in it, and under each company
           what was found, with its category, its grade and its confidence.
           Then come the hosts of the app's own that a name under another
           domain answers for, with that name and who is behind it; the code
           that can inspect the device; what names no company; how many
           permissions the app asks for; and, after the apps, what the scan
           did not read and where the report is. The table fits 80 columns.
           It is coloured when standard output is a terminal, unless
           NO_COLOR is set or TERM is dumb, and is plain text otherwise. It
           lists the 5 apps and browser extensions with the most to look at
           and at most 6 findings of each (30 of an only one), and says how
           many more the report has; when it lists several, the code that
           can inspect the device and what names no company take one line
           each. It is left out when a report goes to standard output, to a
           device or to a pipe.
           Without a PATH the scan also reads what the apps it found set up
           outside their bundles to be started without being opened: the job
           files in ~/Library/LaunchAgents, /Library/LaunchAgents and
           /Library/LaunchDaemons, the helper tools in
           /Library/PrivilegedHelperTools, and the Native Messaging
           manifests in the folders of browsers. Of each file only the keys
           that name a program, an app or an extension are read, and a file
           that names no scanned app is passed over. With a PATH this is
           read only with --installed-items.
           With neither --html nor --json, the report for reading is written
           to report.html in a folder only you can read: ~/Library/
           Application Support/exposure on macOS, and ~/.local/share/exposure
           (or under XDG_DATA_HOME) elsewhere. Its path and what needs your
           attention first, the entries of its checklist \"What you can do\"
           of high and medium priority, are printed, and when the scan runs
           in a terminal the report is opened in your browser.
           Each scan replaces the report of the one before.
           An app that has not changed since an earlier scan is not read
           again: what was found in it is kept in a private cache, in
           ~/Library/Caches/exposure on macOS and in ~/.cache/exposure (or
           under XDG_CACHE_HOME) elsewhere. The report is the same with the
           cache and without it, and the folder can be deleted at any time.
           A scan run as root does not use it.
  report   Derive the report again from the evidence saved in FILE, a JSON
           report of an earlier scan.
  diff     Compare two JSON reports, OLD and NEW, such as the scans of two
           builds of one app: which findings NEW adds, which it no longer
           has, and which changed grade, app by app. An app is followed
           across builds by its platform and app id. The comparison is
           printed; --json FILE writes it for programs as well.
  rules    Show the built-in rule pack, or verify a signed pack file.

options:
  --html FILE   Write the report for reading to FILE: one HTML file that
                runs no script and loads nothing, grouped by company, with
                the evidence behind every finding and a checklist of what
                you can do about it, which the scanner does not do for you.
  --json FILE   Write the JSON report to FILE: the findings and every
                evidence record, for programs and for `exposure report`.
                A FILE of - is standard output. For `report`, with neither
                option the JSON report goes to standard output.
                A report lists the apps a person uses, so a report file is
                created readable by its owner only.
  --no-open     Do not open the report in the browser.
  --no-table    Do not print the findings table.
  --table-only  Print the findings table and nothing else: the whole of it,
                every app and every finding, with no progress lines and no
                checklist. The report is not opened, and with neither --html
                nor --json none is written.
  --threads N   Worker threads for scan. Default: one per core. The report
                does not depend on it.
  --no-cache    Read every app again, and neither use nor keep the cache.
  --installed-items
                With a PATH: also read what the apps at the PATHs set up
                outside their bundles to be started without being opened,
                as a scan without a PATH does.
  --app-cache   Also read the HTTP cache each scanned app keeps in your home
                folder, as Electron apps do: the Cache_Data folders under
                ~/Library/Application Support/<the app's name or id>, and
                under ~/Library/Containers for a sandboxed app. A folder
                that two scanned apps declare the name of is read for
                neither. It shows which hosts the app has contacted on this
                Mac, and finds a host under the app's own domain that
                another company answers for. Of each cached answer the
                scan reads the host, the shape of the path, the names of
                the query parameters and whether each was filled, the day
                of the request, the DNS aliases and the names on the
                certificate. It never reads a page, a cookie or a header,
                and keeps no value of a parameter: it looks at one only to
                see whether it is empty. For a service whose request the
                rules explain, the report counts which kinds of data the
                requests in the cache carried, such as an account ID or a
                page title. A cache keeps only some requests, so none found
                does not prove that none was sent. A host is
                kept in the report only if a rule names it or it is under a
                domain of the app's own: the one its app id spells, and
                those its code signature names. The others are counted, and
                the report says how many, not which.
                Off unless given, since a cache says what you did with the
                app, which an app's files do not.
  --show-titles With --app-cache: also print the page titles that requests in
                the cache carried, on your screen and nowhere else. It shows
                a title and no other value. A title can be private: check
                what is shown before you share a screenshot. The titles are
                in no report and no file, and the option is refused when
                standard output is not a terminal or a report goes there.
  --fail-on CONDITION
                Exit with status 3 when a finding meets CONDITION, after the
                reports are written. For `diff`, only the findings that
                newly meet it are checked: those NEW adds, and those that
                meet it in NEW but did not in OLD, and each one is named.
                CONDITION is one of:
                  headline      a finding that counts in the headline
                  category:ID   a finding in the category ID, such as
                                category:analytics or category:camera
                  company:ID    a finding that names the company ID, such
                                as company:google
                `exposure rules show` lists the categories and companies.
                The option can be given more than once; any match fails.

exit status:
  0  done, and no --fail-on CONDITION was met
  1  an error, such as a file that cannot be read or written
  2  a command line that is not understood
  3  done, and a --fail-on CONDITION was met
";

/// What `exposure` prints when it is run with nothing after its name, as a
/// person does who has just installed it: what it is, the one command to
/// run, and what that command reads and writes. A scan is not started for
/// them: what is read is said first, and reading it is theirs to ask for.
pub(crate) const WELCOME: &str = if cfg!(target_os = "macos") {
    concat!(
        "exposure ",
        env!("CARGO_PKG_VERSION"),
        ": see whose code is inside your apps.

To check the apps on this Mac, run:

  exposure scan

It reads the apps in /Applications and in your own Applications folder, the
manifests and scripts of the extensions in your browsers, and what those apps
set up to be started without being opened. It prints what it found, writes
the full report and a cache of its results to folders only you can read, and
opens the report in your browser. It sends nothing anywhere, and it neither
changes nor runs what it reads.

To check one app, an Android package or a browser extension instead:

  exposure scan /Applications/Example.app

Every command and option: exposure --help
"
    )
} else {
    concat!(
        "exposure ",
        env!("CARGO_PKG_VERSION"),
        ": see whose code is inside your apps.

To check an app, name it:

  exposure scan PATH

PATH is an Android package (.apk or .aab), a macOS app bundle, a browser
extension (a Firefox .xpi file, or a Chromium <id>/<version> folder) or a
folder that holds any of them. Installed apps are found without a PATH on
macOS only. It reads what the PATH names and nothing else, prints what it
found, and writes the full report and a cache of its results to folders only
you can read. It sends nothing anywhere, and it neither changes nor runs
what it reads.

Every command and option: exposure --help
"
    )
};

/// The command lines of [`USAGE`], without the pages that explain them:
/// what a usage error is followed by, so that the error stays on the screen.
pub(crate) fn synopsis() -> &'static str {
    USAGE.split("\n\n").next().unwrap_or(USAGE)
}

/// What the user asked for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    /// Nothing at all: `exposure` and no more.
    Welcome,
    Help,
    Version,
    Scan(Scan),
    Report(Report),
    Diff(Diff),
    RulesShow,
    RulesVerify(RulesVerify),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Scan {
    /// What to scan. Empty means the apps installed on this machine.
    pub(crate) paths: Vec<PathBuf>,
    pub(crate) html: Option<PathBuf>,
    pub(crate) json: Option<PathBuf>,
    pub(crate) threads: usize,
    pub(crate) cache: Cache,
    /// Whether the report may be opened in the browser. It is only when
    /// it goes to the default place and the scan runs in a terminal.
    pub(crate) open: bool,
    /// What the scan prints of its findings.
    pub(crate) table: Table,
    /// Whether a scan of given paths also reads what the apps set up
    /// outside their bundles (`--installed-items`). A scan without a path
    /// always does.
    pub(crate) installed_items: bool,
    /// Whether the scan reads the HTTP cache each app keeps in the home
    /// folder (`--app-cache`).
    pub(crate) app_cache: bool,
    /// Whether the scan prints the page titles that requests in those caches
    /// carried (`--show-titles`): to a terminal, and nowhere else.
    pub(crate) show_titles: bool,
    /// When the scan exits with [`EXIT_MATCHED`](crate::EXIT_MATCHED).
    pub(crate) fail_on: Vec<FailOn>,
}

/// A condition of `--fail-on`: findings that, when a report has one, make
/// the command exit with a status of its own, so that a script or a CI job
/// can stop a release on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FailOn {
    /// A finding that counts in the headline.
    Headline,
    /// A finding in this category, by id.
    Category(String),
    /// A finding that names this company, by id.
    Company(String),
}

impl FailOn {
    /// Reads `headline`, `category:ID` or `company:ID`.
    fn parse(text: &str) -> Result<Self, String> {
        let refused =
            || format!("--fail-on takes `headline`, `category:ID` or `company:ID`, not `{text}`");
        if text == "headline" {
            return Ok(Self::Headline);
        }
        let (kind, id) = text.split_once(':').ok_or_else(refused)?;
        if id.is_empty() || id.contains(char::is_whitespace) {
            return Err(refused());
        }
        match kind {
            "category" => Ok(Self::Category(id.to_owned())),
            "company" => Ok(Self::Company(id.to_owned())),
            _ => Err(refused()),
        }
    }
}

impl std::fmt::Display for FailOn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Headline => f.write_str("headline"),
            Self::Category(id) => write!(f, "category:{id}"),
            Self::Company(id) => write!(f, "company:{id}"),
        }
    }
}

/// What a scan prints of its findings.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Table {
    /// The findings table, cut to what a person takes in at once, before
    /// the rest of what a scan prints.
    #[default]
    Shown,
    /// The whole table and nothing else (`--table-only`).
    Only,
    /// No table (`--no-table`).
    Off,
}

/// Where a scan keeps the results it can use again.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) enum Cache {
    /// In the user's cache folder.
    #[default]
    Default,
    /// Nowhere (`--no-cache`): every app is read and nothing is kept.
    Off,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) file: PathBuf,
    pub(crate) html: Option<PathBuf>,
    pub(crate) json: Option<PathBuf>,
    pub(crate) fail_on: Vec<FailOn>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Diff {
    pub(crate) old: PathBuf,
    pub(crate) new: PathBuf,
    pub(crate) json: Option<PathBuf>,
    pub(crate) fail_on: Vec<FailOn>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RulesVerify {
    pub(crate) pack: PathBuf,
    pub(crate) signature: PathBuf,
}

/// Parses a command line. The error is a message for the user.
pub(crate) fn parse(mut parser: lexopt::Parser) -> Result<Command, String> {
    let mut words: Vec<OsString> = Vec::new();
    let mut html: Option<PathBuf> = None;
    let mut json: Option<PathBuf> = None;
    let mut threads: Option<usize> = None;
    let mut signature: Option<PathBuf> = None;
    let mut no_cache = false;
    let mut no_open = false;
    let mut no_table = false;
    let mut table_only = false;
    let mut installed_items = false;
    let mut app_cache = false;
    let mut show_titles = false;
    let mut fail_on: Vec<FailOn> = Vec::new();
    // Whether anything follows the program's name.
    let mut bare = true;

    while let Some(arg) = parser.next().map_err(|error| error.to_string())? {
        bare = false;
        match arg {
            Short('h') | Long("help") => return Ok(Command::Help),
            Short('V') | Long("version") => return Ok(Command::Version),
            Long("html") => html = Some(value(&mut parser, "--html")?.into()),
            Long("json") => json = Some(value(&mut parser, "--json")?.into()),
            Long("sig") => signature = Some(value(&mut parser, "--sig")?.into()),
            Long("no-cache") => no_cache = true,
            Long("no-open") => no_open = true,
            Long("no-table") => no_table = true,
            Long("table-only") => table_only = true,
            Long("installed-items") => installed_items = true,
            Long("app-cache") => app_cache = true,
            Long("show-titles") => show_titles = true,
            Long("fail-on") => {
                let text = value(&mut parser, "--fail-on")?;
                let text = text.to_str().ok_or("--fail-on takes text")?;
                let condition = FailOn::parse(text)?;
                if !fail_on.contains(&condition) {
                    fail_on.push(condition);
                }
            }
            Long("threads") => {
                let text = value(&mut parser, "--threads")?;
                let count = text.to_str().and_then(|text| text.parse::<usize>().ok());
                match count {
                    Some(count) if (1..=1024).contains(&count) => threads = Some(count),
                    _ => return Err(String::from("--threads takes a whole number from 1 to 1024")),
                }
            }
            Value(word) => words.push(word),
            other => return Err(other.unexpected().to_string()),
        }
    }

    if html.as_deref() == Some(std::path::Path::new("-"))
        && json.as_deref() == Some(std::path::Path::new("-"))
    {
        return Err(String::from("--html and --json cannot both go to standard output"));
    }

    if bare {
        return Ok(Command::Welcome);
    }
    let mut words = words.into_iter();
    let command = words.next().ok_or("no command given: did you mean `exposure scan`?")?;
    let rest: Vec<PathBuf> = words.map(PathBuf::from).collect();
    let reject = |option: &str, present: bool, command: &str| {
        if present { Err(format!("{option} does not apply to `{command}`")) } else { Ok(()) }
    };

    match command.to_str() {
        Some("scan") => {
            reject("--sig", signature.is_some(), "scan")?;
            let cache = if no_cache { Cache::Off } else { Cache::Default };
            let to_stdout =
                |file: &Option<PathBuf>| file.as_deref() == Some(std::path::Path::new("-"));
            let table = match (no_table, table_only) {
                (true, true) => {
                    return Err(String::from("--no-table and --table-only cannot both be given"));
                }
                (false, true) if to_stdout(&html) || to_stdout(&json) => {
                    return Err(String::from(
                        "--table-only cannot be given when a report goes to standard output",
                    ));
                }
                (false, true) => Table::Only,
                (true, false) => Table::Off,
                (false, false) => Table::Shown,
            };
            if show_titles {
                if !app_cache {
                    return Err(String::from("--show-titles needs --app-cache"));
                }
                if table_only {
                    return Err(String::from(
                        "--show-titles and --table-only cannot both be given",
                    ));
                }
                if to_stdout(&html) || to_stdout(&json) {
                    return Err(String::from(
                        "--show-titles cannot be given when a report goes to standard output",
                    ));
                }
            }
            Ok(Command::Scan(Scan {
                paths: rest,
                html,
                json,
                threads: threads.unwrap_or(0),
                cache,
                open: !no_open,
                table,
                installed_items,
                app_cache,
                show_titles,
                fail_on,
            }))
        }
        Some("report") => {
            reject("--sig", signature.is_some(), "report")?;
            reject("--threads", threads.is_some(), "report")?;
            reject("--no-cache", no_cache, "report")?;
            reject("--no-open", no_open, "report")?;
            reject("--no-table", no_table, "report")?;
            reject("--table-only", table_only, "report")?;
            reject("--installed-items", installed_items, "report")?;
            reject("--app-cache", app_cache, "report")?;
            reject("--show-titles", show_titles, "report")?;
            match <[PathBuf; 1]>::try_from(rest) {
                Ok([file]) => Ok(Command::Report(Report { file, html, json, fail_on })),
                Err(_) => Err(String::from("report takes exactly one FILE")),
            }
        }
        Some("diff") => {
            reject("--sig", signature.is_some(), "diff")?;
            reject("--html", html.is_some(), "diff")?;
            reject("--threads", threads.is_some(), "diff")?;
            reject("--no-cache", no_cache, "diff")?;
            reject("--no-open", no_open, "diff")?;
            reject("--no-table", no_table, "diff")?;
            reject("--table-only", table_only, "diff")?;
            reject("--installed-items", installed_items, "diff")?;
            reject("--app-cache", app_cache, "diff")?;
            reject("--show-titles", show_titles, "diff")?;
            match <[PathBuf; 2]>::try_from(rest) {
                Ok([old, new]) => Ok(Command::Diff(Diff { old, new, json, fail_on })),
                Err(_) => Err(String::from("diff takes exactly two FILEs, OLD and NEW")),
            }
        }
        Some("rules") => {
            reject("--fail-on", !fail_on.is_empty(), "rules")?;
            reject("--html", html.is_some(), "rules")?;
            reject("--json", json.is_some(), "rules")?;
            reject("--threads", threads.is_some(), "rules")?;
            reject("--no-cache", no_cache, "rules")?;
            reject("--no-open", no_open, "rules")?;
            reject("--no-table", no_table, "rules")?;
            reject("--table-only", table_only, "rules")?;
            reject("--installed-items", installed_items, "rules")?;
            reject("--app-cache", app_cache, "rules")?;
            reject("--show-titles", show_titles, "rules")?;
            let mut rest = rest.into_iter();
            let action = rest.next();
            let pack = rest.next();
            if rest.next().is_some() {
                return Err(String::from("too many arguments for `rules`"));
            }
            match (action.as_deref().and_then(|action| action.to_str()), pack, signature) {
                (Some("show"), None, None) => Ok(Command::RulesShow),
                (Some("verify"), Some(pack), Some(signature)) => {
                    Ok(Command::RulesVerify(RulesVerify { pack, signature }))
                }
                (Some("verify"), _, _) => {
                    Err(String::from("rules verify takes PACK and --sig SIGNATURE"))
                }
                _ => Err(String::from("rules takes `show` or `verify`")),
            }
        }
        _ => Err(format!("unknown command `{}`", command.to_string_lossy())),
    }
}

fn value(parser: &mut lexopt::Parser, option: &str) -> Result<OsString, String> {
    parser.value().map_err(|_| format!("{option} needs a value"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_words(words: &[&str]) -> Result<Command, String> {
        parse(lexopt::Parser::from_args(words.iter().copied()))
    }

    /// The table is printed unless it is turned off, and can be all that
    /// is printed: but not both, and not beside a report on standard output.
    #[test]
    fn the_table_is_shown_left_out_or_printed_alone() {
        let table = |words: &[&str]| match parse_words(words) {
            Ok(Command::Scan(scan)) => Ok(scan.table),
            Ok(other) => panic!("{other:?}"),
            Err(error) => Err(error),
        };
        assert_eq!(table(&["scan"]), Ok(Table::Shown));
        assert_eq!(table(&["scan", "--no-table"]), Ok(Table::Off));
        assert_eq!(table(&["scan", "--table-only", "--json", "out.json"]), Ok(Table::Only));
        assert_eq!(table(&["scan", "--json", "-"]), Ok(Table::Shown));
        assert_eq!(
            table(&["scan", "--no-table", "--table-only"]),
            Err(String::from("--no-table and --table-only cannot both be given"))
        );
        for report in ["--json", "--html"] {
            assert_eq!(
                table(&["scan", "--table-only", report, "-"]),
                Err(String::from(
                    "--table-only cannot be given when a report goes to standard output"
                ))
            );
        }
        for words in [
            &["report", "a.json", "--no-table"][..],
            &["report", "a.json", "--table-only"],
            &["diff", "a", "b", "--no-table"],
            &["diff", "a", "b", "--table-only"],
            &["rules", "show", "--no-table"],
            &["rules", "show", "--table-only"],
        ] {
            let error = parse_words(words).unwrap_err();
            assert!(error.contains("does not apply to"), "{words:?}: {error}");
        }
    }

    #[test]
    fn scan_takes_paths_and_options_in_any_order() {
        let expected = Command::Scan(Scan {
            paths: vec!["/Applications".into(), "My App.app".into()],
            html: None,
            json: Some("out.json".into()),
            threads: 4,
            cache: Cache::Default,
            open: true,
            table: Table::Shown,
            installed_items: false,
            app_cache: false,
            show_titles: false,
            fail_on: vec![],
        });
        assert_eq!(
            parse_words(&[
                "scan",
                "/Applications",
                "My App.app",
                "--json",
                "out.json",
                "--threads",
                "4"
            ]),
            Ok(expected)
        );
        assert_eq!(
            parse_words(&["--threads=4", "scan", "--json=out.json", "/Applications", "My App.app"]),
            parse_words(&[
                "scan",
                "/Applications",
                "My App.app",
                "--json",
                "out.json",
                "--threads",
                "4"
            ])
        );
        assert_eq!(
            parse_words(&["scan", "x.app"]),
            Ok(Command::Scan(Scan {
                paths: vec!["x.app".into()],
                html: None,
                json: None,
                threads: 0,
                cache: Cache::Default,
                open: true,
                table: Table::Shown,
                installed_items: false,
                app_cache: false,
                show_titles: false,
                fail_on: vec![]
            }))
        );
    }

    #[test]
    fn a_report_for_reading_can_be_asked_for_with_or_without_the_json_one() {
        assert_eq!(
            parse_words(&["scan", "x.app", "--html", "report.html"]),
            Ok(Command::Scan(Scan {
                paths: vec!["x.app".into()],
                html: Some("report.html".into()),
                json: None,
                threads: 0,
                cache: Cache::Default,
                open: true,
                table: Table::Shown,
                installed_items: false,
                app_cache: false,
                show_titles: false,
                fail_on: vec![]
            }))
        );
        assert_eq!(
            parse_words(&["report", "--json=again.json", "saved.json", "--html=report.html"]),
            Ok(Command::Report(Report {
                file: "saved.json".into(),
                html: Some("report.html".into()),
                json: Some("again.json".into()),
                fail_on: vec![]
            }))
        );
    }

    /// The cache is on unless it is turned off, and always sits in the
    /// user's cache folder: no option puts it anywhere else.
    #[test]
    fn scan_takes_the_cache_options() {
        let cache = |words: &[&str]| match parse_words(words) {
            Ok(Command::Scan(scan)) => scan.cache,
            other => panic!("{words:?} gave {other:?}"),
        };
        assert_eq!(cache(&["scan", "x.app"]), Cache::Default);
        assert_eq!(cache(&["scan", "--no-cache", "x.app"]), Cache::Off);
        assert_eq!(cache(&["--no-cache", "scan"]), Cache::Off);
        let open = |words: &[&str]| match parse_words(words) {
            Ok(Command::Scan(scan)) => scan.open,
            other => panic!("{words:?} gave {other:?}"),
        };
        assert!(open(&["scan"]));
        assert!(!open(&["scan", "--no-open"]));
        let outside = |words: &[&str]| match parse_words(words) {
            Ok(Command::Scan(scan)) => (scan.installed_items, scan.app_cache),
            other => panic!("{words:?} gave {other:?}"),
        };
        // Nothing outside the artifacts is read unless it is asked for.
        assert_eq!(outside(&["scan", "x.app"]), (false, false));
        assert_eq!(outside(&["scan", "x.app", "--installed-items"]), (true, false));
        assert_eq!(outside(&["--app-cache", "scan"]), (false, true));
        for words in [&["scan", "x.app", "--cache-dir", "kept"][..], &["--cache-dir=kept", "scan"]]
        {
            assert!(parse_words(words).is_err(), "{words:?} should be refused");
        }
    }

    /// Titles are shown only to someone who asked for the cache to be read,
    /// and never where a report goes too.
    #[test]
    fn titles_are_shown_only_with_the_cache_and_never_beside_a_report_on_standard_output() {
        let titles = |words: &[&str]| match parse_words(words) {
            Ok(Command::Scan(scan)) => scan.show_titles,
            other => panic!("{words:?} gave {other:?}"),
        };
        assert!(!titles(&["scan", "--app-cache"]));
        assert!(titles(&["scan", "--show-titles", "--app-cache", "--json", "x.json"]));
        for words in [
            &["scan", "--show-titles"][..],
            &["scan", "--app-cache", "--show-titles", "--table-only"],
            &["scan", "--app-cache", "--show-titles", "--json", "-"],
            &["scan", "--app-cache", "--show-titles", "--html=-"],
            &["report", "saved.json", "--show-titles"],
            &["diff", "old.json", "new.json", "--show-titles"],
            &["rules", "show", "--show-titles"],
        ] {
            let message = parse_words(words).unwrap_err();
            assert!(message.contains("--show-titles"), "{words:?} gave {message}");
        }
    }

    #[test]
    fn scan_without_a_path_is_a_scan_of_the_installed_apps() {
        assert_eq!(
            parse_words(&["scan"]),
            Ok(Command::Scan(Scan {
                paths: vec![],
                html: None,
                json: None,
                threads: 0,
                cache: Cache::Default,
                open: true,
                table: Table::Shown,
                installed_items: false,
                app_cache: false,
                show_titles: false,
                fail_on: vec![]
            }))
        );
        assert_eq!(
            parse_words(&["scan", "--threads", "2", "--json", "out.json"]),
            Ok(Command::Scan(Scan {
                paths: vec![],
                html: None,
                json: Some("out.json".into()),
                threads: 2,
                cache: Cache::Default,
                open: true,
                table: Table::Shown,
                installed_items: false,
                app_cache: false,
                show_titles: false,
                fail_on: vec![]
            }))
        );
    }

    #[test]
    fn a_path_that_looks_like_an_option_can_follow_a_double_dash() {
        assert_eq!(
            parse_words(&["scan", "--", "--odd.app"]),
            Ok(Command::Scan(Scan {
                paths: vec!["--odd.app".into()],
                html: None,
                json: None,
                threads: 0,
                cache: Cache::Default,
                open: true,
                table: Table::Shown,
                installed_items: false,
                app_cache: false,
                show_titles: false,
                fail_on: vec![]
            }))
        );
    }

    #[test]
    fn the_other_commands_parse() {
        assert_eq!(
            parse_words(&["report", "saved.json"]),
            Ok(Command::Report(Report {
                file: "saved.json".into(),
                html: None,
                json: None,
                fail_on: vec![]
            }))
        );
        assert_eq!(parse_words(&["rules", "show"]), Ok(Command::RulesShow));
        assert_eq!(
            parse_words(&["rules", "verify", "p.json", "--sig", "p.json.minisig"]),
            Ok(Command::RulesVerify(RulesVerify {
                pack: "p.json".into(),
                signature: "p.json.minisig".into()
            }))
        );
        assert_eq!(parse_words(&["--help"]), Ok(Command::Help));
        assert_eq!(parse_words(&["scan", "-h"]), Ok(Command::Help));
        assert_eq!(parse_words(&["-V"]), Ok(Command::Version));
    }

    #[test]
    fn fail_on_takes_conditions_once_each_and_diff_takes_two_reports() {
        let fail_on = |words: &[&str]| match parse_words(words) {
            Ok(Command::Scan(scan)) => scan.fail_on,
            Ok(Command::Report(report)) => report.fail_on,
            Ok(Command::Diff(diff)) => diff.fail_on,
            other => panic!("{words:?} gave {other:?}"),
        };
        assert_eq!(fail_on(&["scan"]), vec![]);
        assert_eq!(
            fail_on(&[
                "scan",
                "--fail-on",
                "headline",
                "--fail-on=company:google",
                "--fail-on",
                "category:analytics",
                "--fail-on",
                "headline",
            ]),
            vec![
                FailOn::Headline,
                FailOn::Company("google".into()),
                FailOn::Category("analytics".into())
            ]
        );
        assert_eq!(
            fail_on(&["report", "saved.json", "--fail-on", "company:x:y"]),
            vec![FailOn::Company("x:y".into())]
        );
        assert_eq!(
            parse_words(&["diff", "old.json", "new.json", "--json", "-", "--fail-on", "headline"]),
            Ok(Command::Diff(Diff {
                old: "old.json".into(),
                new: "new.json".into(),
                json: Some("-".into()),
                fail_on: vec![FailOn::Headline],
            }))
        );
        for condition in ["headline", "category:analytics", "company:google"] {
            assert_eq!(FailOn::parse(condition).unwrap().to_string(), condition);
        }
    }

    /// `exposure` alone is a person's first run, not a mistake. Options
    /// with no command are still one: a script's command line lost a word.
    #[test]
    fn nothing_after_the_name_is_a_welcome_and_options_alone_are_a_mistake() {
        assert_eq!(parse_words(&[]), Ok(Command::Welcome));
        for words in [&["--no-open"][..], &["--json", "out.json"]] {
            assert_eq!(
                parse_words(words),
                Err(String::from("no command given: did you mean `exposure scan`?")),
                "{words:?}"
            );
        }
    }

    /// The welcome names the one command to run and says what it reads, and
    /// fits a terminal of 80 columns and 24 lines with the prompt.
    #[test]
    fn the_welcome_is_short_and_says_what_a_scan_reads() {
        assert!(WELCOME.starts_with(concat!("exposure ", env!("CARGO_PKG_VERSION"), ": ")));
        assert!(WELCOME.contains("\n  exposure scan"), "{WELCOME}");
        assert!(WELCOME.contains("It sends nothing anywhere"), "{WELCOME}");
        assert!(WELCOME.contains("exposure --help"), "{WELCOME}");
        assert!(WELCOME.ends_with('\n'));
        assert!(WELCOME.lines().count() <= 22, "{} lines", WELCOME.lines().count());
        for line in WELCOME.lines() {
            assert!(line.len() <= 79, "{line}");
        }
        if cfg!(target_os = "macos") {
            assert!(WELCOME.contains("/Applications"), "{WELCOME}");
        } else {
            assert!(WELCOME.contains("exposure scan PATH"), "{WELCOME}");
        }
    }

    /// A usage error is followed by the command lines alone.
    #[test]
    fn the_synopsis_is_the_command_lines_of_the_usage() {
        let synopsis = synopsis();
        assert!(synopsis.starts_with("usage:\n  exposure scan "), "{synopsis}");
        assert!(synopsis.ends_with("exposure --help | --version"), "{synopsis}");
        for command in ["scan", "report", "diff", "rules show", "rules verify"] {
            assert!(synopsis.contains(&format!("\n  exposure {command}")), "{command}");
        }
        assert!(synopsis.lines().count() <= 12, "{synopsis}");
        assert!(USAGE.starts_with(synopsis));
    }

    #[test]
    fn mistakes_are_usage_errors() {
        for words in [
            &["--no-cache"][..],
            &["scan", "x.app", "--threads", "0"],
            &["scan", "x.app", "--threads", "many"],
            &["scan", "x.app", "--threads"],
            &["scan", "x.app", "--cache"],
            &["report", "a.json", "--no-cache"],
            &["rules", "show", "--no-cache"],
            &["report", "a.json", "--app-cache"],
            &["diff", "a.json", "b.json", "--installed-items"],
            &["rules", "show", "--app-cache"],
            &["report", "a.json", "--no-open"],
            &["rules", "show", "--no-open"],
            &["scan", "--html", "-", "--json", "-"],
            &["scan", "x.app", "--sig", "s"],
            &["scan", "x.app", "--html"],
            &["report"],
            &["report", "a.json", "b.json"],
            &["report", "a.json", "--threads", "2"],
            &["rules"],
            &["rules", "install", "p.json"],
            &["rules", "verify", "p.json"],
            &["rules", "show", "extra"],
            &["rules", "show", "--json", "x"],
            &["rules", "show", "--html", "x"],
            &["update"],
            &["diff", "a"],
            &["diff", "a", "b", "c"],
            &["diff", "a", "b", "--html", "x.html"],
            &["diff", "a", "b", "--no-open"],
            &["scan", "--fail-on"],
            &["scan", "--fail-on", "everything"],
            &["scan", "--fail-on", "company:"],
            &["scan", "--fail-on", "vendor:google"],
            &["scan", "--fail-on", "category:a b"],
            &["rules", "show", "--fail-on", "headline"],
        ] {
            assert!(parse_words(words).is_err(), "{words:?} should be refused");
        }
    }
}
