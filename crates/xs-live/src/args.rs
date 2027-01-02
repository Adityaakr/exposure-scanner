//! The command line.

use std::ffi::OsString;
use std::path::PathBuf;

use lexopt::prelude::*;

/// Shown by `--help`.
pub(crate) const USAGE: &str = "\
usage:
  exposure-live run [--json FILE] [--label TEXT] [--profile DIR] [--mitmdump FILE]
                    APP [-- ARG...]
  exposure-live compare FIRST SECOND
  exposure-live --help | --version

Unlike `exposure`, which only reads files, this starts an app and records
where it sends data. It makes a small project with fake secrets, starts the
one app you name with a proxy of its own, and reports which of the fake
secrets were seen leaving, to which hosts, and how much was sent. Record
only an app and an account of your own.

It needs mitmproxy, which it does not install: `brew install mitmproxy`.

commands:
  run      Start APP (a macOS .app bundle or a program) in a fresh profile.
           Open the project it names, paste the text it prints, use the app,
           then quit it or press Ctrl-C here. In an ARG, {project} stands
           for the project's folder and {prompt} for the text to paste.
  compare  Show two saved runs side by side, such as one with the app's
           telemetry on and one with it off.

options:
  --json FILE      Also write the report to FILE, for `compare`
  --label TEXT     A name for the run, such as \"telemetry off\"
  --profile DIR    Keep the app's profile in DIR, to sign in or change a
                   setting once and use it in the next run. Without it the
                   profile is removed with everything else of the run
  --mitmdump FILE  The mitmdump to use, when it is not on the PATH
";

/// A parsed command line.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Help,
    Version,
    Run(Run),
    Compare(PathBuf, PathBuf),
}

/// `exposure-live run`
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Run {
    pub(crate) app: PathBuf,
    pub(crate) args: Vec<OsString>,
    pub(crate) json: Option<PathBuf>,
    pub(crate) label: Option<String>,
    pub(crate) profile: Option<PathBuf>,
    pub(crate) mitmdump: Option<PathBuf>,
}

/// Parses a command line, or says what is wrong with it.
pub(crate) fn parse(mut parser: lexopt::Parser) -> Result<Command, String> {
    let command = match parser.next().map_err(|error| error.to_string())? {
        None | Some(Long("help") | Short('h')) => return Ok(Command::Help),
        Some(Long("version") | Short('V')) => return Ok(Command::Version),
        Some(Value(command)) => command,
        Some(other) => return Err(other.unexpected().to_string()),
    };
    match command.to_str() {
        Some("run") => run(parser).map(Command::Run),
        Some("compare") => compare(&mut parser),
        _ => Err(format!("unknown command {command:?}")),
    }
    .map_err(|error| error.to_string())
}

fn run(mut parser: lexopt::Parser) -> Result<Run, String> {
    let fail = |error: lexopt::Error| error.to_string();
    let mut run = Run::default();
    while let Some(argument) = parser.next().map_err(fail)? {
        match argument {
            Long("json") => run.json = Some(parser.value().map_err(fail)?.into()),
            Long("label") => {
                run.label = Some(parser.value().map_err(fail)?.string().map_err(fail)?);
            }
            Long("profile") => run.profile = Some(parser.value().map_err(fail)?.into()),
            Long("mitmdump") => run.mitmdump = Some(parser.value().map_err(fail)?.into()),
            Value(app) if run.app.as_os_str().is_empty() => {
                run.app = app.into();
                // What follows is the app's, whatever it looks like.
                let mut rest = parser.raw_args().map_err(fail)?;
                if rest.peek().is_some_and(|next| next == "--") {
                    rest.next();
                    run.args = rest.collect();
                    return Ok(run);
                }
            }
            other => return Err(other.unexpected().to_string()),
        }
    }
    if run.app.as_os_str().is_empty() {
        return Err(String::from("no APP was given"));
    }
    Ok(run)
}

fn compare(parser: &mut lexopt::Parser) -> Result<Command, String> {
    let mut files = Vec::new();
    while let Some(argument) = parser.next().map_err(|error| error.to_string())? {
        match argument {
            Value(file) => files.push(PathBuf::from(file)),
            other => return Err(other.unexpected().to_string()),
        }
    }
    match <[PathBuf; 2]>::try_from(files) {
        Ok([first, second]) => Ok(Command::Compare(first, second)),
        Err(_) => Err(String::from("compare takes two saved reports")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(line: &str) -> Result<Command, String> {
        parse(lexopt::Parser::from_args(line.split_whitespace()))
    }

    #[test]
    fn a_run_takes_its_options_on_either_side_of_the_app_and_hands_on_the_rest() {
        let run = Run {
            app: "My.app".into(),
            args: vec!["--json".into(), "{project}".into()],
            json: Some("on.json".into()),
            label: Some("on".into()),
            ..Run::default()
        };
        assert_eq!(
            parsed("run --json on.json --label on My.app -- --json {project}"),
            Ok(Command::Run(run))
        );
        let after = parsed("run My.app --json on.json").unwrap();
        assert!(matches!(after, Command::Run(run) if run.json == Some("on.json".into())));
    }

    #[test]
    fn what_is_not_understood_is_refused() {
        for line in
            ["record", "--json", "run", "run a b", "run a --all", "compare a", "compare a b c"]
        {
            assert!(parsed(line).is_err(), "{line}");
        }
    }
}
