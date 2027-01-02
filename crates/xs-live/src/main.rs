//! `exposure-live`: where one app sends what it was given, seen while it
//! runs.
//!
//! This is not the scanner. `exposure` reads files, starts nothing and has
//! no network code, and that stays true because this is a program of its
//! own that `exposure` does not depend on. What is here:
//!
//! ```text
//! run.rs       makes the fake secrets, starts mitmproxy and the app, ends both
//! recorder.py  inside mitmproxy: searches each request in memory, passes on counts
//! report.rs    adds the counts up; the JSON report, the text, the comparison
//! names.rs     what of a host and a path may be shown, and whose a host is
//! ```
//!
//! The Rust code opens no socket either: the traffic goes through
//! mitmproxy, which a person installs.

mod args;
mod names;
mod report;
mod run;

use std::io::Write as _;
use std::process::ExitCode;

use args::Command;

/// Errors are messages for the user's terminal.
type Result<T> = std::result::Result<T, String>;

fn main() -> ExitCode {
    let outcome = match args::parse(lexopt::Parser::from_env()) {
        Ok(Command::Help) => print(args::USAGE),
        Ok(Command::Version) => print(concat!("exposure-live ", env!("CARGO_PKG_VERSION"), "\n")),
        Ok(Command::Run(args)) => run::run(&args),
        Ok(Command::Compare(first, second)) => report::load(&first)
            .and_then(|first| Ok((first, report::load(&second)?)))
            .and_then(|(first, second)| print(&report::compare(&first, &second))),
        Err(message) => {
            say(&format!("{message}\n\nRun `exposure-live --help` for how to use it."));
            return ExitCode::from(2);
        }
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            say(&message);
            ExitCode::FAILURE
        }
    }
}

/// Writes text to standard output.
fn print(text: &str) -> Result<()> {
    std::io::stdout()
        .lock()
        .write_all(text.as_bytes())
        .map_err(|error| format!("cannot write output: {error}"))
}

/// Writes a message to standard error.
fn say(text: &str) {
    let _ = writeln!(std::io::stderr(), "exposure-live: {text}");
}
