//! `exposure`: which companies have a channel to your data, through which
//! apps, with proof.
//!
//! This binary wires the pipeline together and does nothing else:
//!
//! ```text
//! built-in signed rule pack ─▶ verify ─▶ matchers
//! paths ─▶ collect (reads files) ─▶ evidence ─▶ derive ─▶ claims ─▶ render ─▶ report
//! ```
//!
//! It links no network code at all. `cargo deny` bans the crates that could
//! open a socket, and CI audits the built binary's imported symbols.

mod args;
mod commands;
mod diff;
mod gate;
mod titles;

use std::io::Write as _;
use std::process::ExitCode;

use args::Command;

/// Exit status for a command line the program does not understand.
const EXIT_USAGE: u8 = 2;
/// Exit status for a command that did its work and found what a
/// `--fail-on` condition names.
pub(crate) const EXIT_MATCHED: u8 = 3;

fn main() -> ExitCode {
    let command = match args::parse(lexopt::Parser::from_env()) {
        Ok(command) => command,
        Err(message) => {
            // The command lines and no more: the whole usage is some 140
            // lines, which scroll the message off the screen.
            let _ = writeln!(
                std::io::stderr(),
                "exposure: {}\n\n{}\n\nRun `exposure --help` for what each command and option does.",
                printable(&message),
                args::synopsis()
            );
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let done = |result: Result<(), String>| result.map(|()| commands::Gate::Open);
    let outcome = match command {
        Command::Welcome => done(commands::print(args::WELCOME)),
        Command::Help => done(commands::print(args::USAGE)),
        Command::Version => {
            done(commands::print(concat!("exposure ", env!("CARGO_PKG_VERSION"), "\n")))
        }
        Command::Scan(scan) => commands::scan(&scan),
        Command::Report(report) => commands::report(&report),
        Command::Diff(diff) => commands::diff(&diff),
        Command::RulesShow => done(commands::rules_show()),
        Command::RulesVerify(verify) => done(commands::rules_verify(&verify)),
    };
    match outcome {
        Ok(commands::Gate::Open) => ExitCode::SUCCESS,
        Ok(commands::Gate::Closed) => ExitCode::from(EXIT_MATCHED),
        Err(message) => {
            let _ = writeln!(std::io::stderr(), "exposure: {}", printable(&message));
            ExitCode::FAILURE
        }
    }
}

/// An error as it can be printed. It may quote a file's name or what a file
/// holds, and either can hold codes that drive a terminal. Every error the
/// program ends with goes through here; its own line breaks are kept.
fn printable(message: &str) -> String {
    let lines: Vec<String> =
        message.split('\n').map(|line| xs_model::text::clean(line, usize::MAX)).collect();
    lines.join("\n")
}
