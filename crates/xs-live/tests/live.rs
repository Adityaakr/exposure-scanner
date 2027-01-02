//! Whole runs: the made-up app (`made_up/app.py`) sends the fake secrets in
//! known ways to made-up servers on this machine, through a real mitmproxy.
//!
//! They need mitmproxy in a Python environment, named by
//! `EXPOSURE_LIVE_MITMDUMP=…/bin/mitmdump`; `made_up/requirements.txt` has
//! the version CI uses. Without it these tests print a notice and pass. The
//! Electron test also needs `EXPOSURE_LIVE_ELECTRON=…/Electron.app`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "test code")]
#![allow(clippy::print_stdout, reason = "a skipped test says so")]

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;

const MADE_UP: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/made_up");

/// Waits until `done` gives something.
fn wait_for<T>(what: &str, mut done: impl FnMut() -> Option<T>) -> T {
    let begun = Instant::now();
    loop {
        if let Some(value) = done() {
            return value;
        }
        assert!(begun.elapsed() < Duration::from_secs(60), "waited in vain for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The made-up servers, and a mitmdump that finds them.
struct Stage {
    folder: TempDir,
    python: PathBuf,
    servers: Child,
    hold: Option<ChildStdin>,
}

impl Stage {
    /// `None`, with a notice, when there is no mitmproxy to test with.
    fn set() -> Option<Self> {
        let Some(mitmdump) = std::env::var_os("EXPOSURE_LIVE_MITMDUMP").map(PathBuf::from) else {
            println!("skipped: EXPOSURE_LIVE_MITMDUMP names no mitmdump");
            return None;
        };
        let python = mitmdump.with_file_name("python");
        let folder = tempfile::tempdir().unwrap();
        let mut servers = Command::new(&python)
            .args(["-B", &format!("{MADE_UP}/servers.py")])
            .arg(folder.path())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let hold = servers.stdin.take();
        let ports =
            wait_for("the servers", || fs::read_to_string(folder.path().join("ports.json")).ok());
        let wrapper = folder.path().join("mitmdump");
        let script = format!(
            "#!/bin/sh\nMADE_UP_PORTS='{ports}' exec '{}' --set \
             ssl_verify_upstream_trusted_ca='{}/ca.pem' --scripts '{MADE_UP}/route.py' \"$@\"\n",
            mitmdump.display(),
            folder.path().display(),
        );
        fs::write(&wrapper, script).unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        Some(Self { folder, python, servers, hold })
    }

    fn file(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    /// The command line of a run of the made-up app.
    fn command(&self, report: &str, mode: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_exposure-live"));
        command
            .args(["run", "--label", mode[0], "--json"])
            .arg(self.file(report))
            .arg("--mitmdump")
            .arg(self.file("mitmdump"))
            .arg(&self.python)
            .args(["--", "-B", &format!("{MADE_UP}/app.py"), "--ask={prompt}", "--in={project}"])
            .args(mode)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // Must not reach the app.
            .env("PERSONAL_API_KEY", "CANARY-environment");
        command
    }

    fn report(&self, name: &str) -> Value {
        serde_json::from_slice(&fs::read(self.file(name)).unwrap()).unwrap()
    }

    /// What the servers say they got.
    fn received(&self) -> Vec<Value> {
        let log = fs::read_to_string(self.file("received.jsonl")).unwrap_or_default();
        log.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        self.hold = None;
        let _ = self.servers.wait();
    }
}

/// A run that goes on until it is stopped.
struct Going {
    child: Child,
    folder: PathBuf,
    /// The rest of standard error, read so that it cannot fill up.
    rest: std::thread::JoinHandle<String>,
}

impl Going {
    /// Starts a run of an app that stays, and returns once it has sent
    /// everything.
    fn start(stage: &Stage, mode: &str) -> Self {
        let mut child = stage.command("stay.json", &[mode, "stay"]).spawn().unwrap();
        let mut errors = BufReader::new(child.stderr.take().unwrap());
        let folder = loop {
            let mut line = String::new();
            assert_ne!(errors.read_line(&mut line).unwrap(), 0, "no project was named");
            if let Some((_, project)) = line.split_once("Open this project in the app:") {
                break Path::new(project.trim()).parent().unwrap().to_owned();
            }
        };
        let rest = std::thread::spawn(move || {
            let mut rest = String::new();
            let _ = errors.read_to_string(&mut rest);
            rest
        });
        // The app writes this file last.
        let last = folder.join("profile/home/was-here");
        wait_for("the app", || last.exists().then_some(()));
        Self { child, folder, rest }
    }

    fn signal(&self, signal: &str) {
        let id = self.child.id().to_string();
        assert!(Command::new("kill").args([signal, &id]).status().unwrap().success());
    }

    /// The processes that name the run's folder or its app.
    fn processes(&self) -> Vec<String> {
        let output =
            Command::new("ps").args(["-A", "-ww", "-o", "pid=,command="]).output().unwrap();
        let name = self.folder.file_name().unwrap().to_str().unwrap();
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| line.contains(name))
            .map(str::to_owned)
            .collect()
    }
}

fn files_under(folder: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_under(&path, found);
        } else {
            found.push(path);
        }
    }
}

/// The findings of a report: path, secret, place, whether it was whole, and
/// the encodings it was under.
fn findings(report: &Value) -> Vec<(String, String, String, bool, String)> {
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let list = |value: &Value| value.as_array().unwrap().clone();
    let mut found = Vec::new();
    for host in list(&report["hosts"]) {
        for path in list(&host["paths"]) {
            for one in list(&path["found"]) {
                let through: Vec<String> = list(&one["through"]).iter().map(text).collect();
                found.push((
                    format!("{}{}", text(&host["host"]), text(&path["path"])),
                    text(&one["secret"]),
                    text(&one["place"]),
                    one["whole"].as_bool().unwrap(),
                    through.join(" "),
                ));
            }
        }
    }
    found
}

#[test]
fn every_way_a_secret_was_sent_is_found_and_the_bytes_are_those_the_servers_got() {
    let Some(stage) = Stage::set() else { return };
    let output = stage.command("on.json", &["on"]).output().unwrap();
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{errors}");
    assert!(errors.contains("the app has quit (exit status: 0)"), "{errors}");
    let report = stage.report("on.json");

    let found = findings(&report);
    let telemetry = "telemetry.example.com";
    for (path, secret, place, whole, through) in [
        ("model.example.com/v1/chat", "prompt", "body", true, ""),
        ("<secret>.drop.example.com/", "env", "host", true, ""),
        ("raw.example.com", "source", "raw", true, ""),
        ("/v1/plain", "source", "body", true, ""),
        ("/v1/gzip", "env", "body", true, "gzip"),
        ("/v1/deflate", "env", "body", true, "deflate"),
        ("/v1/brotli", "env", "body", true, "br"),
        ("/v1/zstd", "env", "body", true, "zstd"),
        ("/v1/base", "env", "body", true, "base64"),
        ("/v1/escapes", "env", "body", true, "escapes"),
        ("/v1/hex", "env", "body", true, "hex"),
        ("/v1/percent", "env", "body", true, "percent"),
        ("/v1/wide", "env", "body", true, "utf-16"),
        ("/v1/nested", "source", "body", true, "gzip base64 gzip"),
        ("/v1/base-wide", "env", "body", true, "base64 utf-16"),
        ("/v1/base-deflate", "env", "body", true, "base64 deflate"),
        ("/v1/base-brotli", "env", "body", true, "base64 br"),
        ("/v1/hex-wide", "env", "body", true, "hex utf-16"),
        ("/v1/wide-base", "env", "body", true, "utf-16 base64"),
        ("/v1/hex-shifted", "env", "body", true, "hex"),
        ("/v1/gzip-members", "env", "body", true, "gzip"),
        ("/v1/zstd-frames", "env", "body", true, "zstd"),
        ("/v1/letters", "env", "body", true, "latin-1 gzip"),
        ("/v1/letters-json", "env", "body", true, "escapes latin-1 gzip"),
        ("/v1/letters-escaped", "env", "body", true, "escapes latin-1 gzip"),
        ("/v1/letters-twice", "env", "body", true, "escapes escapes latin-1 gzip"),
        ("/v1/letters-wide", "env", "body", true, "utf-16 gzip"),
        ("/v1/letters-base", "env", "body", true, "base64 latin-1 gzip"),
        ("/v1/numbers", "env", "body", true, "numbers gzip"),
        ("/v1/numbers-signed", "env", "body", true, "numbers gzip"),
        ("/v1/numbers-placed", "env", "body", true, "numbers gzip"),
        ("<id>.drop.example.com/", "env", "host", false, "hex"),
        // gRPC over HTTP/2: a compressed frame that holds a protobuf message
        // with a string, a compressed field and a base64 field.
        ("/v1internal:recordMadeUpAnalytics", "prompt", "body", true, "gzip"),
        ("/v1internal:recordMadeUpAnalytics", "source", "body", true, "gzip gzip"),
        ("/v1internal:recordMadeUpAnalytics", "env", "body", true, "gzip base64"),
        ("/v1/header", "env", "header", true, ""),
        ("/users/<id>/notes", "env", "address", true, ""),
        ("/v1/half", "env", "body", false, ""),
        ("/v1/socket", "prompt", "message", true, ""),
        // Split over two messages.
        ("/v1/socket", "env", "message", true, ""),
    ] {
        let path =
            if path.starts_with('/') { format!("{telemetry}{path}") } else { path.to_owned() };
        let want = (path, secret.to_owned(), place.to_owned(), whole, through.to_owned());
        assert!(found.contains(&want), "{want:?} is not among {found:#?}");
    }

    // The servers counted for themselves.
    let bytes = |path: &str| -> u64 {
        let hosts = report["hosts"].as_array().unwrap().iter();
        let paths = hosts.flat_map(|host| {
            let name = host["host"].as_str().unwrap();
            host["paths"].as_array().unwrap().iter().map(move |path| (name, path))
        });
        paths
            .filter(|(host, seen)| format!("{host}{}", seen["path"].as_str().unwrap()) == path)
            .map(|(_, seen)| seen["bytes"].as_u64().unwrap())
            .sum()
    };
    let received = stage.received();
    assert_eq!(received.len(), 45, "{received:#?}");
    for got in &received {
        let host = got["host"].as_str().unwrap();
        let path = got["path"].as_str().unwrap();
        if path.contains('?') || host.ends_with(".drop.example.com") {
            continue; // not shown by this name; both sent no body
        }
        assert_eq!(bytes(&format!("{host}{path}")), got["bytes"].as_u64().unwrap(), "{got}");
    }

    // What could not be read is said.
    let gaps = &report["not_read"];
    assert_eq!(gaps["refused"], serde_json::json!({ "pinned.example.com": 2 }));
    assert_eq!(gaps["silent"], serde_json::json!({ "quiet.example.com": 1 }));
    assert_eq!(gaps["unreachable"], serde_json::json!({ "down.example.com": 1 }));
    assert_eq!(gaps["incomplete"], false);
    assert_eq!(gaps["cut_short"], false);
    let text = String::from_utf8(output.stdout).unwrap();
    // And only that: what was opened is not listed as unread.
    let unread = report["hosts"].as_array().unwrap().iter();
    let unread = unread.flat_map(|host| host["paths"].as_array().unwrap());
    let unread: Vec<&str> = unread
        .filter(|path| !path["unread"].as_array().unwrap().is_empty())
        .map(|path| path["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        unread,
        [
            "/v1/odd",
            "/v1/sealed",
            "/v1/sealed-base",
            "/v1/sealed-hex",
            "/v1/sealed-letters",
            "/v1/sealed-letters-escaped",
            "/v1/sealed-numbers",
            "/v1/sealed-part"
        ]
    );
    for line in [
        "/v1/sealed: holds a part that is encrypted or in an unknown format",
        "/v1/sealed-hex: holds a part that is encrypted or in an unknown format",
        "/v1/sealed-base: holds a part that is encrypted or in an unknown format",
        "/v1/sealed-part: holds a part that is encrypted or in an unknown format",
        "/v1/odd: its body is in an encoding this program does not open",
        "pinned.example.com: not readable, because the app refused the run's certificate for 2 connections",
    ] {
        assert!(text.contains(line), "{line:?} is not in {text}");
    }
    assert_eq!(gaps["around"], serde_json::json!(["192.0.2.1:9"]));

    // Nothing else of what was sent, answered or stored is in any output:
    // cookies, tokens, accounts, other text, the app's own output, or the
    // secrets themselves. The prompt is the one a person is asked to paste.
    let saved = fs::read_to_string(stage.file("on.json")).unwrap();
    for (name, output) in [("text", &text), ("JSON", &saved), ("messages", &errors)] {
        assert!(!output.contains("CANARY"), "{name}: {output}");
        for got in &received {
            let host = got["host"].as_str().unwrap();
            if let Some(secret) = host.strip_suffix(".drop.example.com") {
                assert!(
                    !output.contains(&secret[..16]) && !output.contains(&secret[16..]),
                    "{name}"
                );
            }
        }
    }
    let mode = fs::metadata(stage.file("on.json")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn two_runs_are_compared_and_what_was_not_seen_is_not_said_to_be_unsent() {
    let Some(stage) = Stage::set() else { return };
    let (mut on, mut off) =
        (stage.command("on.json", &["on"]), stage.command("off.json", &["off"]));
    let (on, off) = (on.spawn().unwrap(), off.spawn().unwrap());
    for run in [on, off] {
        assert!(run.wait_with_output().unwrap().status.success());
    }
    let output = Command::new(env!("CARGO_BIN_EXE_exposure-live"))
        .arg("compare")
        .args([stage.file("on.json"), stage.file("off.json")])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    for line in [
        "First:  python (on)",
        "Second: python (off)",
        "  telemetry.example.com: seen 32 times, then not seen",
        "  model.example.com: seen once, then seen once",
        "\"Not seen\" is not \"not sent\"",
    ] {
        assert!(text.contains(line), "{line:?} is not in {text}");
    }
    assert!(!text.contains("CANARY"), "{text}");
}

#[test]
fn a_run_listens_on_this_machine_only_keeps_no_key_and_leaves_nothing_after_ctrl_c() {
    let Some(stage) = Stage::set() else { return };
    let run = Going::start(&stage, "on");

    // While it goes on: no key, and nothing of what was sent, in any file
    // but the ones the app itself wrote.
    let mode = fs::metadata(&run.folder).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    let mut files = Vec::new();
    files_under(&run.folder, &mut files);
    assert!(files.iter().any(|file| file.ends_with("certificate.pem")), "{files:?}");
    for file in files.iter().filter(|file| !file.starts_with(run.folder.join("profile"))) {
        let text = String::from_utf8_lossy(&fs::read(file).unwrap()).into_owned();
        assert!(!text.contains("CANARY") && !text.contains("PRIVATE KEY"), "{}", file.display());
    }
    let processes = run.processes();
    assert!(!processes.is_empty());
    let ids: Vec<&str> =
        processes.iter().filter_map(|line| line.split_whitespace().next()).collect();
    let listening = Command::new("lsof")
        .args(["-nP", "-a", "-iTCP", "-sTCP:LISTEN", "-Fn", "-p", &ids.join(",")])
        .output()
        .unwrap();
    let listening = String::from_utf8(listening.stdout).unwrap();
    let addresses: Vec<&str> =
        listening.lines().filter_map(|line| line.strip_prefix('n')).collect();
    assert!(!addresses.is_empty());
    assert!(addresses.iter().all(|address| address.starts_with("127.0.0.1:")), "{addresses:?}");

    run.signal("-INT");
    wait_for("the processes to end", || run.processes().is_empty().then_some(()));
    let Going { child, folder, rest } = run;
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", rest.join().unwrap());
    assert!(!folder.exists());
    // What was seen until then is reported, and that there may have been more.
    let report = stage.report("stay.json");
    assert!(findings(&report).len() > 20);
    assert_eq!(report["not_read"]["cut_short"], true);
}

#[test]
fn what_a_helper_sends_after_the_app_has_quit_is_recorded() {
    let Some(stage) = Stage::set() else { return };
    let output = stage.command("leave.json", &["leave"]).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let report = stage.report("leave.json");
    let late = "telemetry.example.com/v1/late";
    assert!(findings(&report).iter().any(|(at, secret, ..)| at == late && secret == "env"));
    assert_eq!(report["not_read"]["cut_short"], false);
    // No process of the app is left for a while, and no other program's
    // connections are taken for its own.
    assert_eq!(report["not_read"]["around"], serde_json::json!([]));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("what a helper sends later is missed"), "{text}");
}

#[test]
fn a_helper_that_outlives_the_run_is_stopped_and_said_to_have_had_more_to_send() {
    let Some(stage) = Stage::set() else { return };
    let output = stage.command("linger.json", &["linger"]).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(stage.report("linger.json")["not_read"]["cut_short"], true);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("was still running when the run ended"), "{text}");
}

#[test]
fn a_run_that_is_killed_outright_still_leaves_nothing() {
    let Some(stage) = Stage::set() else { return };
    let mut run = Going::start(&stage, "on");
    run.signal("-KILL");
    run.child.wait().unwrap();
    wait_for("the folder to go", || (!run.folder.exists()).then_some(()));
    wait_for("the processes to end", || run.processes().is_empty().then_some(()));
}

/// Ends a run by `signal` after the app was stopped, while what it sent is
/// still being searched.
fn end_while_it_finishes(signal: &str) {
    let Some(stage) = Stage::set() else { return };
    let mut run = Going::start(&stage, "busy");
    run.signal("-INT");
    wait_for("the app to end", || {
        let of_the_app = |line: &String| line.contains("/project") || line.contains("/profile");
        (!run.processes().iter().any(of_the_app)).then_some(())
    });
    std::thread::sleep(Duration::from_secs(1));
    assert!(run.child.try_wait().unwrap().is_none(), "the run was over too soon to test this");
    assert!(run.folder.exists());
    run.signal(signal);
    assert!(!run.child.wait().unwrap().success());
    assert!(!stage.file("stay.json").exists());
    wait_for("the processes to end", || run.processes().is_empty().then_some(()));
    assert!(!run.folder.exists());
}

#[test]
fn a_run_that_is_killed_while_it_finishes_leaves_nothing() {
    end_while_it_finishes("-KILL");
}

#[test]
fn a_second_ctrl_c_while_a_run_finishes_leaves_nothing() {
    end_while_it_finishes("-INT");
}

#[test]
fn bodies_made_to_keep_the_search_busy_do_not() {
    let Some(mitmdump) = std::env::var_os("EXPOSURE_LIVE_MITMDUMP").map(PathBuf::from) else {
        println!("skipped: EXPOSURE_LIVE_MITMDUMP names no mitmdump");
        return;
    };
    let output = Command::new(mitmdump.with_file_name("python"))
        .args(["-B", &format!("{MADE_UP}/limits.py")])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn an_electron_app_is_read_in_each_way_it_can_send() {
    let Some(electron) = std::env::var_os("EXPOSURE_LIVE_ELECTRON") else {
        println!("skipped: EXPOSURE_LIVE_ELECTRON names no Electron.app");
        return;
    };
    let Some(stage) = Stage::set() else { return };
    let output = Command::new(env!("CARGO_BIN_EXE_exposure-live"))
        .args(["run", "--json"])
        .arg(stage.file("electron.json"))
        .arg("--mitmdump")
        .arg(stage.file("mitmdump"))
        .arg(electron)
        .args(["--", &format!("{MADE_UP}/electron"), "{project}"])
        .arg(stage.file("results.json"))
        .output()
        .unwrap();
    assert!(output.status.success());
    let results = stage.report("results.json");
    let found = findings(&stage.report("electron.json"));
    for way in ["page", "main", "node-fetch", "node-https", "helper"] {
        assert_eq!(results[way], "sent", "{results}");
        let path = format!("telemetry.example.com/v1/{way}");
        assert!(found.iter().any(|(at, secret, ..)| *at == path && secret == "env"), "{way}");
    }
    for place in ["home", "data", "preferences"] {
        assert!(results[place].as_str().unwrap().contains("/exposure-live-"), "{results}");
    }
}

#[test]
fn a_report_that_can_no_longer_be_saved_is_still_shown() {
    let Some(stage) = Stage::set() else { return };
    let folder = stage.file("reports");
    fs::create_dir(&folder).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_exposure-live"))
        .args(["run", "--json"])
        .arg(folder.join("on.json"))
        .arg("--mitmdump")
        .arg(stage.file("mitmdump"))
        .args(["/bin/sh", "--", "-c", "rmdir \"$1\"", "sh"])
        .arg(&folder)
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let errors = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{errors}");
    assert!(text.contains("Live test of sh"), "{text}");
    assert!(errors.contains("cannot write"), "{errors}");
}

// Without mitmproxy

fn run_with(mitmdump: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_exposure-live"))
        .args(["run", "--mitmdump"])
        .arg(mitmdump)
        .arg("/bin/sh")
        .output()
        .unwrap()
}

#[test]
fn without_mitmproxy_a_run_says_what_to_install_and_starts_nothing() {
    let output = Command::new(env!("CARGO_BIN_EXE_exposure-live"))
        .args(["run", "/bin/sh"])
        .env("PATH", "/nowhere")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(errors.contains("brew install mitmproxy"), "{errors}");
}

/// A mitmdump that records nothing and a made-up bundle whose program writes
/// down what it was started with. Returns those arguments.
fn started_with(framework: &str, data: Option<&str>, inside: bool) -> String {
    let folder = tempfile::tempdir().unwrap();
    let program = |path: &Path, script: &str| {
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    };
    let mitmdump = folder.path().join("mitmdump");
    program(
        &mitmdump,
        "#!/bin/sh\necho '{\"ready\":{\"port\":9,\"key\":\"made-up\"}}'\n\
         while read -r line; do case $line in *finish*) echo '{\"end\":null}';; esac; done\n",
    );
    let app = folder.path().join("Made Up.app");
    let contents = app.join("Contents");
    let version = contents.join("Frameworks").join(framework).join("Versions/A");
    fs::create_dir_all(contents.join("MacOS")).unwrap();
    fs::create_dir_all(version.join("Resources")).unwrap();
    std::os::unix::fs::symlink("Versions/A/Resources", version.join("../../Resources")).unwrap();
    if let Some(data) = data {
        fs::write(version.join("Resources").join(data), "made up").unwrap();
    }
    fs::write(
        contents.join("Info.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
         <key>CFBundleExecutable</key><string>made-up</string></dict></plist>",
    )
    .unwrap();
    let inner = contents.join("MacOS/made-up");
    program(&inner, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$(dirname \"$0\")/arguments\"\n");
    let output = Command::new(env!("CARGO_BIN_EXE_exposure-live"))
        .args(["run", "--mitmdump"])
        .arg(&mitmdump)
        .arg(if inside { &inner } else { &app })
        .args(["--", "its-own"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    fs::read_to_string(contents.join("MacOS/arguments")).unwrap()
}

#[test]
fn an_app_built_on_chromium_is_kept_out_of_the_keychain_whatever_its_framework_is_called() {
    let (browser, icu) = ("Made Up Browser Framework.framework", Some("icudtl.dat"));
    let runs = [
        (browser, icu, false, true),
        (browser, icu, true, true),
        ("Electron Framework.framework", None, false, true),
        ("Chromium Embedded Framework.framework", None, false, true),
        ("Google Chrome Framework.framework", None, false, true),
        ("Sparkle.framework", Some("other.dat"), false, false),
    ];
    std::thread::scope(|scope| {
        for (framework, data, inside, chromium) in runs {
            scope.spawn(move || {
                let arguments = started_with(framework, data, inside);
                let has = |switch: &str| arguments.lines().any(|line| line.starts_with(switch));
                for switch in ["--use-mock-keychain", "--user-data-dir=", "--proxy-server="] {
                    assert_eq!(has(switch), chromium, "{framework}, {inside}: {arguments}");
                }
                assert!(has("its-own"), "{arguments}");
            });
        }
    });
}

#[test]
fn a_report_that_cannot_be_saved_is_refused_before_anything_is_started() {
    let folder = tempfile::tempdir().unwrap();
    let started = folder.path().join("started");
    let mitmdump = folder.path().join("mitmdump");
    fs::write(&mitmdump, format!("#!/bin/sh\ntouch '{}'\nexit 1\n", started.display())).unwrap();
    fs::set_permissions(&mitmdump, fs::Permissions::from_mode(0o755)).unwrap();
    let run = |json: &Path| {
        let output = Command::new(env!("CARGO_BIN_EXE_exposure-live"))
            .args(["run", "--json"])
            .arg(json)
            .arg("--mitmdump")
            .arg(&mitmdump)
            .arg("/bin/sh")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        String::from_utf8(output.stderr).unwrap()
    };
    for json in [&folder.path().join("missing/on.json"), folder.path(), Path::new("/dev/null")] {
        let errors = run(json);
        assert!(errors.contains(&format!("cannot write {}", json.display())), "{errors}");
        assert!(!started.exists(), "{}", json.display());
    }
    // One that can be is left as it was by a run that does not get far.
    let saved = folder.path().join("on.json");
    fs::write(&saved, "earlier").unwrap();
    assert!(run(&saved).contains("mitmproxy did not start"));
    assert!(started.exists());
    assert_eq!(fs::read_to_string(&saved).unwrap(), "earlier");
    assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 3);
}

#[test]
fn a_mitmproxy_that_does_not_start_is_quoted_and_old_folders_are_removed() {
    let folder = tempfile::tempdir().unwrap();
    let broken = folder.path().join("mitmdump");
    fs::write(&broken, "#!/bin/sh\necho 'made-up reason' >&2\nexit 1\n").unwrap();
    fs::set_permissions(&broken, fs::Permissions::from_mode(0o755)).unwrap();
    // The folder of a run whose process is gone, and one of a run that is
    // not: this test's own process.
    let mut gone = Command::new("true").spawn().unwrap();
    gone.wait().unwrap();
    let old = PathBuf::from(format!("/tmp/exposure-live-{}-0test", gone.id()));
    let live = PathBuf::from(format!("/tmp/exposure-live-{}-0test", std::process::id()));
    for made in [&old, &live] {
        fs::create_dir_all(made.join("project")).unwrap();
    }
    let output = run_with(&broken);
    let (old_is_there, live_is_there) = (old.exists(), live.exists());
    fs::remove_dir_all(&live).unwrap();
    assert_eq!(output.status.code(), Some(1));
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(errors.contains("mitmproxy did not start: made-up reason"), "{errors}");
    assert!(!old_is_there && live_is_there);
}

#[test]
fn what_is_no_report_of_a_run_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("other.json");
    fs::write(&file, "{\"schema\":\"exposure-report/1\"}").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_exposure-live"))
        .args(["compare".as_ref(), file.as_os_str(), file.as_os_str()])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr).unwrap().contains("it is no report of a run"));
}
