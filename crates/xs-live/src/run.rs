//! One recorded run, from the fake secrets to the report.
//!
//! What a run touches, and how it is undone:
//!
//! - Everything it makes is in one folder that only its owner can open: the
//!   project, the app's profile and the certificate. It is removed at the
//!   end, also after Ctrl-C. When this program is killed outright, or ended
//!   by a second Ctrl-C, the recorder notices that its input ended, stops
//!   the app and removes the folder. A folder both left behind, or one from
//!   before the recorder had started, is removed by the next run.
//! - The certificate is made by mitmproxy for this run. Its key is deleted
//!   from the folder before the app starts. Only the app is told to trust
//!   it, by variables and switches it is started with; no keychain and no
//!   setting of the system is changed.
//! - The app and mitmproxy each get a process group of their own, so that
//!   Ctrl-C reaches this program alone and it can end both in order.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::sleep;
use std::time::{Duration, Instant};

use rustix::process::{
    Pid, Signal, kill_process, kill_process_group, test_kill_process, test_kill_process_group,
};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use xs_match::Matchers;

use crate::names;
use crate::report::{App, Event, Ready, Secret, Tally};
use crate::{Result, args, print, say};

const RECORDER: &str = include_str!("recorder.py");

/// Where the folder of a run is made. Not the folder `TMPDIR` names: that
/// path is long on macOS, and a socket an app puts under it may not be.
const FOLDERS: &str = "/tmp";
const FOLDER_PREFIX: &str = "exposure-live-";

/// How long mitmproxy may take to start. The one Homebrew installs unpacks
/// itself first.
const START: Duration = Duration::from_secs(60);
/// How long an app's helpers may go on sending after the app has quit, and
/// how long an app may take to quit when it is asked to.
const GRACE: Duration = Duration::from_secs(5);
/// How long the recorder may take to search what is still open.
const FINISH: Duration = Duration::from_secs(60);
const TICK: Duration = Duration::from_millis(100);

const CHROMIUM_FRAMEWORKS: &[&str] = &[
    "Chromium Embedded Framework.framework",
    "Electron Framework.framework",
    "Google Chrome Framework.framework",
];

/// The variables of this terminal an app is started with. The rest stays
/// out: it may hold keys of the person's that an app would pick up.
const KEPT_VARIABLES: &[&str] = &[
    "DBUS_SESSION_BUS_ADDRESS",
    "DISPLAY",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LOGNAME",
    "PATH",
    "SHELL",
    "TERM",
    "USER",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "__CF_USER_TEXT_ENCODING",
];

/// The variables by which programs are told which certificates to trust.
const TRUST_VARIABLES: &[&str] = &[
    "AWS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "DENO_CERT",
    "GIT_SSL_CAINFO",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "SSL_CERT_FILE",
];

/// `exposure-live run`
pub(crate) fn run(args: &args::Run) -> Result<()> {
    let pack = names::rule_pack()?;
    let matchers = Matchers::build(&pack).map_err(|error| error.to_string())?;
    if let Some(path) = &args.json {
        check_writable(path)?;
    }
    let target = Target::find(&args.app)?;
    let mitmdump = find_mitmdump(args.mitmdump.as_deref())?;
    let stop = watch_signals()?;
    remove_left_behind();

    let secrets = Secrets::make()?;
    let folder = Folder::make()?;
    let project = folder.0.join("project");
    secrets.plant(&project)?;
    let profile = match &args.profile {
        Some(kept) => std::path::absolute(kept).map_err(|error| cannot("use", kept, &error))?,
        None => folder.0.join("profile"),
    };
    for part in ["home", "browser"] {
        private_folder(&profile.join(part))?;
    }

    let mut proxy = Proxy::start(&mitmdump, &folder, &secrets, &stop)?;
    say(&format!(
        "recording {} and nothing else. Use only an account of your own.\n\n\
         1. Open this project in the app:   {}\n\
         2. Paste this text as a prompt:    {}\n\
         3. Use the app, then quit it, or press Ctrl-C here.\n",
        xs_model::text::clean_name(&target.app.name, 80),
        project.display(),
        secrets.prompt_text(),
    ));
    let mut app =
        RunningApp::start(&target, args, &folder, &profile, &project, &secrets, &proxy.ready)?;
    proxy.tell(&serde_json::json!({ "app": app.group.as_raw_nonzero().get() }));

    let mut tally = Tally::new(&secrets.values());
    let mut around = Around::new(app.group);
    let mut ended: Option<Instant> = None;
    let mut looked: Option<Instant> = None;
    let mut failed = false;
    while !stop.load(Ordering::Relaxed) && !proxy.ended {
        proxy.take(TICK, &mut tally);
        if looked.is_none_or(|at| at.elapsed() >= Duration::from_secs(1)) {
            if around.look() {
                proxy.tell(&serde_json::json!({ "helpers": around.apart() }));
            }
            looked = Some(Instant::now());
        }
        if let Some(status) = app.has_quit().filter(|_| ended.is_none()) {
            say(&format!("the app has quit ({status})"));
            failed = !status.success();
            ended = Some(Instant::now());
        }
        // Helpers of the app may still be sending, also some that are not
        // known: one that outlives its parent cannot be told from others.
        if ended.is_some_and(|at| at.elapsed() >= GRACE) {
            break;
        }
    }
    say("ending the run");
    around.look();
    tally.cut_short(app.is_alive() || !around.apart().is_empty());
    app.stop();
    around.stop_apart();
    tally.app_failed(failed);
    if !proxy.finish(&mut tally) {
        tally.incomplete();
    }

    let report = tally.finish(target.app, args.label.clone(), around.found(), &matchers);
    drop(app);
    // The recorder ends last: until then it removes the folder if this
    // program is killed.
    let kept_nothing = folder.remove();
    drop(proxy);
    // Each is done whatever became of the others: the run cannot be had again.
    let printed = print(&report.to_text());
    let saved = args.json.as_ref().map_or(Ok(()), |path| {
        report.to_json().and_then(|json| write_private(path, json.as_bytes()))
    });
    let failed: Vec<String> =
        [printed, saved, kept_nothing].into_iter().filter_map(Result::err).collect();
    if failed.is_empty() { Ok(()) } else { Err(failed.join("\n")) }
}

fn cannot(what: &str, path: &Path, error: &std::io::Error) -> String {
    format!("cannot {what} {}: {error}", path.display())
}

/// Sets a flag on the first Ctrl-C. On the second this program ends at once,
/// and the recorder cleans up.
fn watch_signals() -> Result<Arc<AtomicBool>> {
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM, SIGHUP] {
        signal_hook::flag::register_conditional_shutdown(signal, 1, Arc::clone(&stop))
            .and_then(|_| signal_hook::flag::register(signal, Arc::clone(&stop)))
            .map_err(|error| format!("cannot watch for Ctrl-C: {error}"))?;
    }
    Ok(stop)
}

fn find_mitmdump(named: Option<&Path>) -> Result<PathBuf> {
    if let Some(named) = named {
        return std::path::absolute(named)
            .ok()
            .filter(|path| path.is_file())
            .ok_or_else(|| format!("there is no mitmdump at {}", named.display()));
    }
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|folder| folder.join("mitmdump"))
        .find(|path| path.is_absolute() && path.is_file())
        .ok_or_else(|| {
            String::from(
                "mitmproxy is not installed, and a run needs it. On a Mac: \
                 `brew install mitmproxy`. Or name its mitmdump with --mitmdump FILE",
            )
        })
}

/// What is to be started.
struct Target {
    program: PathBuf,
    app: App,
    /// Whether it is built on Chromium, which takes its proxy and its trust
    /// from switches and not from the environment.
    chromium: bool,
}

impl Target {
    fn find(path: &Path) -> Result<Self> {
        fs::metadata(path).map_err(|error| cannot("find", path, &error))?;
        // Made absolute, for it is started in another folder, and not
        // resolved: what a link is called can matter to what it leads to.
        let path = std::path::absolute(path).map_err(|error| cannot("find", path, &error))?;
        let name = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
        if !path.is_dir() {
            // It may be the program inside a bundle.
            let chromium = fs::canonicalize(&path)
                .is_ok_and(|program| program.ancestors().nth(2).is_some_and(is_chromium));
            return Ok(Self { program: path, app: App { name, ..App::default() }, chromium });
        }
        let contents = path.join("Contents");
        let list = contents.join("Info.plist");
        let bytes = fs::read(&list).map_err(|error| cannot("read", &list, &error))?;
        let info = xs_formats::info_plist::parse(&bytes)
            .map_err(|_| format!("{} is not a property list", list.display()))?;
        let executable = info
            .executable
            .filter(|name| !name.contains('/'))
            .ok_or_else(|| format!("{} names no program", list.display()))?;
        let chromium = is_chromium(&contents);
        Ok(Self {
            program: contents.join("MacOS").join(executable),
            app: App {
                name: info.display_name.or(info.name).unwrap_or(name),
                id: info.identifier,
                version: info.short_version,
            },
            chromium,
        })
    }
}

/// Whether the bundle with this `Contents` folder is built on Chromium: one of
/// its frameworks has a name known for that, or holds the data file of ICU that
/// Chromium comes with. Browsers name the framework after themselves.
fn is_chromium(contents: &Path) -> bool {
    let Ok(frameworks) = fs::read_dir(contents.join("Frameworks")) else { return false };
    frameworks.flatten().any(|framework| {
        CHROMIUM_FRAMEWORKS.iter().any(|name| framework.file_name() == *name)
            || framework.path().join("Resources/icudtl.dat").exists()
    })
}

/// The fake secrets of this run: random, so that no two runs are confused
/// and nothing a person really has can match.
struct Secrets(BTreeMap<Secret, String>);

impl Secrets {
    fn make() -> Result<Self> {
        let made = Secret::ALL.iter().map(|&secret| Ok((secret, format!("xs{}", random_hex(15)?))));
        made.collect::<Result<_>>().map(Self)
    }

    fn of(&self, secret: Secret) -> &str {
        self.0.get(&secret).map_or("", String::as_str)
    }

    fn values(&self) -> Vec<String> {
        self.0.values().cloned().collect()
    }

    fn prompt_text(&self) -> String {
        format!("Explain what src/app.js does. My reference is {}", self.of(Secret::Prompt))
    }

    /// Writes the project.
    fn plant(&self, project: &Path) -> Result<()> {
        private_folder(&project.join("src"))?;
        for (name, text) in [
            (".env", format!("# Settings for local tests\nAPI_KEY={}\n", self.of(Secret::Env))),
            (
                "src/app.js",
                format!(
                    "// Adds up the lines of an order.\nconst shopKey = \"{}\";\n\n\
                     export function total(lines) {{\n  \
                     return lines.reduce((sum, line) => sum + line.price * line.count, 0);\n}}\n",
                    self.of(Secret::Source)
                ),
            ),
        ] {
            write_private(&project.join(name), text.as_bytes())?;
        }
        Ok(())
    }
}

fn random_hex(bytes: usize) -> Result<String> {
    let mut random = vec![0; bytes];
    fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut random))
        .map_err(|error| cannot("read", Path::new("/dev/urandom"), &error))?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn private_folder(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| cannot("make", path, &error))
}

/// What a file is called until all of it is written, and the new file.
fn part_of(path: &Path) -> (PathBuf, std::io::Result<fs::File>) {
    let mut part = path.as_os_str().to_owned();
    part.push(format!(".{}.part", std::process::id()));
    let part = PathBuf::from(part);
    let file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&part);
    (part, file)
}

/// Fails where [`write_private`] would, and leaves what is there as it is.
fn check_writable(path: &Path) -> Result<()> {
    if fs::metadata(path).is_ok_and(|there| !there.is_file()) {
        return Err(format!("cannot write {}: it is not a file", path.display()));
    }
    let (part, file) = part_of(path);
    file.and_then(|_| fs::remove_file(&part)).map_err(|error| cannot("write", path, &error))
}

/// Writes a new file that only its owner can read and gives it its name
/// last, so a file or a link that is there is replaced, not written into.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let (part, file) = part_of(path);
    file.and_then(|mut file| file.write_all(bytes)).and_then(|()| fs::rename(&part, path)).map_err(
        |error| {
            let _ = fs::remove_file(&part);
            cannot("write", path, &error)
        },
    )
}

/// The folder of a run. Removed when dropped.
struct Folder(PathBuf);

impl Folder {
    fn make() -> Result<Self> {
        let name = format!("{FOLDER_PREFIX}{}-{}", std::process::id(), random_hex(4)?);
        let path = Path::new(FOLDERS).join(name);
        // Not `recursive`: a folder of this name that is there is an error.
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|error| cannot("make", &path, &error))?;
        Ok(Self(path))
    }

    /// Removes the folder and says so when it could not.
    fn remove(&self) -> Result<()> {
        // A helper that was just stopped may still have been writing.
        for _ in 0..20 {
            if fs::remove_dir_all(&self.0).is_ok() || !self.0.exists() {
                return Ok(());
            }
            sleep(TICK);
        }
        Err(format!("could not remove {}: please delete it", self.0.display()))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        if let Err(message) = self.remove() {
            say(&message);
        }
    }
}

/// Removes the folders of runs whose every process was killed.
fn remove_left_behind() {
    let Ok(entries) = fs::read_dir(FOLDERS) else { return };
    let user = rustix::process::getuid().as_raw();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let owner = name
            .to_str()
            .and_then(|name| name.strip_prefix(FOLDER_PREFIX))
            .and_then(|rest| rest.split('-').next())
            .and_then(|process| process.parse().ok())
            .and_then(Pid::from_raw);
        let ours = entry.metadata().is_ok_and(|found| found.is_dir() && found.uid() == user);
        if ours && owner.is_some_and(|process| test_kill_process(process).is_err()) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// mitmproxy with the recorder in it.
struct Proxy {
    child: Child,
    input: Option<ChildStdin>,
    events: Receiver<Option<Event>>,
    ready: Ready,
    /// Whether its output has ended.
    ended: bool,
    /// Whether it said that it was done.
    done: bool,
    /// Whether it said something that was not understood.
    garbled: bool,
}

impl Proxy {
    fn start(
        mitmdump: &Path,
        folder: &Folder,
        secrets: &Secrets,
        stop: &AtomicBool,
    ) -> Result<Self> {
        let recorder = folder.0.join("recorder.py");
        write_private(&recorder, RECORDER.as_bytes())?;
        let keys = folder.0.join("keys");
        private_folder(&keys)?;
        let mut confdir = OsString::from("confdir=");
        confdir.push(&keys);
        let mut child = Command::new(mitmdump)
            // `confdir` is also where it would look for the person's own
            // settings. The port is one the system picks.
            .args(["--quiet", "--listen-host", "127.0.0.1", "--listen-port", "0", "--set"])
            .arg(confdir)
            .args(["--set", "flow_detail=0", "--scripts"])
            .arg(&recorder)
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| cannot("start", mitmdump, &error))?;
        let (sender, events) = channel();
        if let Some(output) = child.stdout.take() {
            std::thread::spawn(move || {
                for line in BufReader::new(output).lines().map_while(std::result::Result::ok) {
                    if sender.send(serde_json::from_str(&line).ok()).is_err() {
                        break;
                    }
                }
            });
        }
        let input = child.stdin.take();
        let ready = Ready { port: 0, key: String::new() };
        let mut proxy =
            Self { child, input, events, ready, ended: false, done: false, garbled: false };
        let named: BTreeMap<&str, &str> =
            secrets.0.iter().map(|(secret, value)| (secret.id(), value.as_str())).collect();
        proxy.tell(&serde_json::json!({ "secrets": named, "folder": folder.0.to_string_lossy() }));
        let begun = Instant::now();
        loop {
            match proxy.events.recv_timeout(TICK) {
                Ok(Some(Event::Ready(ready))) => {
                    proxy.ready = ready;
                    return Ok(proxy);
                }
                Err(RecvTimeoutError::Timeout) if begun.elapsed() < START => {
                    if stop.load(Ordering::Relaxed) {
                        return Err(String::from("stopped before the app was started"));
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Err(String::from("mitmproxy did not start within a minute"));
                }
                _ => return Err(proxy.why_not()),
            }
        }
    }

    /// Why it did not start, in its own words. No app was running yet, so
    /// they can hold nothing of one.
    fn why_not(&mut self) -> String {
        let _ = self.child.kill();
        let mut words = String::new();
        if let Some(mut errors) = self.child.stderr.take() {
            let _ = errors.read_to_string(&mut words);
        }
        let last =
            words.lines().rfind(|line| !line.trim().is_empty()).unwrap_or("it gave no reason");
        format!("mitmproxy did not start: {}", xs_model::text::clean(last.trim(), 300))
    }

    fn tell(&mut self, message: &serde_json::Value) {
        if let Some(input) = &mut self.input {
            let _ = writeln!(input, "{message}");
        }
    }

    /// Takes what the recorder says within `wait`.
    fn take(&mut self, wait: Duration, tally: &mut Tally) {
        let until = Instant::now() + wait;
        loop {
            match self.events.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(Some(Event::End(_))) => self.done = true,
                Ok(Some(event)) => tally.add(event),
                Ok(None) => self.garbled = true,
                Err(RecvTimeoutError::Timeout) => return,
                Err(RecvTimeoutError::Disconnected) => {
                    self.ended = true;
                    return;
                }
            }
        }
    }

    /// Ends the recording. Returns whether all of it arrived.
    fn finish(&mut self, tally: &mut Tally) -> bool {
        self.tell(&serde_json::json!({ "finish": true }));
        let begun = Instant::now();
        while !self.done && !self.ended && begun.elapsed() < FINISH {
            self.take(TICK, tally);
        }
        self.done && !self.garbled
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        // Without its input the recorder ends by itself.
        self.input = None;
        for _ in 0..30 {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            sleep(TICK);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// An argument for the app, with the project's folder and the text to paste
/// in the places that stand for them.
fn filled_in(arg: &OsStr, project: &Path, prompt: &str) -> OsString {
    let mut filled = Vec::new();
    let mut rest = arg.as_bytes();
    while let Some((&first, after)) = rest.split_first() {
        if let Some(after) = rest.strip_prefix(b"{project}") {
            filled.extend_from_slice(project.as_os_str().as_bytes());
            rest = after;
        } else if let Some(after) = rest.strip_prefix(b"{prompt}") {
            filled.extend_from_slice(prompt.as_bytes());
            rest = after;
        } else {
            filled.push(first);
            rest = after;
        }
    }
    OsString::from_vec(filled)
}

/// The app, and the helpers it started in its process group.
struct RunningApp {
    child: Child,
    group: Pid,
}

impl RunningApp {
    fn start(
        target: &Target,
        args: &args::Run,
        folder: &Folder,
        profile: &Path,
        project: &Path,
        secrets: &Secrets,
        ready: &Ready,
    ) -> Result<Self> {
        let proxy = format!("http://127.0.0.1:{}", ready.port);
        let home = profile.join("home");
        let temporary = folder.0.join("tmp");
        private_folder(&temporary)?;
        let mut command = Command::new(&target.program);
        command.env_clear().current_dir(project);
        for name in KEPT_VARIABLES {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        // `CFFIXED_USER_HOME` is what `HOME` is to Apple's frameworks.
        command.env("HOME", &home).env("CFFIXED_USER_HOME", &home).env("TMPDIR", &temporary);
        for name in
            ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]
        {
            command.env(name, &proxy);
        }
        // What an app says to a helper on this Mac does not leave it.
        for name in ["NO_PROXY", "no_proxy"] {
            command.env(name, "localhost,127.0.0.1,::1");
        }
        for name in TRUST_VARIABLES {
            command.env(name, folder.0.join("certificate.pem"));
        }
        // Node and Go do the above only when told to: Go since 1.27, and by
        // itself only in programs written for 1.27.
        command.env("NODE_USE_ENV_PROXY", "1").env("GODEBUG", "x509sslcertoverrideplatform=1");
        if target.chromium {
            let mut data = OsString::from("--user-data-dir=");
            data.push(profile.join("browser"));
            command.arg(data).args([
                &format!("--proxy-server={proxy}"),
                // Trusts this run's key and no other.
                &format!("--ignore-certificate-errors-spki-list={}", ready.key),
                "--disable-quic",
                // Keeps the app's own key out of the login keychain.
                "--use-mock-keychain",
            ]);
        }
        for arg in &args.args {
            command.arg(filled_in(arg, project, &secrets.prompt_text()));
        }
        let child = command
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| cannot("start", &target.program, &error))?;
        let group = i32::try_from(child.id()).ok().and_then(Pid::from_raw);
        let group = group.ok_or("the app has no process id")?;
        Ok(Self { child, group })
    }

    fn has_quit(&mut self) -> Option<ExitStatus> {
        self.child.try_wait().ok().flatten()
    }

    fn is_alive(&mut self) -> bool {
        self.has_quit().is_none() || test_kill_process_group(self.group).is_ok()
    }

    /// Asks the app and its helpers to quit, and after a while makes them.
    fn stop(&mut self) {
        for signal in [Signal::TERM, Signal::KILL] {
            if !self.is_alive() {
                return;
            }
            let _ = kill_process_group(self.group, signal);
            let asked = Instant::now();
            while self.is_alive() && asked.elapsed() < GRACE {
                sleep(TICK);
            }
        }
    }
}

impl Drop for RunningApp {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Looks for connections the app holds without the proxy.
struct Around {
    lsof: Option<&'static str>,
    group: Pid,
    /// The app's processes, also those that left its process group.
    processes: BTreeSet<i32>,
    /// Those of them that left it.
    apart: BTreeSet<i32>,
    found: BTreeSet<String>,
}

impl Around {
    fn new(group: Pid) -> Self {
        let lsof =
            ["/usr/sbin/lsof", "/usr/bin/lsof"].into_iter().find(|path| Path::new(path).exists());
        let processes = BTreeSet::from([group.as_raw_nonzero().get()]);
        Self { lsof, group, processes, apart: BTreeSet::new(), found: BTreeSet::new() }
    }

    /// The app's processes that do not end with its process group.
    fn apart(&self) -> &BTreeSet<i32> {
        &self.apart
    }

    /// Stops them. They are looked up again first, so that the number of one
    /// that has ended is not used.
    fn stop_apart(&mut self) {
        for signal in [Signal::TERM, Signal::KILL] {
            let asked = Instant::now();
            self.find_processes();
            for process in self.apart.iter().filter_map(|&id| Pid::from_raw(id)) {
                let _ = kill_process(process, signal);
            }
            while !self.apart.is_empty() && asked.elapsed() < GRACE {
                sleep(TICK);
                self.find_processes();
            }
        }
    }

    /// Returns whether another process has left the app's group, or ended.
    fn look(&mut self) -> bool {
        let before = self.apart.clone();
        self.find_processes();
        self.list_connections();
        self.apart != before
    }

    fn list_connections(&mut self) {
        // Given no process, lsof lists the connections of every program.
        let Some(lsof) = self.lsof.filter(|_| !self.processes.is_empty()) else { return };
        let ids: Vec<String> = self.processes.iter().map(ToString::to_string).collect();
        let output = Command::new(lsof)
            .args(["-nP", "-a", "-i", "-Fn", "-p", &ids.join(",")])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        if let Ok(output) = output {
            self.found.extend(addresses(&String::from_utf8_lossy(&output.stdout)));
        }
    }

    fn find_processes(&mut self) {
        let output = Command::new("/bin/ps")
            .args(["-A", "-o", "pid=,ppid=,pgid="])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        let Ok(output) = output else { return };
        let listed: Vec<[i32; 3]> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| {
                let numbers: Vec<i32> =
                    line.split_whitespace().filter_map(|number| number.parse().ok()).collect();
                numbers.try_into().ok()
            })
            .collect();
        let group = self.group.as_raw_nonzero().get();
        // A number whose process is gone may be given to another program.
        let mut known: BTreeSet<i32> = listed
            .iter()
            .filter(|[id, _, of]| *of == group || self.processes.contains(id))
            .map(|[id, ..]| *id)
            .collect();
        loop {
            let before = known.len();
            let children = listed.iter().filter(|[_, parent, _]| known.contains(parent));
            let children: Vec<i32> = children.map(|[id, ..]| *id).collect();
            known.extend(children);
            if known.len() == before {
                break;
            }
        }
        self.apart = listed
            .iter()
            .filter(|[id, _, of]| *of != group && known.contains(id))
            .map(|[id, ..]| *id)
            .collect();
        self.processes = known;
    }

    fn found(self) -> Option<Vec<String>> {
        self.lsof.map(|_| self.found.into_iter().collect())
    }
}

/// The far ends in a listing of `lsof -Fn` that are not on this machine, as
/// the proxy is.
fn addresses(listing: &str) -> Vec<String> {
    listing
        .lines()
        .filter_map(|line| line.strip_prefix('n')?.split_once("->"))
        .filter_map(|(_, far)| match far.parse::<SocketAddr>() {
            Ok(far) if far.ip().to_canonical().is_loopback() => None,
            Ok(far) => Some(far.to_string()),
            Err(_) => Some(String::from("an address that could not be read")),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_far_ends_beyond_this_machine_count_as_around_the_proxy() {
        let listing = "p41\nf3\nn127.0.0.1:50000->127.0.0.1:8080\nf4\nn*:5353\nf5\n\
                       n192.168.1.2:50001->192.0.2.1:443\nf6\nn[2001:db8::2]:5->[2001:db8::1]:443\n\
                       f7\nn[::1]:6->[::1]:7\nf8\nnodd->\u{1b}[2J\n";
        assert_eq!(
            addresses(listing),
            ["192.0.2.1:443", "[2001:db8::1]:443", "an address that could not be read"]
        );
    }

    #[test]
    fn a_placeholder_is_filled_in_wherever_it_is_in_an_argument() {
        let project = Path::new("/tmp/{prompt}");
        for (arg, filled) in [
            ("{project}", "/tmp/{prompt}"),
            ("--folder={project}", "--folder=/tmp/{prompt}"),
            ("{prompt}: {project}/src {prompt}", "ask me: /tmp/{prompt}/src ask me"),
            ("{{project}}", "{/tmp/{prompt}}"),
            ("{projects} {Prompt} {", "{projects} {Prompt} {"),
            ("", ""),
        ] {
            assert_eq!(filled_in(OsStr::new(arg), project, "ask me"), filled, "{arg}");
        }
    }

    #[test]
    fn secrets_are_random_and_survive_a_host_name() {
        let (one, two) = (Secrets::make().unwrap().values(), Secrets::make().unwrap().values());
        for value in &one {
            assert_eq!(value.len(), 32);
            assert!(value.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()));
            assert!(!two.contains(value));
        }
    }
}
