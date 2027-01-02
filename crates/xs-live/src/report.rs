//! What a run saw, added up: the JSON report, the text for a person, and
//! two runs compared.
//!
//! A report holds hosts, path shapes, counts, and the names of the fake
//! secrets. Everything else the recorder can say is one of the fixed words
//! of the enumerations below, so no text an app sent has a way in.
//!
//! The wording follows one rule: what was not seen is never said not to
//! have been sent.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use xs_match::Matchers;

use crate::Result;
use crate::names;

const SCHEMA: &str = "exposure-live/1";

/// What the numbers of bytes count.
const BYTES: &str = "\
Bytes are counted without headers: those of bodies as they were sent, compressed or
not, and those of WebSocket messages after the connection's compression was undone,
so fewer may have gone over the network.
";

/// Largest saved report that is read.
const MAX_REPORT_BYTES: u64 = 64 << 20;

/// One of the fake secrets of a run, by where it was planted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Secret {
    Env,
    Source,
    Prompt,
}

impl Secret {
    pub(crate) const ALL: [Self; 3] = [Self::Env, Self::Source, Self::Prompt];

    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::Source => "source",
            Self::Prompt => "prompt",
        }
    }

    fn words(self) -> &'static str {
        match self {
            Self::Env => "the key in .env",
            Self::Source => "the key in src/app.js",
            Self::Prompt => "the code in the prompt",
        }
    }
}

/// Where in what was sent a secret was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Place {
    Body,
    Message,
    Raw,
    Header,
    Address,
    Host,
}

impl Place {
    fn words(self) -> &'static str {
        match self {
            Self::Body => "in the body",
            Self::Message => "in a WebSocket message",
            Self::Raw => "in bytes of a protocol of its own",
            Self::Header => "in a header",
            Self::Address => "in the address",
            Self::Host => "in the host name",
        }
    }
}

/// An encoding that was undone to find a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Encoding {
    #[serde(alias = "x-gzip")]
    Gzip,
    Deflate,
    Br,
    Zstd,
    Base64,
    Hex,
    Percent,
    Escapes,
    #[serde(rename = "utf-16")]
    Utf16,
    #[serde(rename = "latin-1")]
    Latin1,
    Numbers,
}

impl Encoding {
    fn words(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Br => "brotli",
            Self::Zstd => "zstd",
            Self::Base64 => "base64",
            Self::Hex => "hex",
            Self::Percent => "percent-encoding",
            Self::Escapes => "text escapes",
            Self::Utf16 => "UTF-16",
            Self::Latin1 => "bytes written as letters",
            Self::Numbers => "bytes written as numbers",
        }
    }
}

/// Why something that was sent could not be searched in full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Unread {
    NotUnderstood,
    UnknownEncoding,
    TooLarge,
}

impl Unread {
    fn words(self) -> &'static str {
        match self {
            Self::NotUnderstood => "holds a part that is encrypted or in an unknown format",
            Self::UnknownEncoding => "its body is in an encoding this program does not open",
            Self::TooLarge => "too large or too deeply packed: searched only in part",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Http,
    Websocket,
    Raw,
}

/// A line of the recorder. Read from a program that saw the traffic, so
/// nothing of it is shown before [`Tally::add`] has cut it down.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Event {
    Ready(Ready),
    Sent(Sent),
    Refused(Target),
    Silent(Target),
    Unreachable(Target),
    /// The recorder failed on something that was sent.
    Lost(()),
    End(()),
}

#[derive(Debug, Deserialize)]
pub(crate) struct Ready {
    pub(crate) port: u16,
    /// The SHA-256 of the run's public key, in base64, as Chromium takes it.
    pub(crate) key: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Target {
    host: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Sent {
    host: String,
    path: String,
    kind: Kind,
    requests: u64,
    bytes: u64,
    delivered: bool,
    found: Vec<Finding>,
    unread: Vec<Unread>,
}

#[derive(Debug, Deserialize)]
struct Finding {
    secret: Secret,
    place: Place,
    whole: bool,
    through: Vec<Encoding>,
}

/// The app of a run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct App {
    pub(crate) name: String,
    pub(crate) id: Option<String>,
    pub(crate) version: Option<String>,
}

/// A saved run.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Report {
    schema: String,
    version: String,
    label: Option<String>,
    app: App,
    /// The fake secrets that were planted.
    planted: Vec<Secret>,
    hosts: Vec<Host>,
    not_read: NotRead,
}

#[derive(Debug, Serialize, Deserialize)]
struct Host {
    host: String,
    /// The company the scanner's rules give the host to.
    company: Option<String>,
    paths: Vec<PathSeen>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PathSeen {
    path: String,
    kind: Kind,
    /// Whether a connection to the server was up. When it was not, what the
    /// app tried to send did not leave the Mac.
    delivered: bool,
    /// Requests, or messages of a WebSocket.
    requests: u64,
    /// Bytes without headers: of bodies as the app sent them, compressed when
    /// it compressed them, and of WebSocket messages after the compression of
    /// the connection was undone.
    bytes: u64,
    found: Vec<Found>,
    unread: Vec<Unread>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Found {
    secret: Secret,
    place: Place,
    /// Whether all of it was there, and not only half.
    whole: bool,
    through: Vec<Encoding>,
    /// How many requests, or connections of a WebSocket, held it.
    times: u64,
}

/// What the run could not look at.
#[derive(Debug, Default, Serialize, Deserialize)]
struct NotRead {
    /// Connections whose app side refused the run's certificate, by host.
    refused: BTreeMap<String, u64>,
    /// Connections that were opened and closed with nothing sent, by host.
    silent: BTreeMap<String, u64>,
    /// Connections to servers that did not answer, by host.
    unreachable: BTreeMap<String, u64>,
    /// Addresses the app, or a helper it started itself, was connected to
    /// without the proxy. `None` when it could not be checked.
    around: Option<Vec<String>>,
    /// The recorder failed on a part, or ended before the run did.
    incomplete: bool,
    /// The app or a helper it started itself still ran when the run ended.
    cut_short: bool,
    /// The app ended with an error, so it may not have done what it does.
    app_failed: bool,
}

/// A run while it is going on.
#[derive(Debug, Default)]
pub(crate) struct Tally {
    secrets: Vec<String>,
    seen: BTreeMap<(String, String, Kind, bool), PathSeen>,
    not_read: NotRead,
}

impl Tally {
    /// `secrets` are the values to hide where a host name holds one.
    pub(crate) fn new(secrets: &[String]) -> Self {
        // Host names are lower case, and so are the secrets; the halves come
        // last, so that a whole one is replaced as one.
        let halves = secrets.iter().flat_map(|secret| {
            let (first, second) = secret.split_at(secret.len() / 2);
            [first.to_owned(), second.to_owned()]
        });
        Self { secrets: secrets.iter().cloned().chain(halves).collect(), ..Self::default() }
    }

    pub(crate) fn incomplete(&mut self) {
        self.not_read.incomplete = true;
    }

    pub(crate) fn cut_short(&mut self, running: bool) {
        self.not_read.cut_short = running;
    }

    pub(crate) fn app_failed(&mut self, failed: bool) {
        self.not_read.app_failed = failed;
    }

    fn host(&self, raw: &str) -> String {
        names::host(raw, &self.secrets.iter().map(String::as_str).collect::<Vec<_>>())
    }

    pub(crate) fn add(&mut self, event: Event) {
        match event {
            Event::Ready(_) | Event::End(_) => {}
            Event::Lost(()) => self.not_read.incomplete = true,
            Event::Refused(target) => {
                let host = self.host(&target.host);
                count(self.not_read.refused.entry(host).or_default(), 1);
            }
            Event::Silent(target) => {
                let host = self.host(&target.host);
                count(self.not_read.silent.entry(host).or_default(), 1);
            }
            Event::Unreachable(target) => {
                let host = self.host(&target.host);
                count(self.not_read.unreachable.entry(host).or_default(), 1);
            }
            Event::Sent(sent) => self.sent(sent),
        }
    }

    fn sent(&mut self, sent: Sent) {
        let host = self.host(&sent.host);
        let path = match sent.kind {
            Kind::Raw => String::new(),
            _ => names::path_shape(&sent.path),
        };
        let seen =
            self.seen.entry((host, path.clone(), sent.kind, sent.delivered)).or_insert_with(|| {
                PathSeen {
                    path,
                    kind: sent.kind,
                    delivered: sent.delivered,
                    requests: 0,
                    bytes: 0,
                    found: Vec::new(),
                    unread: Vec::new(),
                }
            });
        count(&mut seen.requests, sent.requests);
        count(&mut seen.bytes, sent.bytes);
        seen.unread.extend(sent.unread);
        seen.unread.sort_unstable();
        seen.unread.dedup();
        for new in sent.found {
            let same = |old: &&mut Found| old.secret == new.secret && old.place == new.place;
            if let Some(old) = seen.found.iter_mut().find(same) {
                count(&mut old.times, 1);
                if new.whole && !old.whole {
                    old.whole = true;
                    old.through = new.through;
                }
            } else {
                let Finding { secret, place, whole, through } = new;
                seen.found.push(Found { secret, place, whole, through, times: 1 });
            }
        }
        seen.found.sort_by_key(|found| (found.secret, found.place));
    }

    /// The report of a run that is over.
    pub(crate) fn finish(
        mut self,
        app: App,
        label: Option<String>,
        around: Option<Vec<String>>,
        matchers: &Matchers<'_>,
    ) -> Report {
        self.not_read.around = around;
        let mut hosts: Vec<Host> = Vec::new();
        for ((host, ..), seen) in self.seen {
            match hosts.last_mut() {
                Some(last) if last.host == host => last.paths.push(seen),
                _ => hosts.push(Host { host, company: None, paths: vec![seen] }),
            }
        }
        for host in &mut hosts {
            let paths = host.paths.iter().map(|path| path.path.as_str());
            host.company = names::company(matchers, &host.host, paths);
        }
        Report {
            schema: String::from(SCHEMA),
            version: String::from(env!("CARGO_PKG_VERSION")),
            label,
            app,
            planted: Secret::ALL.to_vec(),
            hosts,
            not_read: self.not_read,
        }
    }
}

fn count(total: &mut u64, more: u64) {
    *total = total.saturating_add(more);
}

impl Report {
    pub(crate) fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map(|json| json + "\n").map_err(|error| error.to_string())
    }

    fn title(&self) -> String {
        let mut title = clean(&self.app.name);
        if let Some(version) = &self.app.version {
            let _ = write!(title, " {}", clean(version));
        }
        if let Some(label) = &self.label {
            let _ = write!(title, " ({})", clean(label));
        }
        title
    }

    /// Every place a secret was seen in, of what reached a server or not.
    fn findings(
        &self,
        secret: Secret,
        delivered: bool,
    ) -> impl Iterator<Item = (&Host, &PathSeen, &Found)> {
        self.hosts.iter().flat_map(move |host| {
            let paths = host.paths.iter().filter(move |path| path.delivered == delivered);
            paths.flat_map(move |path| {
                let found = path.found.iter().filter(move |found| found.secret == secret);
                found.map(move |found| (host, path, found))
            })
        })
    }

    /// The report a person reads.
    pub(crate) fn to_text(&self) -> String {
        let mut out =
            format!("Live test of {}\n\nFake secrets seen leaving this Mac\n", self.title());
        for &secret in &self.planted {
            let mut found = self.findings(secret, true).peekable();
            if found.peek().is_none() {
                let _ = writeln!(out, "  {}: not seen in what could be read", secret.words());
                continue;
            }
            let _ = writeln!(out, "  {}:", secret.words());
            for (host, path, found) in found {
                let _ = writeln!(
                    out,
                    "    {}{}\n      {}, {}",
                    named(host),
                    path.path,
                    found.words(),
                    plural(
                        found.times,
                        if path.kind == Kind::Http { "request" } else { "connection" }
                    ),
                );
            }
        }
        if !self.not_read.refused.is_empty() {
            let hosts: Vec<&str> = self.not_read.refused.keys().map(String::as_str).collect();
            let _ = writeln!(
                out,
                "\nNot readable, so it is not known what the app sends there:\n  {}",
                hosts.join("\n  "),
            );
        }
        out.push_str("\nWhere the app sent data\n");
        let mut any = false;
        for host in &self.hosts {
            let sent = || host.paths.iter().filter(|path| path.delivered);
            if sent().next().is_none() {
                continue;
            }
            any = true;
            let bytes = sent().fold(0, |sum: u64, path| sum.saturating_add(path.bytes));
            let _ = writeln!(out, "  {}: {}", named(host), plural(bytes, "byte"));
            for path in sent() {
                let _ = writeln!(out, "    {}", path.words());
            }
        }
        if !any {
            out.push_str("  nowhere that could be read\n");
        }
        let lost: Vec<String> = self
            .hosts
            .iter()
            .flat_map(|host| host.paths.iter().map(move |path| (host, path)))
            .filter(|(_, path)| !path.delivered)
            .map(|(host, path)| format!("  {}: {}\n", named(host), path.words()))
            .collect();
        if !lost.is_empty() {
            out.push_str("\nTried to send, but no connection to the server came about\n");
            out.extend(lost);
        }
        out.push_str("\nNot read\n");
        for line in self.gaps() {
            let _ = writeln!(out, "  - {line}");
        }
        let _ = write!(
            out,
            "\n{BYTES}\
             A secret that was not seen may still have been sent: in something listed under\n\
             \"Not read\", encrypted, hashed or written in another encoding, later, or by another\n\
             way of using the app.\n",
        );
        out
    }

    /// What was not read, one line each.
    fn gaps(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.not_read.incomplete {
            lines.push(String::from(
                "the recording is not complete: the recorder stopped early or failed on a part of it",
            ));
        }
        if self.not_read.cut_short {
            lines.push(String::from(
                "the app or a helper of it was still running when the run ended, and was stopped: \
                 what it had yet to send is not known",
            ));
        }
        lines.push(String::from(
            "the recording ends with the run, at most a few seconds after the app quits: what a \
             helper sends later is missed",
        ));
        if self.not_read.app_failed {
            lines.push(String::from(
                "the app ended with an error: it may have sent less than it does when it works",
            ));
        }
        for (host, &times) in &self.not_read.refused {
            lines.push(format!(
                "{host}: not readable, because the app refused the run's certificate for {}. \
                 What it sends there is not known. Programs built with Go 1.26 or older always \
                 do this on a Mac, and so do apps that accept only certificates of their own",
                plural(times, "connection"),
            ));
        }
        for host in &self.hosts {
            for path in &host.paths {
                for reason in &path.unread {
                    lines.push(format!("{}{}: {}", host.host, path.path, reason.words()));
                }
            }
        }
        for (host, &times) in &self.not_read.silent {
            lines.push(format!(
                "{host}: {} opened and closed with nothing sent, which an app that checks \
                 certificates itself also does",
                plural(times, "connection"),
            ));
        }
        for (host, &times) in &self.not_read.unreachable {
            lines.push(format!(
                "{host}: the server could not be reached for {}, so the app had nobody to send to",
                plural(times, "connection"),
            ));
        }
        match &self.not_read.around {
            None => lines.push(String::from(
                "whether the app also connected without the proxy could not be checked: lsof was \
                 not found",
            )),
            Some(around) => {
                for address in around {
                    lines.push(format!(
                        "{address}: the app was connected to this address without the proxy"
                    ));
                }
                lines.push(String::from(
                    "connections without the proxy are looked for once a second, in the app and \
                     the helpers it started itself: a shorter one is missed",
                ));
            }
        }
        lines.push(String::from(
            "what macOS does for the app in processes of its own is not seen, however long it \
             lasts: the connections of a WebKit window, transfers in the background, and \
             programs the app had macOS open. They may have sent data, and may still be running",
        ));
        lines.push(String::from(
            "data in an encoding this program does not know is not recognised, and is listed only \
             when its bytes look random: a secret written that way is missed",
        ));
        lines
    }

    /// What to say of a host nothing was seen going to: `words`, unless the
    /// app refused to be read there.
    fn none_seen<'a>(&self, host: &str, words: &'a str) -> &'a str {
        if self.not_read.refused.contains_key(host) { "not readable" } else { words }
    }

    /// Bytes and secrets by host, of what reached a server.
    fn by_host(&self) -> BTreeMap<&str, (u64, u64)> {
        let mut hosts = BTreeMap::new();
        for host in &self.hosts {
            for path in host.paths.iter().filter(|path| path.delivered) {
                let (requests, bytes) = hosts.entry(host.host.as_str()).or_insert((0, 0));
                count(requests, path.requests);
                count(bytes, path.bytes);
            }
        }
        hosts
    }

    /// Requests that held `secret`, by host.
    fn holding(&self, secret: Secret) -> BTreeMap<&str, u64> {
        let mut hosts = BTreeMap::new();
        for (host, _, found) in self.findings(secret, true) {
            count(hosts.entry(host.host.as_str()).or_default(), found.times);
        }
        hosts
    }
}

impl Found {
    fn words(&self) -> String {
        let mut words = String::from(self.place.words());
        if !self.whole {
            words.push_str(", part of it");
        }
        if !self.through.is_empty() {
            let through: Vec<&str> = self.through.iter().map(|encoding| encoding.words()).collect();
            let _ = write!(words, ", under {}", through.join(", then "));
        }
        words
    }
}

impl PathSeen {
    fn words(&self) -> String {
        let (name, noun) = match self.kind {
            Kind::Http => (self.path.as_str(), "request"),
            Kind::Websocket => (self.path.as_str(), "WebSocket message"),
            Kind::Raw => ("a protocol of its own", "connection"),
        };
        let mut words =
            format!("{name}  {}, {}", plural(self.requests, noun), plural(self.bytes, "byte"));
        let mut secrets: Vec<&str> = self.found.iter().map(|found| found.secret.id()).collect();
        secrets.dedup();
        if !secrets.is_empty() {
            let _ = write!(words, ", with {}", secrets.join(", "));
        }
        words
    }
}

fn named(host: &Host) -> String {
    match &host.company {
        Some(company) => format!("{} [{}]", host.host, clean(company)),
        None => host.host.clone(),
    }
}

fn plural(count: u64, noun: &str) -> String {
    if count == 1 { format!("1 {noun}") } else { format!("{count} {noun}s") }
}

/// Text from a file or a command line, safe to print on one line.
fn clean(text: &str) -> String {
    xs_model::text::clean(text, 80)
}

/// Reads a saved report.
pub(crate) fn load(path: &Path) -> Result<Report> {
    let fail = |error: String| format!("cannot read {}: {error}", path.display());
    let size = std::fs::metadata(path).map_err(|error| fail(error.to_string()))?.len();
    if size > MAX_REPORT_BYTES {
        return Err(fail(String::from("it is too large for a report of a run")));
    }
    let bytes = std::fs::read(path).map_err(|error| fail(error.to_string()))?;
    let report: Report = serde_json::from_slice(&bytes)
        .map_err(|_| fail(String::from("it is no report of a run")))?;
    if report.schema != SCHEMA {
        return Err(fail(format!("its format is not {SCHEMA}")));
    }
    Ok(report)
}

/// Two runs side by side.
pub(crate) fn compare(first: &Report, second: &Report) -> String {
    let mut out = format!("First:  {}\nSecond: {}\n", first.title(), second.title());
    if first.app != second.app {
        out.push_str("These are not the same app and version: a difference may come from that.\n");
    }
    for &secret in &first.planted {
        let _ = writeln!(out, "\n{}", secret.words());
        let (one, two) = (first.holding(secret), second.holding(secret));
        let hosts = keys(&one, &two);
        if hosts.is_empty() {
            out.push_str("  not seen in what could be read of either run\n");
        }
        for host in hosts {
            let seen = |report: &Report, run: &BTreeMap<&str, u64>| match run.get(host) {
                Some(&times) => format!(
                    "seen {}",
                    if times == 1 { String::from("once") } else { format!("{times} times") }
                ),
                None => String::from(report.none_seen(host, "not seen")),
            };
            let (one, two) = (seen(first, &one), seen(second, &two));
            let _ = writeln!(out, "  {}: {one}, then {two}", clean(host));
        }
    }
    out.push_str("\nBytes\n");
    let (one, two) = (first.by_host(), second.by_host());
    for host in keys(&one, &two) {
        let sent = |report: &Report, run: &BTreeMap<&str, (u64, u64)>| match run.get(host) {
            Some(&(requests, bytes)) => format!("{bytes} in {requests}"),
            None => String::from(report.none_seen(host, "none seen")),
        };
        let (one, two) = (sent(first, &one), sent(second, &two));
        let _ = writeln!(out, "  {}: {one}, then {two}", clean(host));
    }
    let _ = write!(out, "\n{BYTES}");
    for (name, run) in [("first", first), ("second", second)] {
        let _ = writeln!(out, "\nNot read in the {name} run");
        for line in run.gaps() {
            let _ = writeln!(out, "  - {}", xs_model::text::clean(&line, 400));
        }
    }
    out.push_str(
        "\n\"Not seen\" is not \"not sent\": see what was not read. Two runs are only alike when\n\
         the same was done in both, and an app may send later what it gathered.\n",
    );
    out
}

fn keys<'a, V>(one: &BTreeMap<&'a str, V>, two: &BTreeMap<&'a str, V>) -> Vec<&'a str> {
    let mut keys: Vec<&str> = one.keys().chain(two.keys()).copied().collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(label: &str, events: &str) -> Report {
        let mut tally = Tally::new(&[]);
        for line in events.lines() {
            tally.add(serde_json::from_str(line).unwrap());
        }
        let pack = names::rule_pack().unwrap();
        let matchers = Matchers::build(&pack).unwrap();
        tally.finish(App::default(), Some(String::from(label)), None, &matchers)
    }

    const ON: &str = r#"{"sent":{"host":"us.i.posthog.com","path":"/batch","kind":"http","requests":1,"bytes":90,"delivered":true,"found":[{"secret":"env","place":"body","whole":true,"through":["gzip"]}],"unread":[]}}"#;

    #[test]
    fn what_was_not_seen_is_never_said_to_be_unsent_or_safe() {
        let (mut on, off) = (report("on", ON), report("off", ""));
        on.not_read.around = Some(Vec::new());
        let compared = compare(&on, &off);
        for limit in ["WebKit window", "listed only when its bytes look random"] {
            assert!(on.to_text().contains(limit) && off.to_text().contains(limit), "{limit}");
            assert_eq!(compared.matches(limit).count(), 2, "{limit}: {compared}");
        }
        for text in [on.to_text(), off.to_text(), compared.clone()] {
            assert!(
                text.contains("WebSocket messages after the connection's compression"),
                "{text}"
            );
        }
        assert!(compared.contains("us.i.posthog.com: seen once, then not seen"), "{compared}");
        assert!(compared.contains("us.i.posthog.com: 90 in 1, then none seen"), "{compared}");
        assert!(off.to_text().contains("not seen in what could be read"));
        for text in [on.to_text(), off.to_text(), compared] {
            assert!(text.contains("Not read"), "{text}");
            let claims = text.replace("\"Not seen\" is not \"not sent\"", "").to_lowercase();
            for word in ["not sent", "never sent", "nothing was sent", "clean", "safe", "spies"] {
                assert!(!claims.contains(word), "{word:?} in {text}");
            }
        }
    }

    #[test]
    fn a_host_that_refused_to_be_read_is_never_shown_as_one_that_got_nothing() {
        let refused = report("off", r#"{"refused":{"host":"us.i.posthog.com"}}"#);
        let text = refused.to_text();
        assert!(text.contains("what the app sends there:\n  us.i.posthog.com\n"), "{text}");
        assert!(text.contains("us.i.posthog.com: not readable"), "{text}");
        assert!(text.contains("Go 1.26 or older"), "{text}");
        let compared = compare(&report("on", ON), &refused);
        assert!(compared.contains("us.i.posthog.com: seen once, then not readable"), "{compared}");
        assert!(compared.contains("us.i.posthog.com: 90 in 1, then not readable"), "{compared}");
    }

    #[test]
    fn a_report_is_read_back_as_it_was_written() {
        let on = report("on", ON);
        let back: Report = serde_json::from_str(&on.to_json().unwrap()).unwrap();
        assert_eq!(back.to_text(), on.to_text());
    }

    #[test]
    fn an_event_of_another_shape_is_refused_and_not_passed_on() {
        assert!(serde_json::from_str::<Event>(ON).is_ok());
        let odd = ON.replace("\"gzip\"", "\"text an app sent\"");
        assert!(serde_json::from_str::<Event>(&odd).is_err());
    }
}
