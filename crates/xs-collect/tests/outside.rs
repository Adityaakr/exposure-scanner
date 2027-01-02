//! What a scan reads outside the artifacts: the HTTP cache an app keeps in
//! the home folder, and what an app set up there and in the computer's
//! shared folders to be started without being opened.
//!
//! Every file here is synthetic and built in a temporary folder: the home
//! folder, the root of the disk, the app, its cache entries and the
//! certificates in them. No value is copied from a real machine.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "test code")]

use std::fs;
use std::path::{Path, PathBuf};

use xs_collect::{Device, ScanOptions, ScanOutcome, scan};
use xs_formats::{http_cache, macho_build, x509};
use xs_match::Matchers;
use xs_model::carried::{Carried, CarriedData, DataKind, KindCount};
use xs_model::matcher::Boundary;
use xs_model::pack::{Category, Entity, Layer, LoadedLayer, Rule, Token};
use xs_model::record::{
    Collector, CoverageReason, CoverageStatus, EdgeRecord, EdgeType, Grade, ItemState, ObjectKind,
    Record, Region, Scope, SubjectKind, V1, declared,
};
use xs_model::report::AlsoRead;
use xs_model::{EvidenceSet, MatcherKind, Pack, Sha256Digest};

const CACHE: &str = "Library/Application Support/Example/Cache/Cache_Data";
/// The place a record names for the cache of any partition.
const PARTITION_CACHE: &str =
    "Library/Application Support/Example/Partitions/<partition>/Cache/Cache_Data";
const ID_A: &str = "abcdefghijklmnopabcdefghijklmnop";
const ID_B: &str = "ponmlkjihgfedcbaponmlkjihgfedcba";

/// The names of the fingerprint fields of the made-up beacon.
const BEACON_NAMES: [&str; 6] = ["fa", "fb", "fc", "fd", "fe", "ff"];

fn tokens(literals: &[&str], at: Boundary) -> Vec<Token> {
    literals.iter().map(|lit| Token { lit: (*lit).into(), at, alone: true }).collect()
}

fn category(id: &str) -> Category {
    Category { id: id.into(), name: id.into(), headline: false }
}

/// A pack with one fraud-detection vendor, recognised by its host and by
/// the shape of its beacon, and one delivery network.
fn pack() -> Pack {
    let vendor = Rule {
        id: "sdk/riskcheck".into(),
        name: "Riskcheck".into(),
        entity: Some("riskcheck".into()),
        category: "fraud_detection".into(),
        sources: vec!["https://riskcheck.example/docs".into()],
        notes: vec![],
        matchers: [
            (MatcherKind::CacheHost, tokens(&["riskcheck.example.net"], Boundary::Host)),
            (MatcherKind::CacheParam, tokens(&BEACON_NAMES, Boundary::Exact)),
        ]
        .into(),
        min_distinct: [(MatcherKind::CacheParam, 4)].into(),
        carried: [
            (DataKind::AccountId, &["acct"][..]),
            (DataKind::PageTitle, &["title"]),
            (DataKind::PageAddress, &["page"]),
            (DataKind::Screen, &["fa", "fb"]),
        ]
        .map(|(kind, names)| CarriedData {
            kind,
            names: names.iter().map(|name| (*name).into()).collect(),
            about: "What the made-up script puts there.".into(),
        })
        .into(),
    };
    let network = Rule {
        id: "sdk/fastnet".into(),
        name: "Fastnet".into(),
        entity: None,
        category: "content_delivery".into(),
        sources: vec!["https://fastnet.example/docs".into()],
        notes: vec![],
        matchers: [(MatcherKind::CacheDelivery, tokens(&["fastnet.example.org"], Boundary::Host))]
            .into(),
        min_distinct: Default::default(),
        carried: vec![],
    };
    let layer = Layer {
        format: V1,
        fixes: xs_model::fix::Fixes::default(),
        layer: "core".into(),
        version: 1,
        license: "CC-BY-4.0".into(),
        categories: ["fraud_detection", "content_delivery", "cloaked_host", "component"]
            .map(category)
            .into(),
        entities: vec![Entity {
            id: "riskcheck".into(),
            name: "Riskcheck, Inc.".into(),
            parent: None,
            website: "https://riskcheck.example/".into(),
            team_ids: vec![],
            app_ids: vec![],
            domains: vec!["example.net".into()],
            sources: vec!["https://riskcheck.example/legal".into()],
        }],
        rules: vec![vendor, network],
    };
    Pack::new(vec![LoadedLayer { layer, sha256: Sha256Digest::of(b"") }]).unwrap()
}

fn write(path: &Path, bytes: impl AsRef<[u8]>) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

/// A machine: a home folder, the root of a disk, and one app on it.
struct Machine {
    _dir: tempfile::TempDir,
    home: PathBuf,
    root: PathBuf,
    app: PathBuf,
    /// Apps installed beside the first.
    others: Vec<PathBuf>,
    entries: u64,
}

/// Writes the property list and the executable of a bundle at `app`.
fn bundle(app: &Path, id: &str, name: &str, executable: &str, extra: &str) {
    write(
        &app.join("Contents/Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{id}</string>
<key>CFBundleShortVersionString</key><string>1.2.3</string>
<key>CFBundleName</key><string>{name}</string>
<key>CFBundleExecutable</key><string>{executable}</string>
{extra}
</dict></plist>"#
        ),
    );
    write(&app.join("Contents/MacOS").join(executable), b"#!/bin/sh\n");
}

impl Machine {
    fn new() -> Self {
        Self::with_plist("")
    }

    fn with_plist(extra: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        // The real path: a program named by a job file is compared with it.
        let base = fs::canonicalize(dir.path()).unwrap();
        let (home, root) = (base.join("home"), base.join("root"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&root).unwrap();
        let app = root.join("Applications/Example.app");
        bundle(&app, "com.example.app", "Example", "Example", extra);
        Self { _dir: dir, home, root, app, others: Vec::new(), entries: 0 }
    }

    /// Installs another app at `place` below the root of the disk, and
    /// returns where.
    fn install(&mut self, place: &str, id: &str, name: &str, executable: &str) -> PathBuf {
        let app = self.root.join(place);
        bundle(&app, id, name, executable, "");
        self.others.push(app.clone());
        app
    }

    /// The machine with only the apps installed beside the first.
    fn without_the_first(mut self) -> Self {
        self.app = self.others.remove(0);
        self
    }

    /// Adds one cache entry to the folder at `place` below the home folder.
    fn entry_in(&mut self, place: &str, entry: &http_cache::build::Entry<'_>) {
        self.entries += 1;
        let name = format!("{:016x}_0", self.entries);
        write(&self.home.join(place).join(name), entry.file());
    }

    fn entry(&mut self, entry: &http_cache::build::Entry<'_>) {
        self.entry_in(CACHE, entry);
    }

    fn scan_with(&self, app_cache: bool, installed_items: bool) -> ScanOutcome {
        let pack = pack();
        let apps: Vec<PathBuf> = std::iter::once(&self.app).chain(&self.others).cloned().collect();
        scan(
            &apps,
            &Matchers::build(&pack).unwrap(),
            ScanOptions {
                threads: 2,
                app_cache,
                installed_items,
                device: Some(Device { home: Some(&self.home), root: &self.root }),
                ..ScanOptions::default()
            },
        )
        .unwrap()
    }

    fn scan_for_titles(&self) -> ScanOutcome {
        let pack = pack();
        let apps: Vec<PathBuf> = std::iter::once(&self.app).chain(&self.others).cloned().collect();
        scan(
            &apps,
            &Matchers::build(&pack).unwrap(),
            ScanOptions {
                threads: 2,
                app_cache: true,
                titles: true,
                device: Some(Device { home: Some(&self.home), root: &self.root }),
                ..ScanOptions::default()
            },
        )
        .unwrap()
    }

    fn cache(&self) -> EvidenceSet {
        self.scan_with(true, false).evidence
    }

    fn items(&self) -> EvidenceSet {
        self.scan_with(false, true).evidence
    }
}

fn answered<'a>(
    key: &'a str,
    certificates: &'a [&'a [u8]],
    aliases: Option<&'a [&'a str]>,
) -> http_cache::build::Entry<'a> {
    http_cache::build::Entry {
        key,
        body: b"<html>never read</html>",
        certificates,
        aliases,
        vary: true,
        times: (0, 0),
    }
}

fn edges(evidence: &EvidenceSet, collector: Collector) -> Vec<&EdgeRecord> {
    evidence
        .iter()
        .filter_map(|(_, record)| match record {
            Record::Edge(edge) if edge.collector == collector => Some(edge),
            _ => None,
        })
        .collect()
}

/// `(collector's reason, place, count)` of every coverage record of
/// `collector`.
fn gaps(
    evidence: &EvidenceSet,
    collector: Collector,
) -> Vec<(CoverageStatus, CoverageReason, Option<String>, u32)> {
    evidence
        .iter()
        .filter_map(|(_, record)| match record {
            Record::Coverage(gap) if gap.collector == collector => Some((
                gap.status,
                gap.reason,
                gap.location.as_ref().map(|place| place.as_str().to_owned()),
                gap.count,
            )),
            _ => None,
        })
        .collect()
}

/// The beacon of the screenshot, recreated with made-up values: a host
/// under the app's own domain, a numbered image, and a query string of
/// device fields.
const BEACON: &str = "1/0/https://s-cdn.example.com/images/901578.gif?fa=1920&fb=1080&fc=Europe%2FBerlin&fd=8&fe=MacIntel&ff=deadbeef&page=https%3A%2F%2Fexample.com%2Fprivate%2Fdocument-title&z=z";

#[test]
fn a_third_party_behind_the_app_s_own_host_is_found_with_its_proof() {
    let mut machine = Machine::new();
    let certificate =
        x509::build::certificate(Some("Riskcheck, Inc."), Some("b-0.riskcheck.example.net"));
    let aliases = ["b-0.riskcheck.example.net", "s-cdn.example.com"];
    for _ in 0..3 {
        machine.entry(&answered(BEACON, &[&certificate], Some(&aliases)));
    }
    let outcome = machine.scan_with(true, false);
    assert_eq!((outcome.stats.cached_apps, outcome.stats.cache_entries), (1, 3));
    let found = edges(&outcome.evidence, Collector::MacosHttpCache);
    for edge in &found {
        assert_eq!(edge.edge, EdgeType::Channel);
        assert_eq!(edge.grade, Grade::Contacts);
        assert_eq!(edge.subject.id, "com.example.app");
        assert_eq!(edge.proof.location.as_str(), CACHE);
        assert_eq!(edge.proof.region, Region::HttpCache);
        assert_eq!(edge.proof.scope, Scope::Resource);
    }
    let mut told: Vec<_> = found
        .iter()
        .map(|edge| {
            (
                edge.object.kind,
                edge.object.id.as_str(),
                edge.proof.matcher,
                edge.proof.token.as_str(),
                edge.proof.count,
                edge.proof.example.as_deref(),
            )
        })
        .collect();
    told.sort();
    assert_eq!(
        told,
        [
            // The vendor, by the alias that answers for the app's host.
            (
                ObjectKind::Sdk,
                "sdk/riskcheck",
                MatcherKind::CacheHost,
                "riskcheck.example.net",
                3,
                Some("b-0.riskcheck.example.net"),
            ),
            // The vendor, by the shape of the beacon: the host is the app's
            // own, so it is named, with the shape of the path.
            (
                ObjectKind::Sdk,
                "sdk/riskcheck",
                MatcherKind::CacheParam,
                "fa",
                3,
                Some("s-cdn.example.com/images/<n>.gif"),
            ),
            // The domain behind the app's own host, by the two names the
            // cache stored for that host.
            (
                ObjectKind::Host,
                "example.net",
                MatcherKind::CacheAlias,
                "s-cdn.example.com",
                3,
                Some("b-0.riskcheck.example.net"),
            ),
            (
                ObjectKind::Host,
                "example.net",
                MatcherKind::CacheCertificate,
                "s-cdn.example.com",
                3,
                Some("b-0.riskcheck.example.net (Riskcheck, Inc.)"),
            ),
        ]
    );
    assert!(
        found
            .iter()
            .filter(|edge| edge.object.kind == ObjectKind::Host)
            .all(|edge| edge.rule == declared::CLOAKED_HOST)
    );
    assert!(gaps(&outcome.evidence, Collector::MacosHttpCache).is_empty());
}

/// No value of a query parameter, no page address or title, no cookie and
/// nothing of a body may reach a record: what the screenshot's beacon
/// carried about the person stays where it was.
#[test]
fn nothing_of_what_a_request_carried_reaches_a_record() {
    let mut machine = Machine::new();
    let certificate =
        x509::build::certificate(Some("Riskcheck, Inc."), Some("b-0.riskcheck.example.net"));
    machine.entry(&answered(
        BEACON,
        &[&certificate],
        Some(&["b-0.riskcheck.example.net", "s-cdn.example.com"]),
    ));
    let evidence = machine.cache();
    assert!(!edges(&evidence, Collector::MacosHttpCache).is_empty());
    let stored = serde_json::to_string(&evidence).unwrap();
    for secret in [
        "901578",
        "1920",
        "1080",
        "Berlin",
        "MacIntel",
        "deadbeef",
        "document-title",
        "private",
        "never read",
        "set-cookie",
        "session=",
        // The name of the field: the report has the kind of data instead.
        "\"page\"",
    ] {
        assert!(!stored.contains(secret), "{secret} reached a record: {stored}");
    }
    assert!(!stored.contains(machine.home.to_str().unwrap()));
}

/// A host is counted once for the app, in however many caches it is, and not
/// when any answer of it led to a rule.
#[test]
fn hosts_no_rule_names_are_counted_once_each() {
    let mut machine = Machine::new();
    let partition = "Library/Application Support/Example/Partitions/someone/Cache/Cache_Data";
    for key in ["1/0/https://a.one.example.org/x", "1/0/https://a.one.example.org/y"] {
        machine.entry(&answered(key, &[], None));
        machine.entry_in(partition, &answered(key, &[], None));
    }
    machine.entry_in(partition, &answered("1/0/https://two.example.org/", &[], None));
    let aliased = Some(&["x.riskcheck.example.net"][..]);
    machine.entry(&answered("1/0/https://three.example.org/a", &[], aliased));
    machine.entry_in(partition, &answered("1/0/https://three.example.org/b", &[], None));
    // The app's own.
    machine.entry(&answered("1/0/https://www.example.com/", &[], None));
    let (status, reason) = (CoverageStatus::Unrecognized, CoverageReason::UnlistedHost);
    let evidence = machine.cache();
    assert_eq!(gaps(&evidence, Collector::MacosHttpCache), [(status, reason, None, 2)]);
    assert!(!serde_json::to_string(&evidence).unwrap().contains("example.org"));
}

/// A publisher's website is often under another domain than its app id
/// spells. The signature names it.
#[test]
fn a_domain_the_signature_names_is_the_app_s_own() {
    let mut machine = Machine::new();
    let hidden = Some(&["collector.example.net"][..]);
    machine.entry(&answered("1/0/https://metrics.example.org/x.js", &[], hidden));
    machine.entry(&answered("1/0/https://login.riskcheck.example.net/", &[], hidden));
    // From one domain of the app's own to another: nobody else answers.
    let own = Some(&["edge.example.com"][..]);
    machine.entry(&answered("1/0/https://www.example.org/", &[], own));
    let cloaked = |machine: &Machine| -> Vec<(String, String)> {
        edges(&machine.cache(), Collector::MacosHttpCache)
            .into_iter()
            .filter(|edge| edge.object.kind == ObjectKind::Host)
            .map(|edge| (edge.proof.token.clone(), edge.object.id.clone()))
            .collect()
    };
    assert!(cloaked(&machine).is_empty());
    // A sign-in service's domain is named too, and is not the app's.
    let list = "<plist version=\"1.0\"><dict>\
                <key>com.apple.developer.associated-domains</key><array>\
                <string>applinks:example.org</string>\
                <string>webcredentials:riskcheck.example.net</string></array></dict></plist>";
    let parts = [macho_build::entitlements_part(list)];
    let signature = macho_build::signature_with("com.example.app", None, &parts);
    write(
        &machine.app.join("Contents/MacOS/Example"),
        macho_build::Binary::new().signature(&signature).build(),
    );
    assert_eq!(cloaked(&machine), [("metrics.example.org".into(), "example.net".into())]);
}

/// A moment of the last days of 2026, in Chromium's count: microseconds
/// since 1601.
const fn december(day: u64) -> u64 {
    // 2026-12-01 00:00 UTC is 1,796,083,200 seconds after 1970.
    (1_796_083_200 + 11_644_473_600 + (day - 1) * 86_400 + 3_661) * 1_000_000
}

/// The made-up beacon with `query` after the fields every one of them has.
fn request(query: &str) -> String {
    format!("1/0/https://s-cdn.example.com/images/7.gif?fc=1&fd=2&fe=3&ff=4&{query}")
}

/// What the one record of the beacon says the requests carried.
fn carried(evidence: &EvidenceSet) -> Vec<Carried> {
    edges(evidence, Collector::MacosHttpCache)
        .into_iter()
        .filter_map(|edge| edge.proof.carried.clone())
        .collect()
}

#[test]
fn the_kinds_of_data_requests_carried_are_counted_as_filled_empty_or_not_there() {
    let mut machine = Machine::new();
    for (query, times) in [
        ("acct=4711&title=&fa=1920&fb=", (december(9), december(9) + 5)),
        ("acct=4711&title=Trip%20to%20Rome&fa=&fb=", (december(3), december(3) + 5)),
        ("acct=4711&page=%2Finbox&new=1&newer=2", (december(20), december(20) + 5)),
        // Not one of these moments can be trusted: none, one before there
        // was such a cache, and one after its own answer.
        ("acct=", (0, 0)),
        ("x=1", (1, 2)),
        ("x=1", (december(30), december(1))),
    ] {
        let key = request(query);
        let entry = http_cache::build::Entry { times, ..answered(&key, &[], None) };
        machine.entry(&entry);
    }
    let count = |kind, filled, empty| KindCount { kind, filled, empty };
    assert_eq!(
        carried(&machine.cache()),
        [Carried {
            requests: 6,
            first: Some("2026-12-03".parse().unwrap()),
            last: Some("2026-12-20".parse().unwrap()),
            undated: 3,
            kinds: vec![
                count(DataKind::AccountId, 3, 1),
                count(DataKind::PageTitle, 1, 1),
                count(DataKind::PageAddress, 1, 0),
                // One of its two fields filled is enough.
                count(DataKind::Screen, 1, 1),
            ],
            // `fc`, `fd`, `fe`, `ff`, `new` and `newer`.
            unexplained: 6,
        }]
    );
}

/// A request that was cut does not say what it did not carry, so it is
/// counted as a request and not among those whose fields are.
#[test]
fn a_request_too_long_to_read_to_its_end_is_not_counted_as_lacking_a_field() {
    let mut machine = Machine::new();
    let long = request(&format!("x={}&title=Rome", "y".repeat(http_cache::MAX_KEY_BYTES)));
    machine.entry(&answered(&long, &[], None));
    let evidence = machine.cache();
    assert_eq!(edges(&evidence, Collector::MacosHttpCache).len(), 1);
    assert!(carried(&evidence).is_empty());
    machine.entry(&answered(&request("acct=1"), &[], None));
    let evidence = machine.cache();
    let found = edges(&evidence, Collector::MacosHttpCache);
    assert_eq!(found[0].proof.count, 2);
    assert_eq!(carried(&evidence)[0].requests, 1);
}

/// Titles leave a scan only when they were asked for, by their own way: the
/// evidence is the same either way and holds none.
#[test]
fn titles_are_handed_over_only_when_asked_for_and_are_in_no_record() {
    let mut machine = Machine::new();
    for query in ["acct=4711&title=Trip%20to%20Rome", "acct=4711&title=Trip%20to%20Rome", "title="]
    {
        machine.entry(&answered(&request(query), &[], None));
    }
    let (quiet, asked) = (machine.scan_with(true, false), machine.scan_for_titles());
    assert!(quiet.titles.is_empty());
    assert_eq!(asked.titles.len(), 1);
    assert_eq!((asked.titles[0].rule.as_str(), asked.titles[0].requests), ("sdk/riskcheck", 3));
    assert_eq!(asked.titles[0].titles, [("Trip to Rome".to_owned(), 2)].into());
    // Not even the form for a programmer's log says what a title is.
    assert!(!format!("{:?}", asked.titles).contains("Rome"));
    let stored = serde_json::to_string(&asked.evidence).unwrap();
    assert_eq!(stored, serde_json::to_string(&quiet.evidence).unwrap());
    assert!(!stored.contains("Rome") && !stored.contains("4711"), "{stored}");
}

/// Installs of one app share its data folder: each request in it is counted
/// once, for an identical copy and for another build. A folder that only
/// one of the installs declares the name of is still read for its titles.
#[test]
fn titles_in_a_folder_that_installs_of_one_app_share_are_handed_over_once() {
    let mut machine = Machine::new();
    let partition = "Library/Application Support/Example/Partitions/one/Cache/Cache_Data";
    let renamed = "Library/Application Support/Example Next/Cache/Cache_Data";
    for (place, title) in [(CACHE, "Rome"), (CACHE, "Rome"), (partition, "Oslo"), (renamed, "Bern")]
    {
        machine.entry_in(place, &answered(&request(&format!("title={title}")), &[], None));
    }
    machine.install("Applications/Copy/Example.app", "com.example.app", "Example", "Example");
    let older =
        machine.install("Applications/Old/Example.app", "com.example.app", "Example", "Example");
    write(&older.join("Contents/Resources/notes.txt"), b"an older build");
    machine.install("Applications/Next.app", "com.example.app", "Example Next", "Example");

    let outcome = machine.scan_for_titles();
    let mut told: Vec<(&str, u32)> = outcome
        .titles
        .iter()
        .flat_map(|one| one.titles.iter().map(|(title, count)| (title.as_str(), *count)))
        .collect();
    told.sort_unstable();
    assert_eq!(told, [("Bern", 1), ("Oslo", 1), ("Rome", 2)]);
    assert_eq!(outcome.titles.iter().map(|one| one.requests).sum::<u32>(), 4);
}

#[test]
fn the_cache_is_read_only_when_the_scan_is_asked_to() {
    let mut machine = Machine::new();
    machine.entry(&answered("1/0/https://x.riskcheck.example.net/v1/collect", &[], None));
    let quiet = machine.scan_with(false, false);
    assert!(edges(&quiet.evidence, Collector::MacosHttpCache).is_empty());
    assert_eq!((quiet.stats.cached_apps, quiet.stats.cache_entries), (0, 0));
    assert_eq!(edges(&machine.cache(), Collector::MacosHttpCache).len(), 1);
}

/// An app that shows web pages caches what its user looked at. A host that
/// no rule names and that is not the app's own is counted and forgotten.
#[test]
fn hosts_that_are_neither_a_rule_s_nor_the_app_s_own_are_never_recorded() {
    let mut machine = Machine::new();
    let certificate =
        x509::build::certificate(Some("Somebody Else Ltd"), Some("edge.elsewhere.example"));
    machine.entry(&answered(
        "1/0/https://intranet.private-employer.example/payroll/2026/report.pdf?employee=4711",
        &[&certificate],
        Some(&["edge.elsewhere.example", "intranet.private-employer.example"]),
    ));
    // The same beacon on a host that is not the app's: the vendor is found
    // by the shape, and the host is not named.
    machine.entry(&answered(
        "1/0/https://s.some-shop.example/images/7.gif?fa=1&fb=2&fc=3&fd=4",
        &[],
        None,
    ));
    let outcome = machine.scan_with(true, false);
    assert_eq!(outcome.stats.cache_entries, 2);
    let found = edges(&outcome.evidence, Collector::MacosHttpCache);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].proof.matcher, MatcherKind::CacheParam);
    assert_eq!(found[0].proof.example.as_deref(), Some("/images/<n>.gif"));
    // How many is said, of those no rule explains.
    let (status, reason) = (CoverageStatus::Unrecognized, CoverageReason::UnlistedHost);
    assert_eq!(gaps(&outcome.evidence, Collector::MacosHttpCache), [(status, reason, None, 1)]);
    let stored = serde_json::to_string(&outcome.evidence).unwrap();
    for private in ["private-employer", "payroll", "elsewhere", "Somebody", "some-shop", "4711"] {
        assert!(!stored.contains(private), "{private}: {stored}");
    }
}

#[test]
fn too_few_names_of_a_beacon_are_no_beacon() {
    let mut machine = Machine::new();
    machine.entry(&answered(
        "1/0/https://s-cdn.example.com/images/1.gif?fa=1&fb=2&fc=3&other=4",
        &[],
        None,
    ));
    assert!(edges(&machine.cache(), Collector::MacosHttpCache).is_empty());
}

#[test]
fn a_delivery_network_is_named_as_one_and_the_host_is_not_called_cloaked() {
    let mut machine = Machine::new();
    let own = x509::build::certificate(Some("Example Corp"), Some("*.example.com"));
    machine.entry(&answered(
        "1/0/https://assets.example.com/app/main.js",
        &[&own],
        Some(&["assets.example.com", "d123.fastnet.example.org"]),
    ));
    // The app's own host under its own name and certificate: nothing to say.
    machine.entry(&answered(
        "1/0/https://api.example.com/v1/me",
        &[&own],
        Some(&["api.example.com"]),
    ));
    let evidence = machine.cache();
    let found = edges(&evidence, Collector::MacosHttpCache);
    assert_eq!(found.len(), 1);
    let edge = found[0];
    assert_eq!((edge.object.kind, edge.object.id.as_str()), (ObjectKind::Sdk, "sdk/fastnet"));
    assert_eq!(edge.proof.matcher, MatcherKind::CacheDelivery);
    assert_eq!(edge.proof.token, "fastnet.example.org");
    assert_eq!(edge.proof.example.as_deref(), Some("d123.fastnet.example.org"));
}

/// `(matcher, object, token, count)` of every record the cache reader made.
fn counts(evidence: &EvidenceSet) -> Vec<(MatcherKind, &str, &str, u32)> {
    let mut counts: Vec<_> = edges(evidence, Collector::MacosHttpCache)
        .into_iter()
        .map(|edge| {
            (
                edge.proof.matcher,
                edge.object.id.as_str(),
                edge.proof.token.as_str(),
                edge.proof.count,
            )
        })
        .collect();
    counts.sort();
    counts
}

/// The count of a record is how many cached answers it is about. A chain of
/// aliases gives one answer several names under one domain, and it is still
/// one answer.
#[test]
fn one_cached_answer_counts_once_however_many_of_its_names_say_the_same() {
    let own = x509::build::certificate(Some("Example Corp"), Some("*.example.com"));

    let mut machine = Machine::new();
    machine.entry(&answered(
        "1/0/https://assets.example.com/app/main.js",
        &[&own],
        Some(&["assets.example.com", "d123.fastnet.example.org", "edge.fastnet.example.org"]),
    ));
    assert_eq!(
        counts(&machine.cache()),
        [(MatcherKind::CacheDelivery, "sdk/fastnet", "fastnet.example.org", 1)]
    );

    let mut machine = Machine::new();
    let network = x509::build::certificate(None, Some("tls.fastnet.example.org"));
    machine.entry(&answered(
        "1/0/https://assets.example.com/app/main.js",
        &[&network],
        Some(&["d123.fastnet.example.org"]),
    ));
    assert_eq!(
        counts(&machine.cache()),
        [(MatcherKind::CacheDelivery, "sdk/fastnet", "fastnet.example.org", 1)]
    );

    let mut machine = Machine::new();
    machine.entry(&answered(
        "1/0/https://t.example.com/collect",
        &[&own],
        Some(&["a.hosted.example.net", "b.hosted.example.net"]),
    ));
    assert_eq!(
        counts(&machine.cache()),
        [(MatcherKind::CacheAlias, "example.net", "t.example.com", 1)]
    );
}

/// By the alias, which says who answers, and by the certificate because the
/// alias agrees with it: the next test has the certificate alone.
#[test]
fn a_host_answered_by_a_party_nobody_lists_is_still_reported() {
    let mut machine = Machine::new();
    let certificate = x509::build::certificate(None, Some("*.unlisted.example.org"));
    machine.entry(&answered(
        "1/0/https://t.example.com/collect",
        &[&certificate],
        Some(&["t.example.com", "edge-7.unlisted.example.org"]),
    ));
    let evidence = machine.cache();
    let found = edges(&evidence, Collector::MacosHttpCache);
    for edge in &found {
        assert_eq!((edge.object.kind, edge.object.id.as_str()), (ObjectKind::Host, "example.org"));
        assert_eq!(edge.proof.token, "t.example.com");
    }
    let mut names: Vec<_> =
        found.iter().map(|edge| (edge.proof.matcher, edge.proof.example.as_deref())).collect();
    names.sort();
    assert_eq!(
        names,
        [
            (MatcherKind::CacheAlias, Some("edge-7.unlisted.example.org")),
            (MatcherKind::CacheCertificate, Some("unlisted.example.org")),
        ]
    );
}

/// A hosting platform puts many customers on one certificate and names it
/// after one of them, so the name alone does not say who answers. Seen in
/// public on 2027-01-02: a status page of one company with a certificate
/// named after another company's.
#[test]
fn a_certificate_alone_does_not_say_who_answers() {
    let other = x509::build::certificate(None, Some("status.other-customer.example"));
    // A name the rule of the service holds, as a shared certificate has it
    // when the service is a customer of the platform too.
    let service =
        x509::build::certificate(Some("Riskcheck, Inc."), Some("status.riskcheck.example.net"));
    let platform = ["status.example.com", "z5s8.pages.example.org"];
    let page = "1/0/https://status.example.com/";

    for (certificate, aliases, expected) in [
        (&other, None, &[][..]),
        (&other, Some(&["status.example.com"][..]), &[]),
        (&other, Some(&platform[..]), &[(MatcherKind::CacheAlias, "example.org")]),
        (&service, Some(&platform[..]), &[(MatcherKind::CacheAlias, "example.org")]),
        // No alias leads anywhere else, and the rule says that the service
        // answers from there: a host that is the service's by its address.
        (&service, None, &[(MatcherKind::CacheCertificate, "example.net")]),
        (
            &service,
            Some(&["status.example.com"][..]),
            &[(MatcherKind::CacheCertificate, "example.net")],
        ),
    ] {
        let mut machine = Machine::new();
        machine.entry(&answered(page, &[certificate], aliases));
        let evidence = machine.cache();
        let found: Vec<(MatcherKind, &str)> = edges(&evidence, Collector::MacosHttpCache)
            .iter()
            .map(|edge| (edge.proof.matcher, edge.object.id.as_str()))
            .collect();
        assert_eq!(found, expected, "{aliases:?}");
    }
}

/// An entry whose fields after the certificate cannot be read still gives
/// its certificate, and the scan says that its aliases are not known
/// instead of passing for a cache that was read to the end. The certificate
/// is a service's that a rule names, since no other counts by itself.
#[test]
fn an_entry_read_only_as_far_as_its_certificate_is_a_coverage_note() {
    let mut machine = Machine::new();
    let certificate = x509::build::certificate(None, Some("b-0.riskcheck.example.net"));
    let aliases = ["t.example.com", "b-0.riskcheck.example.net"];
    let chain: [&[u8]; 1] = [&certificate];
    let entry = answered("1/0/https://t.example.com/collect", &chain, Some(&aliases));
    machine.entry(&entry);
    // The same entry with signed certificate timestamps, a field of
    // varying size that Chromium's `HttpResponseInfo` marks with bit 20 of
    // its flags, between the certificate and the aliases.
    let mut file = entry.file();
    let flags = file.len() - http_cache::EOF_BYTES - entry.stream0().len() + 4;
    file[flags + 2] |= 1 << (20 - 16);
    write(&machine.home.join(CACHE).join("00000000000000ff_0"), &file);

    let outcome = machine.scan_with(true, false);
    assert_eq!(outcome.stats.cache_entries, 2);
    let mut found: Vec<(MatcherKind, &str, u32)> =
        edges(&outcome.evidence, Collector::MacosHttpCache)
            .iter()
            .map(|edge| (edge.proof.matcher, edge.object.id.as_str(), edge.proof.count))
            .collect();
    found.sort();
    assert_eq!(
        found,
        [
            (MatcherKind::CacheHost, "sdk/riskcheck", 1),
            (MatcherKind::CacheAlias, "example.net", 1),
            (MatcherKind::CacheCertificate, "example.net", 2),
        ]
    );
    assert_eq!(
        gaps(&outcome.evidence, Collector::MacosHttpCache),
        [(
            CoverageStatus::Unrecognized,
            CoverageReason::UnsupportedFormat,
            Some(CACHE.to_owned()),
            1
        )]
    );
}

/// What a scan says it read besides the artifacts is what it read: with no
/// macOS app there is nothing to read it for, whatever was asked.
#[test]
fn a_scan_states_that_it_read_outside_the_artifacts_only_when_it_had_an_app_to_read_for() {
    let machine = Machine::new();
    assert_eq!(
        machine.scan_with(true, true).also_read,
        [AlsoRead::InstalledItems, AlsoRead::AppCache]
    );
    assert_eq!(machine.scan_with(true, false).also_read, [AlsoRead::AppCache]);
    assert_eq!(machine.scan_with(false, false).also_read, []);

    let package =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/android/Skeleton.apk");
    let pack = pack();
    let outcome = scan(
        &[package],
        &Matchers::build(&pack).unwrap(),
        ScanOptions {
            threads: 2,
            app_cache: true,
            installed_items: true,
            device: Some(Device { home: Some(&machine.home), root: &machine.root }),
            ..ScanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(outcome.stats.artifacts, 1);
    assert_eq!(outcome.also_read, []);
}

/// An entry a browser wrote, as the oracle for the layout the reader
/// assumes: `tests/fixtures/outside/chrome-131.cache-entry`, which Chrome
/// for Testing 131.0.6778.204 stored for a made-up host served by a local
/// test server (see `tests/fixtures/README.md` for how). What is expected
/// is what the server was set up with: the address asked for, and the
/// certificate `openssl` made, by its subject and its SHA-256 fingerprint.
const BROWSER_WRITTEN: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/fixtures/outside/chrome-131.cache-entry"
));

#[test]
fn an_entry_a_browser_wrote_gives_its_host_and_its_certificate() {
    let file = BROWSER_WRITTEN;
    let span = http_cache::key_span(&file[..http_cache::HEADER_BYTES]).unwrap();
    let request = http_cache::request(&file[..span]).unwrap().unwrap();
    assert_eq!(request.host, "static.cache-fixture.example.com");
    assert_eq!(request.path_shape, "/images/<n>.gif");
    assert_eq!(request.parameters, ["fa", "fb", "fc"]);
    assert!(request.whole);

    let (back, size) =
        http_cache::stream0_span(&file[file.len() - http_cache::EOF_BYTES..]).unwrap();
    let start = file.len() - back;
    let answer = http_cache::answer(&file[start..start + size]).unwrap();
    let certificate = answer.certificate.unwrap();
    assert_eq!(
        Sha256Digest::of(certificate).to_string(),
        "93476d8fcd282f97b98d68aff2772052d930f6e55f92fbfc8579f9c8edcbb3a3"
    );
    let names = x509::names(certificate).unwrap();
    assert_eq!(names.common_name.as_deref(), Some("static.cache-fixture.example.com"));
    assert_eq!(names.organization.as_deref(), Some("Fixture Vendor, Inc."));
    // The response varies on a request header, so the fields after the
    // certificate hold vary data: they were read to their end.
    assert!(!answer.aliases_unread);
    assert_eq!(answer.aliases, [""; 0]);
    // The browser recorded the request on 1 January 2027, 10:25:23 UTC.
    assert_eq!(answer.requested, Some(13_443_272_723_324_249));
}

/// A cache kept as databases, as Chrome for Testing 153 keeps it, holds no
/// entry file: the scan says it has no reader for it instead of reporting
/// a cache it read and found nothing in.
#[test]
fn a_cache_kept_as_databases_is_said_to_be_unread() {
    let machine = Machine::new();
    write(&machine.home.join(CACHE).join("sqldb0"), b"SQLite format 3\0");
    write(&machine.home.join(CACHE).join("index"), b"ignored");
    let outcome = machine.scan_with(true, false);
    assert_eq!(outcome.stats.cache_entries, 0);
    assert_eq!(
        gaps(&outcome.evidence, Collector::MacosHttpCache),
        [(CoverageStatus::Skipped, CoverageReason::UnsupportedFormat, Some(CACHE.to_owned()), 1)]
    );
}

/// The same file in an app's cache folder is read by a scan with nothing
/// set aside.
#[test]
fn a_scan_reads_an_entry_a_browser_wrote_to_its_end() {
    let machine = Machine::new();
    write(&machine.home.join(CACHE).join("843ca296999f3a9e_0"), BROWSER_WRITTEN);
    let outcome = machine.scan_with(true, false);
    assert_eq!((outcome.stats.cached_apps, outcome.stats.cache_entries), (1, 1));
    assert_eq!(gaps(&outcome.evidence, Collector::MacosHttpCache), []);
}

#[test]
fn partitions_are_read_and_what_cannot_be_read_is_said() {
    let mut machine = Machine::new();
    let partition = "Library/Application Support/Example/Partitions/work/Cache/Cache_Data";
    machine.entry_in(partition, &answered("1/0/https://x.riskcheck.example.net/a", &[], None));
    // A damaged entry, an entry cut short, and a file that is no entry.
    write(
        &machine.home.join(CACHE).join("00000000000000aa_0"),
        b"not an entry at all, but long enough to hold a header",
    );
    let whole = answered("1/0/https://x.riskcheck.example.net/b", &[], None).file();
    write(&machine.home.join(CACHE).join("00000000000000ab_0"), &whole[..whole.len() - 7]);
    write(&machine.home.join(CACHE).join("index"), b"ignored");
    write(&machine.home.join(CACHE).join("00000000000000ac_1"), b"a body stream, never opened");
    // The older cache format of another partition.
    write(
        &machine.home.join("Library/Application Support/Example/Partitions/old/Cache/data_0"),
        b"blockfile",
    );

    let outcome = machine.scan_with(true, false);
    let found = edges(&outcome.evidence, Collector::MacosHttpCache);
    assert_eq!(found.len(), 1);
    // The place says that it is a partition, and not which.
    assert_eq!(found[0].proof.location.as_str(), PARTITION_CACHE);
    assert_eq!(outcome.stats.cache_entries, 1);
    let mut told = gaps(&outcome.evidence, Collector::MacosHttpCache);
    told.sort();
    assert_eq!(
        told,
        [
            (
                CoverageStatus::Skipped,
                CoverageReason::UnsupportedFormat,
                Some("Library/Application Support/Example/Partitions/<partition>/Cache".to_owned()),
                1,
            ),
            (CoverageStatus::Unrecognized, CoverageReason::ParseError, Some(CACHE.to_owned()), 2),
        ]
    );
}

/// An app can name a partition after an account or an email address. The
/// name opens the folder and reaches no record. What the partitions hold is
/// then told of one place, so it is added up: equal records would be one,
/// and the count of all but one partition would be lost.
#[test]
fn the_name_of_a_partition_reaches_no_record_and_partitions_are_added_up() {
    let evidence_with = |names: [&str; 5]| {
        let mut machine = Machine::new();
        let support = "Library/Application Support/Example/Partitions";
        let vendor = answered("1/0/https://x.riskcheck.example.net/a", &[], None);
        let own = answered(
            "1/0/https://status.example.com/",
            &[],
            Some(&["hosted.elsewhere.example.org"]),
        );
        let [first, second, damaged, old, older] = names;
        // Two partitions that hold the same, one of them once more.
        for (name, times) in [(first, 1), (second, 2)] {
            for _ in 0..times {
                machine.entry_in(&format!("{support}/{name}/Cache/Cache_Data"), &vendor);
                machine.entry_in(&format!("{support}/{name}/Cache/Cache_Data"), &own);
            }
        }
        // A damaged entry in two of them, and two in the older format.
        for name in [first, damaged] {
            let place = machine.home.join(support).join(name).join("Cache/Cache_Data");
            write(&place.join("00000000000000aa_0"), [0x55; 64]);
        }
        for name in [old, older] {
            write(&machine.home.join(support).join(name).join("Cache/data_0"), b"blockfile");
        }
        let outcome = machine.scan_with(true, false);
        assert_eq!((outcome.stats.cached_apps, outcome.stats.cache_entries), (1, 6));
        assert_eq!(outcome.evidence, machine.scan_with(true, false).evidence);
        outcome.evidence
    };
    let evidence = evidence_with([
        "canary.person@example.test",
        "persist-canary",
        "canary damaged",
        "canary-old",
        "canary-older",
    ]);
    assert!(!format!("{evidence:?}").contains("canary"));
    assert!(!serde_json::to_string(&evidence).unwrap().contains("canary"));

    let mut told: Vec<_> = edges(&evidence, Collector::MacosHttpCache)
        .iter()
        .map(|edge| {
            assert_eq!(edge.proof.location.as_str(), PARTITION_CACHE);
            (edge.object.id.as_str(), edge.proof.token.as_str(), edge.proof.count)
        })
        .collect();
    told.sort_unstable();
    assert_eq!(
        told,
        [("example.org", "status.example.com", 3), ("sdk/riskcheck", "riskcheck.example.net", 3)]
    );
    let mut notes = gaps(&evidence, Collector::MacosHttpCache);
    notes.sort();
    assert_eq!(
        notes,
        [
            (
                CoverageStatus::Skipped,
                CoverageReason::UnsupportedFormat,
                Some(PARTITION_CACHE.trim_end_matches("/Cache_Data").to_owned()),
                2,
            ),
            (
                CoverageStatus::Unrecognized,
                CoverageReason::ParseError,
                Some(PARTITION_CACHE.to_owned()),
                2,
            ),
        ]
    );

    // The evidence is the same whatever the partitions are called, so their
    // names and the order they come in tell nothing either.
    assert_eq!(evidence, evidence_with(["5", "4", "3", "2", "1"]));
}

/// A partition the system refuses is said to be there and unread, without
/// its name.
#[cfg(unix)]
#[test]
fn partitions_the_system_refuses_are_counted_and_not_named() {
    let machine = Machine::new();
    let partitions = machine.home.join("Library/Application Support/Example/Partitions");
    let locked =
        [partitions.join("canary.person@example.test/Cache"), partitions.join("canary-two/Cache")];
    let binds = locked.each_ref().map(|folder| lock(folder, 0o000)) == [true; 2];
    let evidence = binds.then(|| machine.cache());
    for folder in &locked {
        unlock(folder);
    }
    let Some(evidence) = evidence else { return };
    assert!(!format!("{evidence:?}").contains("canary"));
    assert_eq!(
        gaps(&evidence, Collector::MacosHttpCache),
        [(
            CoverageStatus::Skipped,
            CoverageReason::NoPrivilege,
            Some(PARTITION_CACHE.trim_end_matches("/Cache_Data").to_owned()),
            2,
        )]
    );
}

/// A cache folder that is a link is not the app's folder: it is not
/// followed, so nothing in a home folder can point the scan elsewhere.
#[cfg(unix)]
#[test]
fn a_linked_cache_folder_is_not_followed() {
    let mut machine = Machine::new();
    let elsewhere = "Library/Application Support/Other/Cache/Cache_Data";
    machine.entry_in(elsewhere, &answered("1/0/https://x.riskcheck.example.net/a", &[], None));
    let support = machine.home.join("Library/Application Support");
    fs::create_dir_all(support.join("Example")).unwrap();
    std::os::unix::fs::symlink(support.join("Other/Cache"), support.join("Example/Cache")).unwrap();
    let outcome = machine.scan_with(true, false);
    assert!(edges(&outcome.evidence, Collector::MacosHttpCache).is_empty());
    assert_eq!(outcome.stats.cache_entries, 0);
    let skipped = CoverageStatus::Skipped;
    let link = |place: &str| (skipped, CoverageReason::Link, Some(place.to_owned()), 1);
    let place = "Library/Application Support/Example/Cache";
    assert_eq!(gaps(&outcome.evidence, Collector::MacosHttpCache), [link(place)]);

    // The same for the folder below it, and for an entry.
    fs::remove_file(support.join("Example/Cache")).unwrap();
    fs::create_dir(support.join("Example/Cache")).unwrap();
    let (data, other) = (support.join("Example/Cache/Cache_Data"), machine.home.join(elsewhere));
    std::os::unix::fs::symlink(&other, &data).unwrap();
    let place = format!("{place}/Cache_Data");
    let evidence = machine.cache();
    assert!(edges(&evidence, Collector::MacosHttpCache).is_empty());
    assert_eq!(gaps(&evidence, Collector::MacosHttpCache), [link(&place)]);

    fs::remove_file(&data).unwrap();
    fs::create_dir(&data).unwrap();
    let entry = fs::read_dir(&other).unwrap().next().unwrap().unwrap();
    std::os::unix::fs::symlink(entry.path(), data.join(entry.file_name())).unwrap();
    let evidence = machine.cache();
    assert!(edges(&evidence, Collector::MacosHttpCache).is_empty());
    assert_eq!(gaps(&evidence, Collector::MacosHttpCache), [link(&place)]);
}

/// A job file whose name holds a line break or a mark that reorders text is
/// there for the app all the same. No record can carry the name, and a note
/// says that something is there.
#[cfg(unix)]
#[test]
fn a_job_file_whose_name_cannot_be_told_is_counted() {
    let machine = Machine::new();
    let program = machine.app.join("Contents/Helpers/agent");
    for name in ["com.example.agent\n.plist", "com.example.\u{202e}agent.plist"] {
        write(
            &machine.home.join("Library/LaunchAgents").join(name),
            job("com.example.agent", program.to_str().unwrap(), ""),
        );
    }
    let evidence = machine.items();
    assert!(items(&evidence).is_empty());
    assert_eq!(
        gaps(&evidence, Collector::MacosInstalledItems),
        [(CoverageStatus::Skipped, CoverageReason::Unreadable, None, 2)]
    );
}

/// One manifest is one file, however many extensions it lists.
#[cfg(unix)]
#[test]
fn a_manifest_whose_name_cannot_be_told_is_counted_once() {
    let machine = Machine::new();
    let chrome = machine.home.join("Library/Application Support/Google/Chrome");
    write(
        &chrome.join("NativeMessagingHosts/com.example\n.bridge.json"),
        bridge(&machine, &[ID_A, ID_B]),
    );
    let evidence = machine.items();
    assert!(items(&evidence).is_empty());
    assert_eq!(
        gaps(&evidence, Collector::MacosInstalledItems),
        [(CoverageStatus::Skipped, CoverageReason::Unreadable, None, 1)]
    );
}

/// A Native Messaging manifest that lets `extensions` start a program of
/// the machine's first app.
#[cfg(unix)]
fn bridge(machine: &Machine, extensions: &[&str]) -> String {
    let origins: Vec<String> =
        extensions.iter().map(|id| format!("\"chrome-extension://{id}/\"")).collect();
    format!(
        r#"{{"name": "com.example.bridge", "path": "{}", "type": "stdio",
            "allowed_origins": [{}]}}"#,
        machine.app.join("Contents/Helpers/native-host").display(),
        origins.join(", ")
    )
}

/// An app's data folder that was moved to another disk and linked to is not
/// an app without a cache. The same goes for the folder all of them are in,
/// which is said once for the scan.
#[cfg(unix)]
#[test]
fn a_linked_data_folder_is_said_to_be_a_link_and_not_missing() {
    use std::os::unix::fs::symlink;
    let mut machine = Machine::new();
    machine.entry_in(
        "Moved/Example/Cache/Cache_Data",
        &answered("1/0/https://x.riskcheck.example.net/a", &[], None),
    );
    let support = machine.home.join("Library/Application Support");
    fs::create_dir_all(&support).unwrap();
    symlink(machine.home.join("Moved/Example"), support.join("Example")).unwrap();
    let evidence = machine.cache();
    assert!(edges(&evidence, Collector::MacosHttpCache).is_empty());
    let link = |kind, id: &str, place: &str| {
        (kind, id.to_owned(), CoverageReason::Link, Some(place.to_owned()), 1)
    };
    let place = "Library/Application Support";
    assert_eq!(
        item_notes(&evidence),
        [link(SubjectKind::App, "com.example.app", &format!("{place}/Example"))]
    );

    fs::remove_dir_all(&support).unwrap();
    symlink(machine.home.join("Moved"), &support).unwrap();
    assert_eq!(item_notes(&machine.cache()), [link(SubjectKind::Folders, "home", place)]);
}

/// A job file, a helper tool and a manifest that are links, as a manager of
/// settings files makes them, are noted for the app they are named after.
#[cfg(unix)]
#[test]
fn linked_files_outside_the_bundle_are_noted_for_the_app_they_are_named_after() {
    use std::os::unix::fs::symlink;
    let machine = Machine::with_plist(
        "<key>SMPrivilegedExecutables</key><dict><key>org.example.tool</key><string>x</string></dict>",
    );
    let kept = machine.home.join("kept");
    write(&kept, "x");
    let agents = machine.home.join("Library/LaunchAgents");
    let tools = machine.root.join("Library/PrivilegedHelperTools");
    let hosts = machine.home.join("Library/Application Support/Google/Chrome/NativeMessagingHosts");
    for (folder, names) in [
        (&agents, &["com.example.app.agent.plist", "com.other.agent.plist"][..]),
        (&tools, &["org.example.tool", "org.example.unnamed"]),
        (&hosts, &["com.example.app.bridge.json", "com.example.app.note.txt"]),
    ] {
        fs::create_dir_all(folder).unwrap();
        for name in names {
            symlink(&kept, folder.join(name)).unwrap();
        }
    }
    let evidence = machine.items();
    assert!(items(&evidence).is_empty());
    let link = |place: &str| {
        let place = Some(place.to_owned());
        (SubjectKind::App, "com.example.app".to_owned(), CoverageReason::Link, place, 1)
    };
    assert_eq!(
        item_notes(&evidence),
        [
            link(
                "Library/Application Support/Google/Chrome/NativeMessagingHosts/com.example.app.bridge.json"
            ),
            link("Library/LaunchAgents/com.example.app.agent.plist"),
            link("Library/PrivilegedHelperTools/org.example.tool"),
        ]
    );
}

/// Behind a profile or an extension that is a link the extension may well be
/// installed: that is not said either way. The links a running browser keeps
/// beside its profiles hide nothing.
#[cfg(unix)]
#[test]
fn an_extension_behind_a_link_is_not_said_to_be_absent() {
    use std::os::unix::fs::symlink;
    let state = |link: Option<&str>| {
        let machine = Machine::new();
        let chrome = machine.home.join("Library/Application Support/Google/Chrome");
        write(
            &chrome.join("NativeMessagingHosts/com.example.bridge.json"),
            bridge(&machine, &[ID_A]),
        );
        fs::create_dir_all(chrome.join("Default/Extensions")).unwrap();
        symlink("a-host-1234", chrome.join("SingletonLock")).unwrap();
        if let Some(link) = link {
            symlink(&machine.app, chrome.join(link)).unwrap();
        }
        let evidence = machine.items();
        let told = items(&evidence);
        assert_eq!(told.len(), 1);
        (told[0].5, item_notes(&evidence))
    };
    assert_eq!(state(None), (Some(ItemState::ExtensionAbsent), vec![]));
    let note = (
        SubjectKind::Folders,
        "home".to_owned(),
        CoverageReason::Link,
        Some("Library/Application Support/Google/Chrome/*".to_owned()),
        1,
    );
    for link in ["Profile 1".to_owned(), format!("Default/Extensions/{ID_A}")] {
        assert_eq!(state(Some(&link)), (None, vec![note.clone()]), "{link}");
    }
}

/// A browser's folder, or the folder of its manifests, that is a link is
/// noted for the scan. A link of another program is not.
#[cfg(unix)]
#[test]
fn a_linked_browser_folder_is_noted_for_the_scan() {
    use std::os::unix::fs::symlink;
    for (link, count) in
        [("Google", 1), ("Google/Chrome", 1), ("Google/Chrome/NativeMessagingHosts", 1), ("X/y", 0)]
    {
        let machine = Machine::new();
        let support = machine.home.join("Library/Application Support");
        let link = support.join(link);
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(&machine.app, &link).unwrap();
        let notes = item_notes(&machine.items());
        let note = (
            SubjectKind::Folders,
            "home".to_owned(),
            CoverageReason::Link,
            Some("Library/Application Support/*".to_owned()),
            1,
        );
        assert_eq!(notes, vec![note; count], "{}", link.display());
    }
}

fn job(label: &str, program: &str, extra: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>{label}</string>
<key>ProgramArguments</key><array><string>{program}</string><string>--token=not-read</string></array>
{extra}
</dict></plist>"#
    )
}

type Item = (String, String, Region, String, Option<String>, Option<ItemState>);

/// `(permission, key, region, place, example, state)` of every edge of the
/// installed-items collector, sorted.
fn items(evidence: &EvidenceSet) -> Vec<Item> {
    let mut told: Vec<_> = edges(evidence, Collector::MacosInstalledItems)
        .iter()
        .map(|edge| {
            assert_eq!(edge.edge, EdgeType::Access);
            assert_eq!(edge.grade, Grade::Requested);
            assert_eq!(edge.proof.matcher, MatcherKind::InstalledItem);
            assert_eq!(edge.rule, "access/installed-item");
            (
                edge.object.id.clone(),
                edge.proof.token.clone(),
                edge.proof.region,
                edge.proof.location.as_str().to_owned(),
                edge.proof.example.clone(),
                edge.proof.state,
            )
        })
        .collect();
    told.sort();
    told
}

#[test]
fn job_files_that_name_the_app_are_found_and_others_are_passed_over() {
    let machine = Machine::with_plist(
        "<key>SMPrivilegedExecutables</key><dict><key>com.example.helper</key><string>anchor apple</string></dict>",
    );
    let inside = machine.app.join("Contents/Helpers/agent");
    write(
        &machine.home.join("Library/LaunchAgents/com.example.agent.plist"),
        job("com.example.agent", inside.to_str().unwrap(), ""),
    );
    // Another company's agent: it names no scanned app.
    write(
        &machine.home.join("Library/LaunchAgents/com.other.updater.plist"),
        job("com.other.updater", "/Library/Other/updater", ""),
    );
    // A job that says it belongs to the app, whose program is elsewhere.
    write(
        &machine.root.join("Library/LaunchAgents/com.example.shared.plist"),
        job(
            "com.example.shared",
            "/usr/local/libexec/example-agent",
            "<key>AssociatedBundleIdentifiers</key><string>com.example.app</string>",
        ),
    );
    // The helper tool the app's own property list names, and its job.
    write(
        &machine.root.join("Library/LaunchDaemons/com.example.helper.plist"),
        job("com.example.helper", "/Library/PrivilegedHelperTools/com.example.helper", ""),
    );
    write(&machine.root.join("Library/PrivilegedHelperTools/com.example.helper"), b"tool");
    write(&machine.root.join("Library/PrivilegedHelperTools/com.other.helper"), b"tool");

    let evidence = machine.items();
    let told = items(&evidence);
    // Only the file itself says that the second is the app's.
    let row = |permission: &str, key: &str, region, place: &str, example: Option<&str>| {
        (
            permission.to_owned(),
            key.to_owned(),
            region,
            place.to_owned(),
            example.map(str::to_owned),
            place.contains("shared").then_some(ItemState::NamesApp),
        )
    };
    assert_eq!(
        told,
        [
            row(
                "launch-agent",
                "LaunchAgents",
                Region::HomeFolder,
                "Library/LaunchAgents/com.example.agent.plist",
                Some("Contents/Helpers/agent"),
            ),
            row(
                "launch-agent",
                "LaunchAgents",
                Region::SystemFolder,
                "Library/LaunchAgents/com.example.shared.plist",
                Some("com.example.shared"),
            ),
            row(
                "launch-daemon",
                "LaunchDaemons",
                Region::SystemFolder,
                "Library/LaunchDaemons/com.example.helper.plist",
                Some("com.example.helper"),
            ),
            row(
                "privileged-helper",
                "PrivilegedHelperTools",
                Region::SystemFolder,
                "Library/PrivilegedHelperTools/com.example.helper",
                None,
            ),
        ]
    );
    let stored = serde_json::to_string(&evidence).unwrap();
    assert!(!stored.contains("not-read") && !stored.contains("com.other"), "{stored}");
    assert!(!stored.contains(machine.home.to_str().unwrap()));
    assert!(!stored.contains(machine.root.to_str().unwrap()));
    // The helper tool the property list names is a finding of the bundle
    // itself, whatever is installed.
    let shipped: Vec<_> = edges(&evidence, Collector::MacosBundle)
        .iter()
        .filter(|edge| edge.proof.matcher == MatcherKind::InstalledItem)
        .map(|edge| {
            (edge.object.id.as_str(), edge.proof.token.as_str(), edge.proof.example.as_deref())
        })
        .collect();
    assert_eq!(
        shipped,
        [("privileged-helper", "SMPrivilegedExecutables", Some("com.example.helper"))]
    );
}

/// The rows of `told` for a helper tool installed for the whole computer.
fn installed_tools(told: &[Item]) -> Vec<&str> {
    told.iter()
        .filter(|item| item.1 == "PrivilegedHelperTools")
        .map(|item| item.3.as_str())
        .collect()
}

/// The coverage records of the bundle's own collector for its property list.
fn property_list_gaps(evidence: &EvidenceSet) -> Vec<(CoverageStatus, CoverageReason, u32)> {
    gaps(evidence, Collector::MacosBundle)
        .into_iter()
        .filter(|gap| gap.2.as_deref() == Some("Contents/Info.plist"))
        .map(|gap| (gap.0, gap.1, gap.3))
        .collect()
}

#[test]
fn more_helper_tools_than_are_read_keep_the_first_and_the_rest_is_a_coverage_note() {
    // One more label than the 64 the scanning notes say are read.
    let labels: String = (0..65)
        .map(|n| format!("<key>org.example.tool{n:02}</key><string>anchor apple</string>"))
        .collect();
    let machine =
        Machine::with_plist(&format!("<key>SMPrivilegedExecutables</key><dict>{labels}</dict>"));
    write(&machine.root.join("Library/PrivilegedHelperTools/org.example.tool63"), b"tool");
    write(&machine.root.join("Library/PrivilegedHelperTools/org.example.tool64"), b"tool");

    let note = [(CoverageStatus::Skipped, CoverageReason::OverBudget, 1)];
    let evidence = machine.items();
    assert_eq!(
        installed_tools(&items(&evidence)),
        ["Library/PrivilegedHelperTools/org.example.tool63"]
    );
    assert_eq!(property_list_gaps(&evidence), note);
    // The bundle says so in every scan, not only in one that looks outside it.
    let plain = machine.scan_with(false, false).evidence;
    assert_eq!(property_list_gaps(&plain), note);
    let shipped = edges(&plain, Collector::MacosBundle)
        .iter()
        .filter(|edge| edge.proof.token == "SMPrivilegedExecutables")
        .count();
    assert!(shipped > 0, "the labels that were read are a finding of the bundle");
}

#[test]
fn a_helper_tool_named_far_into_a_large_property_list_is_still_tied_to_the_app() {
    // More than 1 MiB before the key: within what a property list may be.
    let padding = "a".repeat((1 << 20) + 1);
    let machine = Machine::with_plist(&format!(
        "<key>ExamplePadding</key><string>{padding}</string>\
         <key>SMPrivilegedExecutables</key>\
         <dict><key>org.example.tool</key><string>anchor apple</string></dict>"
    ));
    write(&machine.root.join("Library/PrivilegedHelperTools/org.example.tool"), b"tool");

    let evidence = machine.items();
    assert_eq!(
        installed_tools(&items(&evidence)),
        ["Library/PrivilegedHelperTools/org.example.tool"]
    );
    assert_eq!(property_list_gaps(&evidence), []);
    let shipped: Vec<_> = edges(&evidence, Collector::MacosBundle)
        .iter()
        .filter(|edge| edge.proof.token == "SMPrivilegedExecutables")
        .map(|edge| edge.proof.example.as_deref())
        .collect();
    assert_eq!(shipped, [Some("org.example.tool")]);
}

#[test]
fn a_native_messaging_manifest_says_which_extensions_and_whether_they_are_there() {
    let machine = Machine::new();
    let host = machine.app.join("Contents/Helpers/native-host");
    let manifest = format!(
        r#"{{"name": "com.example.bridge", "description": "x", "path": "{}", "type": "stdio",
            "allowed_origins": ["chrome-extension://{ID_A}/", "chrome-extension://{ID_B}/"]}}"#,
        host.display()
    );
    let support = machine.home.join("Library/Application Support");
    // A browser that is used, with one of the two extensions installed.
    let used = support.join("Google/Chrome");
    write(&used.join("NativeMessagingHosts/com.example.bridge.json"), &manifest);
    fs::create_dir_all(used.join("Default/Extensions").join(ID_A).join("1.0_0")).unwrap();
    write(&used.join("Local State"), b"{}");
    // A browser that is not there: the folder holds the manifest alone.
    let unused = support.join("BraveSoftware/Brave-Browser");
    write(&unused.join("NativeMessagingHosts/com.example.bridge.json"), &manifest);
    // Somebody else's manifest, and one that is no manifest.
    write(
        &used.join("NativeMessagingHosts/com.other.host.json"),
        r#"{"name": "com.other.host", "path": "/Applications/Other.app/Contents/MacOS/host", "allowed_origins": []}"#,
    );
    write(&used.join("NativeMessagingHosts/com.example.app.broken.json"), b"{ not json");
    // For every user of the computer: what is there of the other side is
    // not said.
    write(
        &machine.root.join("Library/Google/Chrome/NativeMessagingHosts/com.example.bridge.json"),
        &manifest,
    );

    let evidence = machine.items();
    let told = items(&evidence);
    let row = |region, place: &str, id: &str, state| {
        (
            "browser-bridge".to_owned(),
            "NativeMessagingHosts".to_owned(),
            region,
            place.to_owned(),
            Some(id.to_owned()),
            state,
        )
    };
    let brave = "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.example.bridge.json";
    let chrome =
        "Library/Application Support/Google/Chrome/NativeMessagingHosts/com.example.bridge.json";
    let shared = "Library/Google/Chrome/NativeMessagingHosts/com.example.bridge.json";
    assert_eq!(
        told,
        [
            row(Region::HomeFolder, brave, ID_A, Some(ItemState::BrowserUnused)),
            row(Region::HomeFolder, brave, ID_B, Some(ItemState::BrowserUnused)),
            row(Region::HomeFolder, chrome, ID_A, Some(ItemState::ExtensionInstalled)),
            row(Region::HomeFolder, chrome, ID_B, Some(ItemState::ExtensionAbsent)),
            row(Region::SystemFolder, shared, ID_A, None),
            row(Region::SystemFolder, shared, ID_B, None),
        ]
    );
    // The file named after the app that could not be read is said; the
    // other company's is not the app's business.
    assert_eq!(
        gaps(&evidence, Collector::MacosInstalledItems),
        [(
            CoverageStatus::Unrecognized,
            CoverageReason::ParseError,
            Some("Library/Application Support/Google/Chrome/NativeMessagingHosts/com.example.app.broken.json".to_owned()),
            1,
        )]
    );
}

/// Takes every permission from `folder`, or leaves only the one to pass
/// through it. `false` when that does not bind, as for root: nothing to
/// test then.
#[cfg(unix)]
fn lock(folder: &Path, mode: u32) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    fs::create_dir_all(folder).unwrap();
    fs::set_permissions(folder, fs::Permissions::from_mode(mode)).unwrap();
    fs::read_dir(folder).is_err()
}

#[cfg(unix)]
fn unlock(folder: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(folder, fs::Permissions::from_mode(0o755)).unwrap();
}

/// The system's own answer for a folder a user may not list is "permission
/// denied", which the coverage vocabulary calls `no_privilege`. The folder
/// every app keeps its data in is not one app's: that it could not be
/// listed is said once for the scan, whichever readers met it.
#[cfg(unix)]
#[test]
fn a_data_root_the_system_refuses_is_said_once_for_the_scan_not_for_each_app() {
    let mut machine = Machine::new();
    machine.install("Applications/Other.app", "org.example.other", "Other", "Other");
    machine.entry(&answered("1/0/https://x.riskcheck.example.net/a", &[], None));
    let support = machine.home.join("Library/Application Support");
    if !lock(&support, 0o000) {
        return unlock(&support);
    }
    let cache = machine.scan_with(true, false);
    let both = machine.scan_with(true, true);
    unlock(&support);
    assert_eq!(edges(&cache.evidence, Collector::MacosHttpCache).len(), 0);
    assert_eq!(cache.stats.cache_entries, 0);
    let note = [(
        SubjectKind::Folders,
        "home".to_owned(),
        CoverageReason::NoPrivilege,
        Some("Library/Application Support".to_owned()),
        1,
    )];
    assert_eq!(item_notes(&cache.evidence), note);
    assert_eq!(item_notes(&both.evidence), note);
}

/// `(kind of subject, its id, reason, place, count)` of every coverage
/// record of the two collectors that read outside the apps, sorted.
#[cfg(unix)]
fn item_notes(
    evidence: &EvidenceSet,
) -> Vec<(SubjectKind, String, CoverageReason, Option<String>, u32)> {
    let mut told: Vec<_> = evidence
        .iter()
        .filter_map(|(_, record)| match record {
            Record::Coverage(gap)
                if matches!(
                    gap.collector,
                    Collector::MacosInstalledItems | Collector::MacosHttpCache
                ) =>
            {
                assert_eq!(gap.status, CoverageStatus::Skipped);
                Some((
                    gap.subject.kind,
                    gap.subject.id.clone(),
                    gap.reason,
                    gap.location.as_ref().map(|place| place.as_str().to_owned()),
                    gap.count,
                ))
            }
            _ => None,
        })
        .collect();
    told.sort();
    told
}

/// A folder outside the apps that nobody may list is one fact about the
/// scan: said once however many apps are scanned, with the user's own
/// folders told from the computer's.
#[cfg(unix)]
#[test]
fn folders_the_system_refuses_are_said_once_for_the_scan_and_home_is_told_from_system() {
    let mut machine = Machine::new();
    machine.install("Applications/Other.app", "org.example.other", "Other", "Other");
    let host = machine.app.join("Contents/Helpers/native-host");
    let manifest = format!(
        r#"{{"name": "com.example.bridge", "path": "{}", "type": "stdio",
            "allowed_origins": ["chrome-extension://{ID_A}/"]}}"#,
        host.display()
    );
    let support = machine.home.join("Library/Application Support");
    let chrome = support.join("Google/Chrome");
    write(&chrome.join("NativeMessagingHosts/com.example.bridge.json"), &manifest);
    fs::create_dir_all(chrome.join("Default/Extensions")).unwrap();
    // Folders of other programs that nobody may list, two of the user's and
    // one of the computer's; the folders of job files of both; and a
    // browser whose profiles cannot be listed while its manifests can.
    let locked = [
        (support.join("ExampleKeptA"), 0o000),
        (support.join("ExampleKeptB"), 0o000),
        (machine.root.join("Library/Application Support/ExampleKeptC"), 0o000),
        (machine.home.join("Library/LaunchAgents"), 0o000),
        (machine.root.join("Library/LaunchAgents"), 0o000),
        (chrome.clone(), 0o100),
    ];
    let binds = locked.iter().fold(true, |binds, (folder, mode)| lock(folder, *mode) && binds);
    let evidence = binds.then(|| machine.items());
    for (folder, _) in &locked {
        unlock(folder);
    }
    let Some(evidence) = evidence else { return };

    let place = "Library/Application Support/Google/Chrome";
    // The manifest is found; whether the extension is installed is not said.
    assert_eq!(
        items(&evidence),
        [(
            "browser-bridge".to_owned(),
            "NativeMessagingHosts".to_owned(),
            Region::HomeFolder,
            format!("{place}/NativeMessagingHosts/com.example.bridge.json"),
            Some(ID_A.to_owned()),
            None,
        )]
    );
    let note = |id: &str, place: &str, count| {
        (
            SubjectKind::Folders,
            id.to_owned(),
            CoverageReason::NoPrivilege,
            Some(place.to_owned()),
            count,
        )
    };
    assert_eq!(
        item_notes(&evidence),
        [
            // Folders inside a place are counted under it; a folder that
            // itself could not be listed is named.
            note("home", "Library/Application Support/*", 2),
            note("home", place, 1),
            note("home", "Library/LaunchAgents", 1),
            note("system", "Library/Application Support/*", 1),
            note("system", "Library/LaunchAgents", 1),
        ]
    );
}

/// A folder that is there and cannot be entered is not an empty one: the
/// app's own data folder is a note for the app, and a profile a browser
/// keeps leaves unsaid whether the extension is installed.
#[cfg(unix)]
#[test]
fn a_folder_that_cannot_be_entered_is_said_to_be_unread_not_empty() {
    let mut machine = Machine::new();
    machine.entry(&answered("1/0/https://x.riskcheck.example.net/a", &[], None));
    let host = machine.app.join("Contents/Helpers/native-host");
    let manifest = format!(
        r#"{{"name": "com.example.bridge", "path": "{}", "type": "stdio",
            "allowed_origins": ["chrome-extension://{ID_A}/"]}}"#,
        host.display()
    );
    let support = machine.home.join("Library/Application Support");
    let chrome = support.join("Google/Chrome");
    write(&chrome.join("NativeMessagingHosts/com.example.bridge.json"), &manifest);
    fs::create_dir_all(chrome.join("Profile 1/Extensions")).unwrap();
    let locked = [support.join("Example"), chrome.join("Default"), chrome.join("Profile 2")];
    // Every folder is locked, also after one that would not lock.
    let mut binds = true;
    for folder in &locked {
        binds &= lock(folder, 0o000);
    }
    let scans = binds.then(|| (machine.scan_with(true, false), machine.items()));
    for folder in &locked {
        unlock(folder);
    }
    let Some((cache, installed)) = scans else { return };

    assert_eq!(cache.stats.cache_entries, 0);
    assert_eq!(
        gaps(&cache.evidence, Collector::MacosHttpCache),
        [(
            CoverageStatus::Skipped,
            CoverageReason::NoPrivilege,
            Some("Library/Application Support/Example".to_owned()),
            1,
        )]
    );
    let told = items(&installed);
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].5, None, "whether the extension is installed is not known");
    let place = "Library/Application Support/Google/Chrome";
    let note = |place: &str, count| {
        (
            SubjectKind::Folders,
            "home".to_owned(),
            CoverageReason::NoPrivilege,
            Some(place.to_owned()),
            count,
        )
    };
    // The app's locked data folder is one of the folders there that the
    // look for manifests could not enter, and the two locked profiles are
    // two of the browser's: neither is the whole of the place it is in.
    assert_eq!(
        item_notes(&installed),
        [note("Library/Application Support/*", 1), note(&format!("{place}/*"), 2)]
    );
}

/// A browser with more profiles than are looked into was not read to its
/// end, and that stays said beside a profile that could not be entered.
/// The reader looks into 256 profiles of a browser; this one has 257.
#[cfg(unix)]
#[test]
fn profiles_past_the_budget_and_a_profile_that_cannot_be_entered_are_both_said() {
    let machine = Machine::new();
    let host = machine.app.join("Contents/Helpers/native-host");
    let manifest = format!(
        r#"{{"name": "com.example.bridge", "path": "{}", "type": "stdio",
            "allowed_origins": ["chrome-extension://{ID_A}/"]}}"#,
        host.display()
    );
    let chrome = machine.home.join("Library/Application Support/Google/Chrome");
    write(&chrome.join("NativeMessagingHosts/com.example.bridge.json"), &manifest);
    for number in 0..257 {
        fs::create_dir_all(chrome.join(format!("Profile {number:03}"))).unwrap();
    }
    let locked = chrome.join("Profile 000");
    let evidence = lock(&locked, 0o000).then(|| machine.items());
    unlock(&locked);
    let Some(evidence) = evidence else { return };

    let told = items(&evidence);
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].5, None, "whether the extension is installed is not known");
    let place = "Library/Application Support/Google/Chrome";
    let note = |reason, place: &str| {
        (SubjectKind::Folders, "home".to_owned(), reason, Some(place.to_owned()), 1)
    };
    let mut expected = [
        note(CoverageReason::NoPrivilege, &format!("{place}/*")),
        note(CoverageReason::OverBudget, place),
    ];
    expected.sort();
    assert_eq!(item_notes(&evidence), expected);
}

#[test]
fn a_scan_of_given_paths_looks_outside_them_only_when_asked() {
    let machine = Machine::new();
    let inside = machine.app.join("Contents/Helpers/agent");
    write(
        &machine.home.join("Library/LaunchAgents/com.example.agent.plist"),
        job("com.example.agent", inside.to_str().unwrap(), ""),
    );
    assert!(items(&machine.scan_with(false, false).evidence).is_empty());
    assert_eq!(items(&machine.items()).len(), 1);
    // The app is the same app either way: what is in a home folder is no
    // part of its identity.
    let digest = |evidence: &EvidenceSet| {
        evidence
            .iter()
            .map(|(_, record)| match record {
                Record::Edge(edge) => edge.subject.digest,
                Record::Artifact(artifact) => artifact.subject.digest,
                Record::Coverage(gap) => gap.subject.digest,
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(digest(&machine.items()), digest(&machine.scan_with(false, false).evidence));
}

/// The ids of the apps that `evidence` holds a cache finding about.
fn cached_for(evidence: &EvidenceSet) -> Vec<&str> {
    let mut ids: Vec<&str> = edges(evidence, Collector::MacosHttpCache)
        .iter()
        .map(|edge| edge.subject.id.as_str())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn vendor_answer(machine: &mut Machine) {
    machine.entry(&answered("1/0/https://api.riskcheck.example.net/v1/score", &[], None));
}

/// The case found on a real machine: a second app whose executable is
/// called like the first app's data folder. The cache is the first app's,
/// also when the second app is scanned on its own.
#[test]
fn an_app_whose_executable_is_called_like_another_app_s_folder_is_not_given_its_cache() {
    let mut machine = Machine::new();
    vendor_answer(&mut machine);
    machine.install(
        "Applications/Example Link Handler.app",
        "com.example.link-handler",
        "Example Link Handler",
        "example",
    );
    let outcome = machine.scan_with(true, false);
    assert_eq!(cached_for(&outcome.evidence), ["com.example.app"]);
    assert_eq!((outcome.stats.cached_apps, outcome.stats.cache_entries), (1, 1));

    let alone = machine.without_the_first().scan_with(true, false);
    assert_eq!(cached_for(&alone.evidence), [""; 0]);
    assert_eq!((alone.stats.cached_apps, alone.stats.cache_entries), (0, 0));
}

/// Whoever installs an app can rename its bundle folder. That name is not
/// one the app declares, so it gives the app no data folder.
#[test]
fn the_name_of_a_bundle_folder_gives_an_app_no_data_folder() {
    let mut machine = Machine::new();
    vendor_answer(&mut machine);
    machine.install("Applications/Tools/Example.app", "org.example.tool", "Tool", "Tool");
    let outcome = machine.scan_with(true, false);
    assert_eq!(cached_for(&outcome.evidence), ["com.example.app"]);
    // The other app has no cache, which is said of it.
    assert_eq!(
        gaps(&outcome.evidence, Collector::MacosHttpCache),
        [(CoverageStatus::Skipped, CoverageReason::Missing, None, 1)]
    );

    let alone = machine.without_the_first().scan_with(true, false);
    assert_eq!(cached_for(&alone.evidence), [""; 0]);
}

/// Two apps with different ids that call themselves the same: the folder
/// is read for neither, and both say so.
#[test]
fn a_folder_two_apps_share_by_name_is_read_for_neither_and_both_say_so() {
    let mut machine = Machine::new();
    vendor_answer(&mut machine);
    machine.install("Applications/Twin.app", "org.example.twin", "Example", "Twin");
    let outcome = machine.scan_with(true, false);
    assert_eq!(cached_for(&outcome.evidence), [""; 0]);
    assert_eq!((outcome.stats.cached_apps, outcome.stats.cache_entries), (0, 0));
    let shared: Vec<_> = outcome
        .evidence
        .iter()
        .filter_map(|(_, record)| match record {
            Record::Coverage(gap) if gap.collector == Collector::MacosHttpCache => Some((
                gap.subject.id.as_str(),
                gap.status,
                gap.reason,
                gap.location.as_ref().map(|place| place.as_str()),
            )),
            _ => None,
        })
        .collect();
    let place = Some("Library/Application Support/Example");
    assert_eq!(
        shared,
        [
            ("com.example.app", CoverageStatus::Skipped, CoverageReason::SharedName, place),
            ("org.example.twin", CoverageStatus::Skipped, CoverageReason::SharedName, place),
        ]
    );
}

/// Two installs of one app keep the same data: the folder is both's.
#[test]
fn two_installs_of_one_app_share_its_cache() {
    let mut machine = Machine::new();
    vendor_answer(&mut machine);
    let copy =
        machine.install("Applications/Old/Example.app", "com.example.app", "Example", "Example");
    // The copy differs, so it is another artifact with the same id.
    write(&copy.join("Contents/Resources/notes.txt"), b"an older build");
    let outcome = machine.scan_with(true, false);
    assert_eq!(cached_for(&outcome.evidence), ["com.example.app"]);
    assert_eq!(gaps(&outcome.evidence, Collector::MacosHttpCache), []);
    assert_eq!(outcome.stats.cached_apps, 2);
}

#[test]
fn what_a_bundle_ships_to_be_started_is_found_in_the_bundle() {
    let machine = Machine::new();
    let library = machine.app.join("Contents/Library");
    write(&library.join("LoginItems/ExampleHelper.app/Contents/MacOS/ExampleHelper"), b"x");
    write(&library.join("LoginItems/ExampleHelper.app/Contents/Info.plist"), b"x");
    write(&library.join("LoginItems/Launcher.app/Contents/MacOS/Launcher"), b"x");
    write(&library.join("LaunchAgents/com.example.agent.plist"), b"x");
    // What a copy from another kind of volume leaves beside a file, and a
    // folder's own hidden file: neither is an item.
    write(&library.join("LaunchAgents/._com.example.agent.plist"), b"x");
    write(&library.join("LaunchServices/.DS_Store"), b"x");
    write(&library.join("LaunchDaemons/com.example.daemon.plist"), b"x");
    write(&library.join("LaunchDaemons/README.txt"), b"x");
    write(&library.join("LaunchServices/com.example.helper"), b"x");
    let evidence = machine.scan_with(false, false).evidence;
    let mut shipped: Vec<_> = edges(&evidence, Collector::MacosBundle)
        .iter()
        .filter(|edge| edge.proof.matcher == MatcherKind::InstalledItem)
        .map(|edge| {
            assert_eq!(edge.proof.region, Region::DirEntries);
            (
                edge.object.id.as_str(),
                edge.proof.token.as_str(),
                edge.proof.location.as_str(),
                edge.proof.count,
                edge.proof.example.as_deref(),
            )
        })
        .collect();
    shipped.sort();
    assert_eq!(
        shipped,
        [
            (
                "launch-agent",
                "LaunchAgents",
                "Contents/Library/LaunchAgents",
                1,
                Some("com.example.agent.plist")
            ),
            (
                "launch-daemon",
                "LaunchDaemons",
                "Contents/Library/LaunchDaemons",
                1,
                Some("com.example.daemon.plist")
            ),
            (
                "login-item",
                "LoginItems",
                "Contents/Library/LoginItems",
                2,
                Some("ExampleHelper.app")
            ),
            (
                "privileged-helper",
                "PrivilegedHelperTools",
                "Contents/Library/LaunchServices",
                1,
                Some("com.example.helper")
            ),
        ]
    );
}
