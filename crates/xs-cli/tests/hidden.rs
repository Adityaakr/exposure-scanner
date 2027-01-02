//! What an app does not show in its name, from the outside of the binary: a
//! fraud-detection service behind a host of the app's own, code that can
//! inspect the device, a compiled script, and what the app set up outside
//! its bundle. One made-up app on one made-up account, scanned with the
//! shipped rule pack.
//!
//! Nothing here was copied from a device. The beacon is the shape Sift's
//! public script gives a request (`https://cdn.sift.com/s.js`), with values
//! invented for the test, and the certificate is built in memory and could
//! verify nothing.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "test code")]
#![allow(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    reason = "tests run the binary and may read the environment"
)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use xs_formats::http_cache::build::Entry;
use xs_formats::macho_build::{Binary, Section};
use xs_formats::x509;
use xs_model::record::{
    Collector, CoverageReason, CoverageStatus, EdgeRecord, EdgeType, Grade, ItemState, ObjectKind,
    Record,
};
use xs_model::report::AlsoRead;
use xs_model::{Claim, Confidence, MatcherKind, Party, Report};

/// A value no report may hold: every value a cached request carried, and
/// the token a job file passes its program, has it in it.
const SECRET: &str = "made-up-value-7731";
/// A host of another site the person visited inside the app. It is nobody
/// a rule names and not the app's own, so it is never recorded.
const ELSEWHERE: &str = "mail.private-site.example.net";

const EXTENSION_THERE: &str = "abcdefghijklmnopabcdefghijklmnop";
const EXTENSION_ABSENT: &str = "ponmlkjihgfedcbaponmlkjihgfedcba";

/// The fields of a Sift beacon as its script spells them, each with a
/// made-up value that has `secret` in it: about the device, and the user ID
/// (`ui`), the address of the page (`u`) and its host (`h`) among others.
/// The page's title (`t`) is there as `title`, which may be empty.
fn beacon(number: u32, secret: &str, title: &str) -> String {
    let names = [
        "fa", "fad", "fc", "fcd", "fce", "fcg", "fcp", "fdm", "ffc", "fhc", "fhdr", "fic", "fin",
        "fl", "fls", "fm", "fmf", "fp", "fpdf", "fph", "frm", "fsh", "fss", "fsw", "ft", "fte",
        "ftp", "fts", "fvch",
    ];
    let query: Vec<String> =
        ["bk", "ua", "u", "sw", "sh", "to", "ui", "S", "uu", "h", "l", "r", "v", "sri", "z"]
            .iter()
            .chain(&names)
            .map(|name| format!("{name}={secret}-{name}"))
            .collect();
    format!("1/0/https://s-cdn.example.com/images/{number}.gif?{}&t={title}", query.join("&"))
}

/// The certificate a server of the fraud-detection company answers with:
/// its own name and its own host, whatever host was asked for.
fn vendor_certificate() -> Vec<u8> {
    x509::build::certificate(Some("Sift Science, Inc."), Some("b-0.hexagon-cdn.com"))
}

/// The cache entry of one beacon: the screenshot's case, with made-up
/// values. It was made on `day` of December 2026, a little after one in the
/// morning.
fn beacon_entry(number: u32, day: u64) -> Vec<u8> {
    entry_of(&beacon(number, SECRET, ""), day)
}

fn entry_of(key: &str, day: u64) -> Vec<u8> {
    // 2026-12-01 is 1,796,083,200 seconds after 1970, and 1970 is
    // 11,644,473,600 after 1601, where Chromium counts from.
    let seconds = 1_796_083_200 + 11_644_473_600 + (day - 1) * 86_400 + 3_661;
    let body = format!("<html>{SECRET}</html>");
    Entry {
        key,
        body: body.as_bytes(),
        certificates: &[&vendor_certificate()],
        aliases: Some(&["b-0.hexagon-cdn.com"]),
        vary: true,
        times: (seconds * 1_000_000, seconds * 1_000_000 + 81_000),
    }
    .file()
}

/// A job file that starts `program` at login.
fn job_file(program: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>com.example.notes.agent</string>
<key>ProgramArguments</key><array><string>{program}</string><string>--token={SECRET}</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
"#
    )
}

/// A Native Messaging manifest that lets two extensions start `program`.
fn bridge_manifest(program: &str) -> String {
    format!(
        r#"{{
  "name": "com.example.notes.bridge",
  "description": "{SECRET}",
  "path": "{program}",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://{EXTENSION_THERE}/",
    "chrome-extension://{EXTENSION_ABSENT}/"
  ]
}}
"#
    )
}

const SEEDS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/outside");

/// The files named here, in `tests/fixtures/outside`, are exactly what the
/// writers above produce for an app in `/Applications`, so they can be read about
/// here instead of taken on trust. They seed the fuzz targets. Regenerate
/// them after a deliberate change with `EXPOSURE_BLESS=1 cargo test -p
/// exposure`.
#[test]
fn the_committed_files_are_what_their_writers_produce() {
    let app = "/Applications/Notes.app/Contents/Helpers";
    let files: [(&str, Vec<u8>); 3] = [
        ("beacon.cache-entry", beacon_entry(482_913, 28)),
        ("com.example.notes.agent.plist", job_file(&format!("{app}/notes-agent")).into_bytes()),
        (
            "com.example.notes.bridge.json",
            bridge_manifest(&format!("{app}/native-host")).into_bytes(),
        ),
    ];
    for (name, bytes) in files {
        let path = Path::new(SEEDS).join(name);
        if std::env::var_os("EXPOSURE_BLESS").is_some() {
            write(&path, &bytes);
        }
        assert!(
            fs::read(&path).unwrap() == bytes,
            "tests/fixtures/outside/{name} is not what its writer produces. If the change \
             is intended, run: EXPOSURE_BLESS=1 cargo test -p exposure"
        );
    }
}

fn write(path: &Path, bytes: impl AsRef<[u8]>) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

/// The bytes of an asar archive that holds `files`, as `@electron/asar`
/// lays one out.
fn asar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut tree = serde_json::Map::new();
    for (path, content) in files {
        let mut folder = &mut tree;
        let (folders, name) = path.rsplit_once('/').unwrap_or(("", path));
        for part in folders.split('/').filter(|part| !part.is_empty()) {
            folder = folder
                .entry(part)
                .or_insert_with(|| serde_json::json!({"files": {}}))
                .get_mut("files")
                .and_then(serde_json::Value::as_object_mut)
                .unwrap();
        }
        let offset = data.len().to_string();
        data.extend_from_slice(content);
        folder
            .insert(name.to_string(), serde_json::json!({"offset": offset, "size": content.len()}));
    }
    let json = serde_json::json!({"files": tree}).to_string();
    let len = u32::try_from(json.len()).unwrap();
    let padded = len.div_ceil(4) * 4;
    let mut bytes = Vec::new();
    for word in [4, padded + 8, padded + 4, len] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.extend_from_slice(json.as_bytes());
    bytes.resize(16 + padded as usize, 0);
    bytes.extend_from_slice(&data);
    bytes
}

/// One account on one Mac, with the app `com.example.notes` on it.
struct Machine {
    _dir: Option<tempfile::TempDir>,
    home: PathBuf,
    app: PathBuf,
}

impl Machine {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let machine = Self::at(dir.path());
        Self { _dir: Some(dir), ..machine }
    }

    /// The machine in the folder `base`, which outlives it.
    fn at(base: &Path) -> Self {
        // The real path: a program a job file names is compared with it.
        let base = fs::canonicalize(base).unwrap();
        let (home, app) = (base.join("home"), base.join("Applications/Notes.app"));
        fs::create_dir_all(&home).unwrap();
        let machine = Self { _dir: None, home, app };
        machine.install();
        machine.use_the_app();
        machine.set_up_outside();
        machine
    }

    /// The bundle: a binary that imports two calls, an archive with a
    /// script, a dependency and a compiled script.
    fn install(&self) {
        write(
            &self.app.join("Contents/Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.notes</string>
<key>CFBundleShortVersionString</key><string>3.1.0</string>
<key>CFBundleName</key><string>Notes</string>
<key>CFBundleExecutable</key><string>Notes</string>
</dict></plist>"#,
        );
        // The names of the calls a binary imports are plain text in it.
        let imported = b"_CGEventTapCreate\0_CGWindowListCopyWindowInfo\0IOPlatformSerialNumber\0";
        let main = Binary::new()
            .section(Section::code("__TEXT", "__text", b"\x90\x90"))
            .section(Section::data("__TEXT", "__cstring", imported))
            .build();
        write(&self.app.join("Contents/MacOS/Notes"), main);

        // A code cache: bytes that are not text, and among them a string
        // the script held, stored as it was written.
        let mut compiled = vec![0xd6, 0x06, 0xde, 0xc0, 0x53, 0x1d, 0x4c, 0x17, 0x00, 0x01, 0x13];
        compiled.extend_from_slice(b"https://api.fpjs.io/");
        compiled.extend_from_slice(&[0x00, 0x9f, 0x02, 0xff]);
        let archive = asar(&[
            (
                "main.js",
                b"const sources = electron.desktopCapturer.getSources({types: ['screen']});\n\
                  const cards = require('os').networkInterfaces();\n",
            ),
            ("node_modules/node-machine-id/package.json", br#"{"name":"node-machine-id"}"#),
            (
                "node_modules/node-machine-id/index.js",
                b"exec('ioreg -rd1 -c IOPlatformExpertDevice');\n",
            ),
            ("compile-cache/worker.js.arm64.jsc", &compiled),
        ]);
        write(&self.app.join("Contents/Resources/app.asar"), archive);
    }

    /// What using the app left in its HTTP cache.
    fn use_the_app(&self) {
        let own = x509::build::certificate(Some("Example Corp"), Some("assets.example.com"));
        let cache = self.home.join("Library/Application Support/Notes/Cache/Cache_Data");
        // The screenshot's case, twice: a host under the app's own domain,
        // another name for a server of the fraud-detection company.
        write(&cache.join("00000000000000a1_0"), beacon_entry(482_913, 28));
        write(&cache.join("00000000000000a2_0"), beacon_entry(77_120, 30));
        let elsewhere = format!("1/0/https://{ELSEWHERE}/inbox?session={SECRET}");
        let entries: [(&str, &[&str]); 3] = [
            // The app's own server behind a delivery network.
            ("1/0/https://assets.example.com/app.css", &["d111111abcdef8.cloudfront.net"]),
            // A host of the app's own that a party nobody lists answers for.
            ("1/0/https://status.example.com/", &["hosted.example.org"]),
            (&elsewhere, &[]),
        ];
        let body = format!("<html>{SECRET}</html>");
        for (index, (key, aliases)) in entries.into_iter().enumerate() {
            let entry = Entry {
                key,
                body: body.as_bytes(),
                certificates: &[&own],
                aliases: (!aliases.is_empty()).then_some(aliases),
                vary: true,
                times: (0, 0),
            };
            write(&cache.join(format!("{index:016x}_0")), entry.file());
        }
    }

    /// What the app set up outside its bundle: a job that starts one of its
    /// programs at login, and a manifest in a browser's folder.
    fn set_up_outside(&self) {
        let helpers = self.app.join("Contents/Helpers");
        write(
            &self.home.join("Library/LaunchAgents/com.example.notes.agent.plist"),
            job_file(helpers.join("notes-agent").to_str().unwrap()),
        );
        let chrome = self.home.join("Library/Application Support/Google/Chrome");
        write(
            &chrome.join("NativeMessagingHosts/com.example.notes.bridge.json"),
            bridge_manifest(helpers.join("native-host").to_str().unwrap()),
        );
        // The browser is used, and one of the two extensions is installed.
        write(&chrome.join("Local State"), b"{}");
        fs::create_dir_all(chrome.join("Default/Extensions").join(EXTENSION_THERE).join("1.0_0"))
            .unwrap();
    }

    /// Scans the app as this account would, with `options`, and returns the
    /// process's output, the report and the page.
    fn scan(&self, options: &[&str]) -> (Output, Report, String) {
        let out = self.home.join("out");
        let (json, html) = (out.join("report.json"), out.join("report.html"));
        fs::create_dir_all(&out).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_exposure"))
            .env("HOME", &self.home)
            .args(["scan", "--no-cache", "--no-open"])
            .args(options)
            .arg("--json")
            .arg(&json)
            .arg("--html")
            .arg(&html)
            .arg(&self.app)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let report = serde_json::from_slice(&fs::read(&json).unwrap()).unwrap();
        (output, report, fs::read_to_string(&html).unwrap())
    }
}

/// With `EXPOSURE_MACHINE` set, leaves the machine in that folder:
/// `docs/images/make.mjs` takes the guide's picture of it.
#[test]
fn the_machine_is_left_where_the_pictures_ask_for_it() {
    let Some(folder) = std::env::var_os("EXPOSURE_MACHINE") else { return };
    fs::create_dir_all(&folder).unwrap();
    Machine::at(Path::new(&folder));
}

fn claim<'a>(report: &'a Report, object: &str) -> &'a Claim {
    report
        .claims
        .iter()
        .find(|claim| claim.object.id == object)
        .unwrap_or_else(|| panic!("no claim about {object}: {:#?}", objects(report)))
}

fn objects(report: &Report) -> Vec<&str> {
    report.claims.iter().map(|claim| claim.object.id.as_str()).collect()
}

/// The records a claim cites. Honest: each one is in the report.
fn evidence<'a>(report: &'a Report, claim: &Claim) -> Vec<&'a EdgeRecord> {
    assert!(!claim.evidence.is_empty());
    claim
        .evidence
        .iter()
        .map(|id| match report.evidence.get(id) {
            Some(Record::Edge(edge)) => edge,
            other => panic!("a claim cites {other:?}"),
        })
        .collect()
}

/// `(matcher, token, count, example)` of each record behind a claim.
fn proofs<'a>(
    report: &'a Report,
    object: &str,
) -> Vec<(MatcherKind, &'a str, u32, Option<&'a str>)> {
    let mut proofs: Vec<_> = evidence(report, claim(report, object))
        .into_iter()
        .map(|edge| {
            let proof = &edge.proof;
            (proof.matcher, proof.token.as_str(), proof.count, proof.example.as_deref())
        })
        .collect();
    proofs.sort();
    proofs
}

/// The words of a page: its text without the markup.
fn words(page: &str) -> String {
    let mut text = String::new();
    let mut inside = false;
    for character in page.chars() {
        match character {
            '<' => inside = true,
            '>' => {
                inside = false;
                text.push(' ');
            }
            _ if !inside => text.push(character),
            _ => {}
        }
    }
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    text.replace("&#39;", "'").replace("&gt;", ">").replace("&quot;", "\"").replace("&amp;", "&")
}

/// The screenshot's case, end to end: the app asks for a host under its own
/// domain, and the cache shows a fraud-detection company answered.
#[test]
fn a_fraud_service_behind_the_app_s_own_host_is_named_with_its_proof() {
    let machine = Machine::new();
    let (output, report, page) = machine.scan(&["--app-cache"]);

    // The service, by the host that answered and by the shape of what was
    // asked for.
    let sift = claim(&report, "sdk/sift");
    assert_eq!(sift.category, "fraud_detection");
    assert_eq!((sift.company.as_deref(), sift.party), (Some("sift"), Party::Third));
    // A recorded connection, which is more than code that is present.
    assert_eq!(sift.grade, Grade::Contacts);
    assert_eq!(
        proofs(&report, "sdk/sift"),
        [
            (MatcherKind::CacheHost, "hexagon-cdn.com", 2, Some("b-0.hexagon-cdn.com")),
            // The first name of the beacon stands for its shape: the path
            // with its number taken out, and no value.
            (MatcherKind::CacheParam, "fa", 2, Some("s-cdn.example.com/images/<n>.gif")),
        ]
    );

    // The disguise: the domain that answers, for which host of the app's
    // own, and what says so.
    let behind = claim(&report, "hexagon-cdn.com");
    assert_eq!((behind.object.kind, behind.category.as_str()), (ObjectKind::Host, "cloaked_host"));
    assert_eq!((behind.company.as_deref(), behind.party), (Some("sift"), Party::Third));
    assert_eq!((behind.grade, behind.confidence), (Grade::Contacts, Confidence::High));
    assert_eq!(
        proofs(&report, "hexagon-cdn.com"),
        [
            (MatcherKind::CacheAlias, "s-cdn.example.com", 2, Some("b-0.hexagon-cdn.com")),
            (
                MatcherKind::CacheCertificate,
                "s-cdn.example.com",
                2,
                Some("b-0.hexagon-cdn.com (Sift Science, Inc.)")
            ),
        ]
    );

    // A delivery network in front of the app's own server is named as one,
    // and is no disguise.
    let network = claim(&report, "sdk/cdn-aws");
    assert_eq!(network.category, "content_delivery");
    assert_eq!(network.company.as_deref(), Some("amazon"));
    assert_eq!(
        proofs(&report, "sdk/cdn-aws"),
        [(MatcherKind::CacheDelivery, "cloudfront.net", 1, Some("d111111abcdef8.cloudfront.net"))]
    );
    assert!(!objects(&report).contains(&"cloudfront.net"));

    // A party nobody lists is still reported, and said to be unknown.
    let unknown = claim(&report, "example.org");
    assert_eq!(unknown.category, "cloaked_host");
    assert_eq!((unknown.company.as_deref(), unknown.party), (None, Party::Unknown));
    assert_eq!(unknown.notes, ["party-not-listed"]);
    // The page does not call a domain nobody lists another party: it may
    // be the publisher's own.
    let text = words(&page);
    for sentence in [
        "Another domain behind a first-party name",
        "A name under another domain answers for the app's own host.",
        "it may be the publisher's own",
    ] {
        assert!(text.contains(sentence), "the page lacks {sentence:?}");
    }
    assert!(!text.contains("Another party answers"));

    // None of the new kinds is a headline count. So that "0 companies at
    // contacts" does not read as "no connection was recorded", the summary
    // says how many companies one was recorded to beside the counts, and
    // the page names them.
    for object in ["sdk/sift", "hexagon-cdn.com", "sdk/cdn-aws", "example.org"] {
        assert!(!claim(&report, object).headline, "{object}");
    }
    let printed = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(printed.contains("exposure: headline: 0 companies at contacts or above"), "{printed}");
    // Two: Sift, and Amazon, whose network delivers the app's own files.
    assert!(
        printed.contains(
            "\nexposure: beside the headline: 2 companies with a recorded connection, in \
             categories the headline does not count\n"
        ),
        "{printed}"
    );
    assert_eq!(report.also_read, [AlsoRead::AppCache]);

    // The page says it in words a person can act on.
    let text = words(&page);
    for sentence in [
        "Fraud and bot detection",
        "Third party behind a first-party name",
        "Sift Science, Inc.",
        "b-0.hexagon-cdn.com (Sift Science, Inc.)",
        "Block this host for Notes with an outbound firewall",
        "s-cdn.example.com",
        "It looked for the HTTP cache each scanned app keeps",
    ] {
        assert!(text.contains(sentence), "the page lacks {sentence:?}");
    }
}

/// What the scan prints for the person who ran it is enough on its own:
/// the fraud-detection services by company, each with its category, grade
/// and confidence; each host of the app's own that another name answers
/// for, with that name and who is behind it; the code that can inspect the
/// device; and how many things the app set up to be started on its own.
///
/// Every line is what the made-up Mac holds: Sift was contacted (two cached
/// answers, with its certificate), Fingerprint's endpoint is text in a
/// compiled script, Amazon's delivery network answers for the app's own
/// `assets` host, and nobody the rules list is behind `example.org`.
#[test]
fn the_table_names_each_host_of_the_app_s_own_and_who_answers_for_it() {
    let machine = Machine::new();
    let (output, ..) = machine.scan(&["--app-cache", "--installed-items"]);
    let said = String::from_utf8_lossy(&output.stdout).into_owned();
    let app = "
Notes 3.1.0 (macOS app)
  Sift Science, Inc.
    Sift                 Fraud and bot detection  contacts, high
      The 2 requests of this kind in the cache carried:
        Account ID                  2 of 2
        Partner's user ID           0 of 2
        Session ID                  2 of 2
        Browser ID                  2 of 2
        Page title                  0 of 2 (sent empty in 2)
        Page address                2 of 2
        Page's host name            2 of 2
        Address of the page before  0 of 2
      And 12 of 15 kinds of data about the device and the browser: Browser name
      and version; Plugins and file types; Language; Time zone; Screen and
      window; Display and accessibility settings; Operating system; Processor
      and memory; Touch support; Graphics card; Drawing, sound and arithmetic
      tests; Storage and cookies allowed.
      First request: 2026-12-28. Last request: 2026-12-30 (days in UTC).
      Not explained by the rule: up to 2 fields of a request.
      A cache keeps only some of the requests an app made, so none found here
      does not prove that none was sent.
  FingerprintJS, Inc.
    Fingerprint          Fraud and bot detection  contains, medium
  Amazon Web Services, Inc.
    Amazon Web Services  Content delivery         contacts, high
  Behind a first-party name
    s-cdn.example.com                             contacts, high
      Answered by Sift Science, Inc. under the name b-0.hexagon-cdn.com, with a
      certificate for b-0.hexagon-cdn.com (Sift Science, Inc.).
    status.example.com                            contacts, high
      Answered under the name hosted.example.org. Who runs example.org is not
      known to this report: it may be the publisher's own.
  Code that can inspect the device
    Hardware identifier lookup                    contains, high
    Input monitoring outside the app              contains, medium
    Network interface listing                     contains, medium
    Open window listing                           contains, medium
    Screen capture                                contains, medium
  Permissions: 2 (Background program at login, Link to browser extensions)

contains: the app ships the code; that does not show that it runs.
contacts: the app's cache has an answer from there, which a web page shown in
  the app may have asked for; by itself not what was sent.
Confidence is how direct the evidence is: high, medium or low.
";
    assert!(said.contains(app), "{said}");
    // Both were read, so the table does not list them as not read.
    assert!(!said.contains("reads it)"), "{said}");
    // Under the table, where the two reports the scan was asked for are.
    let reports = "\n\nYour report: ~/out/report.html\nJSON report: ~/out/report.json\n";
    assert!(said.ends_with(reports), "{said}");
    assert!(!output.stdout.contains(&0x1b), "piped output is plain text: {said:?}");

    // Not asked to read them, the scan says so in the table as well.
    let (output, ..) = machine.scan(&[]);
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(!said.contains("Behind a first-party name") && !said.contains("Permissions"), "{said}");
    assert!(said.contains("Not read\n  - what the scanned apps set up outside their bundles"));
    assert!(said.contains("(--installed-items reads it)"), "{said}");
    assert!(said.contains("(--app-cache reads"), "{said}");
}

/// Vercel's documentation gives `cname.vercel-dns.com` as the value of a
/// CNAME record for a subdomain. An app's own host pointed there is the
/// app's own server on Vercel, and no unknown party.
#[test]
fn an_own_host_aliased_to_a_hosting_platform_s_documented_name_is_content_delivery() {
    let machine = Machine::new();
    let own = x509::build::certificate(Some("Example Corp"), Some("docs.example.com"));
    let entry = Entry {
        key: "1/0/https://docs.example.com/guide.html",
        body: b"<html></html>",
        certificates: &[&own],
        aliases: Some(&["cname.vercel-dns.com"]),
        vary: true,
        times: (0, 0),
    };
    let cache = machine.home.join("Library/Application Support/Notes/Cache/Cache_Data");
    write(&cache.join("00000000000000b1_0"), entry.file());
    let (_, report, page) = machine.scan(&["--app-cache"]);

    let platform = claim(&report, "sdk/cdn-vercel");
    assert_eq!(platform.category, "content_delivery");
    assert_eq!((platform.company.as_deref(), platform.party), (Some("vercel"), Party::Third));
    assert_eq!(platform.grade, Grade::Contacts);
    assert_eq!(
        proofs(&report, "sdk/cdn-vercel"),
        [(MatcherKind::CacheDelivery, "vercel-dns.com", 1, Some("cname.vercel-dns.com"))]
    );
    assert!(!objects(&report).contains(&"vercel-dns.com"));
    assert!(words(&page).contains("Vercel"));
}

/// A cache is no list: each answer in it is one connection of the app's own.
/// However many companies it names, all are reported.
#[test]
fn eight_companies_in_one_cache_are_all_named() {
    let machine = Machine::new();
    let cache = machine.home.join("Library/Application Support/Notes/Cache/Cache_Data");
    let hosts = [
        ("snap.licdn.com", "sdk/linkedin-insight"),
        ("bat.bing.com", "sdk/microsoft-ads"),
        ("www.clarity.ms", "sdk/microsoft-clarity"),
        ("connect.facebook.net", "sdk/facebook-sdk"),
        ("www.googletagmanager.com", "sdk/google-tag"),
        ("www.google-analytics.com", "sdk/google-analytics"),
        ("googleads.g.doubleclick.net", "sdk/google-ads"),
        ("t.contentsquare.net", "sdk/contentsquare"),
        ("static.hotjar.com", "sdk/hotjar"),
        ("cdn.segment.com", "sdk/segment"),
        ("cdn.mxpnl.com", "sdk/mixpanel"),
        ("widget.intercom.io", "sdk/intercom"),
        ("api.amplitude.com", "sdk/amplitude"),
        ("edge.fullstory.com", "sdk/fullstory"),
        ("browser.sentry-cdn.com", "sdk/sentry"),
        ("websdk.appsflyersdk.com", "sdk/appsflyer"),
        ("websdk-recording.uxcam.com", "sdk/uxcam"),
    ];
    // Pages a person opens, on domains of the same companies.
    let pages = ["www.facebook.com", "www.linkedin.com", "www.bing.com", "app.posthog.com"];
    for (n, host) in hosts.iter().map(|(host, _)| *host).chain(pages).enumerate() {
        let key = format!("1/0/https://{host}/{SECRET}?q={SECRET}");
        let entry = Entry {
            key: &key,
            body: b"x",
            certificates: &[],
            aliases: None,
            vary: false,
            times: (0, 0),
        };
        write(&cache.join(format!("{:016x}_0", 0xc00 + n)), entry.file());
    }
    let (output, report, page) = machine.scan(&["--app-cache"]);
    for (host, rule) in hosts {
        let found = claim(&report, rule);
        assert_eq!((found.grade, found.party), (Grade::Contacts, Party::Third), "{host}");
    }
    let json = serde_json::to_string(&report).unwrap();
    let said = String::from_utf8(output.stdout).unwrap();
    let told = String::from_utf8(output.stderr).unwrap();
    for text in [&json, &page, &said, &told] {
        assert!(!text.contains(SECRET));
        assert!(pages.iter().all(|host| !text.contains(host)));
    }
    // Those four, and the one site the machine holds from the start.
    assert!(
        told.contains("app caches: 5 other hosts in 1 cache that no rule names for a cache"),
        "{told}"
    );
    assert!(words(&page).contains("Counted, not listed"));
    assert!(words(&page).contains("a page may have asked for it"));
}

/// Whose server is behind a delivery network the cache does not show, and a
/// tracking service can have a name under the publisher's domain.
#[test]
fn the_page_does_not_say_whose_server_is_behind_a_delivery_network() {
    let (_, report, page) = Machine::new().scan(&["--app-cache"]);
    assert_eq!(claim(&report, "sdk/cdn-aws").category, "content_delivery");
    let said = words(&page);
    assert!(said.contains("whose server is behind it is not"), "{said}");
    assert!(!said.contains("how the app's own servers are reached"));
}

/// A page auditor ships a catalogue of third parties, with the hosts of many
/// companies the rule pack knows. The app ships the code of none of them.
#[test]
fn a_catalogue_of_third_parties_in_a_script_names_nobody() {
    let machine = Machine::new();
    let others = |from: usize| -> String {
        (from..from + 40)
            .map(|n| format!("{{name:\"Vendor {n}\",domains:[\"*.vendor-{n}.com\"]}},"))
            .collect()
    };
    let known = concat!(
        r#"{name:"Hotjar",domains:["static.hotjar.com"]},"#,
        r#"{name:"Mixpanel",domains:["api.mixpanel.com"]},"#,
        r#"{name:"Segment",domains:["cdn.segment.com","api.segment.io"]},"#,
    );
    let catalogue = format!("const entities=[{}{known}{}];", others(0), others(40));
    let sdk = r#"const host="https://app.posthog.com";fetch(host+"/e/");"#;
    let archive = asar(&[
        ("main.js", sdk.as_bytes()),
        ("node_modules/page-auditor/index.js", catalogue.as_bytes()),
        ("auditor.js", catalogue.as_bytes()),
    ]);
    write(&machine.app.join("Contents/Resources/app.asar"), archive);
    let (_, report, page) = machine.scan(&[]);

    assert!(objects(&report).contains(&"sdk/posthog"));
    for listed in ["sdk/hotjar", "sdk/mixpanel", "sdk/segment"] {
        assert!(!objects(&report).contains(&listed), "{listed}");
    }
    let notes: Vec<_> = report
        .evidence
        .iter()
        .filter_map(|(_, record)| match record {
            Record::Coverage(note) if note.reason == CoverageReason::HostList => {
                Some((note.status, note.location.as_ref().map(|place| place.as_str()), note.count))
            }
            _ => None,
        })
        .collect();
    let place = Some("Contents/Resources/app.asar");
    assert_eq!(notes, [(CoverageStatus::Unrecognized, place, 2)]);
    assert!(words(&page).contains("Read, set aside"));
}

/// A content policy names the hosts a page may load from. Three fraud services
/// stand bare in this one, Turnstile's among them, and the app ships none.
#[test]
fn a_content_policy_with_the_turnstile_host_names_nobody() {
    let machine = Machine::new();
    let policy = "const csp=\"frame-src https://js.hcaptcha.com \
                  https://client-api.arkoselabs.com https://challenges.cloudflare.com;\";";
    write(
        &machine.app.join("Contents/Resources/app.asar"),
        asar(&[("main.js", policy.as_bytes())]),
    );
    let (_, report, _) = machine.scan(&[]);
    let found = objects(&report);
    for named in ["sdk/hcaptcha", "sdk/arkose", "sdk/cloudflare-turnstile"] {
        assert!(!found.contains(&named), "{named}");
    }
    let lists = report.evidence.iter().filter(|(_, record)| {
        matches!(record, Record::Coverage(note) if note.reason == CoverageReason::HostList)
    });
    assert_eq!(lists.count(), 1);
}

/// An app that stops requests to three fraud services names them in patterns,
/// and one that stops Matomo names both of its endpoints. It ships none.
#[test]
fn what_the_script_of_an_app_blocks_is_not_what_it_ships() {
    let machine = Machine::new();
    let blocks = "session.webRequest.onBeforeRequest({urls:[\"*://js.hcaptcha.com/*\",\
                  \"*://client-api.arkoselabs.com/v2/*\",\"*://m.castle.io/*\"]},stop);\
                  const paths=[\"/matomo.php\",\"/piwik.php\"];";
    write(
        &machine.app.join("Contents/Resources/app.asar"),
        asar(&[("main.js", blocks.as_bytes())]),
    );
    let (_, report, _) = machine.scan(&[]);
    let found = objects(&report);
    for named in ["sdk/hcaptcha", "sdk/arkose", "sdk/castle", "sdk/matomo"] {
        assert!(!found.contains(&named), "{named}");
    }
}

/// Text that names many companies is set aside whole, and with it the names
/// of code that can inspect the device. The page says so beside each of the
/// two files, so that no finding does not read as nothing there.
#[test]
fn a_note_on_text_set_aside_says_that_device_inspection_is_left_out_too() {
    let machine = Machine::new();
    let hosts = [
        "cdn.arkoselabs.com",
        "m.castle.io",
        "challenges.cloudflare.com",
        "api.fpjs.io",
        "js.hcaptcha.com",
        "client.perimeterx.net",
        "beacon.riskified.com",
        "h.online-metrix.net",
    ];
    let inspection = |report: &Report| {
        report.claims.iter().filter(|claim| claim.category == "device_inspection").count()
    };
    let install = |count: usize| {
        let text: String =
            hosts[..count].iter().map(|host| format!("https://{host}/v1\0")).collect();
        let main = Binary::new()
            .section(Section::data(
                "__TEXT",
                "__cstring",
                format!("{text}IOPlatformSerialNumber\0").as_bytes(),
            ))
            .build();
        write(&machine.app.join("Contents/MacOS/Notes"), main);
        let calls: String =
            hosts[..count].iter().map(|host| format!("fetch('https://{host}/v1');\n")).collect();
        let script = format!("{calls}electron.desktopCapturer.getSources({{types: ['screen']}});");
        let archive = asar(&[("main.js", script.as_bytes())]);
        write(&machine.app.join("Contents/Resources/app.asar"), archive);
    };

    install(7);
    let (_, report, page) = machine.scan(&[]);
    assert_eq!(inspection(&report), 2);
    assert!(!words(&page).contains("Read, set aside"));

    install(8);
    let (_, report, page) = machine.scan(&[]);
    assert_eq!(inspection(&report), 0);
    let said = words(&page);
    assert_eq!(said.matches("Read, set aside").count(), 2);
    assert_eq!(said.matches("no company, and no code that can inspect the device.").count(), 2);
}

/// A certificate shared by the customers of a hosting platform is named
/// after one of them. When that is a company the rule pack lists, with its
/// domain or even with the host of its rule, the company is not named: the
/// alias says that the platform answers.
#[test]
fn a_shared_certificate_named_after_a_listed_company_names_nobody() {
    for company in ["posthog", "hcaptcha"] {
        let machine = Machine::new();
        let shared = x509::build::certificate(None, Some(&format!("status.{company}.com")));
        let entry = Entry {
            key: "1/0/https://updates.example.com/",
            body: b"<html></html>",
            certificates: &[&shared],
            aliases: Some(&["updates.example.com", "z5s8xghvb0vf.pages.example.net"]),
            vary: true,
            times: (0, 0),
        };
        let cache = machine.home.join("Library/Application Support/Notes/Cache/Cache_Data");
        write(&cache.join("00000000000000b2_0"), entry.file());
        let (_, report, _) = machine.scan(&["--app-cache"]);

        let platform = claim(&report, "example.net");
        assert_eq!((platform.company.as_deref(), platform.party), (None, Party::Unknown));
        assert_eq!(
            proofs(&report, "example.net"),
            [(
                MatcherKind::CacheAlias,
                "updates.example.com",
                1,
                Some("z5s8xghvb0vf.pages.example.net")
            )]
        );
        assert_no_output_holds(&machine, &["--app-cache"], company);
    }
}

/// The brief of the cache reader: names, and nothing a request carried.
#[test]
fn no_value_a_request_carried_and_no_other_site_reaches_any_output() {
    let machine = Machine::new();
    let (output, _, page) = machine.scan(&["--app-cache", "--installed-items"]);
    let json = fs::read_to_string(machine.home.join("out/report.json")).unwrap();
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for (name, text) in [("the report", &json), ("the page", &page), ("the terminal", &printed)] {
        assert!(!text.contains(SECRET), "{name} holds a value that was never to be read");
        // The cookie every entry of the test kit carries among its headers.
        assert!(!text.contains("not-to-be-read"), "{name} holds a cookie");
        assert!(!text.contains("private-site"), "{name} names a site that is nobody's business");
    }
    // What was read is said where the person sees it.
    assert!(printed.contains("exposure: looked for: the HTTP cache each scanned app keeps"));
    assert!(printed.contains("exposure: app caches: read 5 entries of 1 app"));
    // Both were read, so nothing is said to be unread.
    assert!(!printed.contains("not read:"), "{printed}");
    assert!(!words(&page).contains("This scan did not read"));
}

/// Every file below `folder` with its bytes, except the app's own cache,
/// where the values were planted, and the two files the app set up.
fn files_written(home: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let planted = [
        home.join("Library/Application Support/Notes"),
        home.join("Library/Application Support/Google"),
        home.join("Library/LaunchAgents"),
    ];
    let (mut folders, mut files) = (vec![home.to_path_buf()], vec![]);
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if planted.contains(&path) {
                continue;
            }
            if path.is_dir() {
                folders.push(path);
            } else {
                let bytes = fs::read(&path).unwrap();
                files.push((path, bytes));
            }
        }
    }
    files
}

fn holds(bytes: &[u8], text: &str) -> bool {
    bytes.windows(text.len()).any(|window| window == text.as_bytes())
}

/// Runs the binary for the account of `machine`, whatever it gives.
fn run(machine: &Machine, words: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_exposure"))
        .env("HOME", &machine.home)
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_DATA_HOME")
        .args(words)
        .output()
        .unwrap()
}

/// A secret is planted in every field of the beacon, the title too, and in
/// fields nobody explains. Then everything the program can be made to write
/// is searched: each report, the page, the whole table, the results cache,
/// the report in the default place, a page made from a saved report, a
/// comparison, and what is said when a report cannot be written.
#[test]
fn a_secret_planted_in_every_field_is_in_no_output_no_cache_and_no_error() {
    let machine = Machine::new();
    let cache = machine.home.join("Library/Application Support/Notes/Cache/Cache_Data");
    let title = format!("{SECRET}-t&unknown={SECRET}-unknown&P={SECRET}-P&rf={SECRET}-rf");
    let plain = beacon(5, SECRET, &title);
    // The same with nothing but percent-encoding, and one that is cut.
    let encoded: String = SECRET.bytes().map(|byte| format!("%{byte:02X}")).collect();
    write(&cache.join("00000000000000c1_0"), entry_of(&plain, 29));
    write(&cache.join("00000000000000c2_0"), entry_of(&beacon(6, &encoded, &encoded), 29));
    let long = format!("{plain}&{}", format!("x={SECRET}&").repeat(1000));
    write(&cache.join("00000000000000c3_0"), entry_of(&long, 29));
    // And one that is damaged after its key.
    let damaged = entry_of(&plain, 29);
    write(&cache.join("00000000000000c4_0"), &damaged[..damaged.len() - 40]);
    // And in the names an app gave its partitions: one that is read, with a
    // damaged entry beside it, one in the older format, and one that cannot
    // be entered.
    let partitions = machine.home.join("Library/Application Support/Notes/Partitions");
    let account = partitions.join(format!("{SECRET}@mail.example/Cache/Cache_Data"));
    write(&account.join("00000000000000c5_0"), entry_of(&plain, 29));
    write(&account.join("00000000000000c6_0"), &damaged[..damaged.len() - 40]);
    write(&partitions.join(format!("{SECRET}-old/Cache/data_0")), b"blockfile");
    let closed = partitions.join(format!("{SECRET}-closed/Cache"));
    write(&closed.join("Cache_Data/index"), b"");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();

    let app = machine.app.to_str().unwrap();
    let at = |name: &str| machine.home.join(name).to_str().unwrap().to_owned();
    let (json, html, again) = (at("one.json"), at("one.html"), at("again.html"));
    let mut said = Vec::new();
    let mut ran = |words: &[&str], status: i32| {
        let output = run(&machine, words);
        assert_eq!(output.status.code(), Some(status), "{words:?}: {output:?}");
        said.push((format!("{words:?}"), [output.stdout, output.stderr].concat()));
    };
    // A result is kept only of an app that was left alone for a few seconds.
    std::thread::sleep(std::time::Duration::from_secs(4));
    // Twice, so that the second uses what the first kept.
    for _ in 0..2 {
        ran(&["scan", app, "--app-cache", "--json", &json, "--html", &html], 0);
    }
    ran(&["scan", app, "--app-cache", "--no-open"], 0);
    ran(&["scan", app, "--app-cache", "--table-only"], 0);
    ran(&["scan", app, "--app-cache", "--json", "-"], 0);
    ran(&["scan", app, "--app-cache", "--fail-on", "category:fraud_detection"], 3);
    ran(&["scan", app, "--app-cache", "--json", &at("no/such/folder/x.json")], 1);
    ran(&["scan", app, "--app-cache", "--show-titles"], 1);
    ran(&["scan", app, "--app-cache", "--show-titles", "--json", "-"], 2);
    ran(&["scan", app, "--app-cache", "--show-titles", "--json", "/dev/stdout"], 1);
    ran(&["report", &json, "--html", &again], 0);
    ran(&["report", &json], 0);
    ran(&["scan", app, "--json", &at("without.json")], 0);
    ran(&["diff", &at("without.json"), &json, "--json", &at("diff.json")], 0);

    fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
    // The partition was read, and its place is told without its name.
    assert!(holds(&fs::read(&json).unwrap(), "Partitions/<partition>/Cache/Cache_Data"));

    let written = files_written(&machine.home);
    let names: Vec<&str> =
        written.iter().filter_map(|(path, _)| path.file_name()?.to_str()).collect();
    for name in ["one.json", "one.html", "again.html", "diff.json", "report.html"] {
        assert!(names.contains(&name), "{name} was not written: {names:?}");
    }
    // The results cache is among what was searched.
    assert!(written.iter().any(|(path, _)| {
        let path = path.to_str().unwrap();
        path.contains("Caches/exposure/") || path.contains(".cache/exposure/")
    }));
    let outputs =
        written.into_iter().map(|(path, bytes)| (path.display().to_string(), bytes)).chain(said);
    for (name, bytes) in outputs {
        for text in [SECRET, encoded.as_str(), "mail.example", "not-to-be-read", "private-site"] {
            assert!(!holds(&bytes, text), "{name} holds {text}");
        }
    }
}

/// A hash or a length of a value would differ with the value. Two accounts
/// whose requests differ in every value, and in how long each is, give the
/// same report and the same page to the byte.
#[test]
fn what_a_field_held_changes_no_byte_of_a_report() {
    let reports =
        [("a", "b"), ("quite-another-and-much-longer-value", "A%20title%20of%20a%20page")].map(
            |(secret, title)| {
                let machine = Machine::new();
                let cache = machine.home.join("Library/Application Support/Notes/Cache/Cache_Data");
                for name in ["00000000000000a1_0", "00000000000000a2_0"] {
                    write(&cache.join(name), entry_of(&beacon(1, secret, title), 28));
                }
                let (output, _, page) = machine.scan(&["--app-cache"]);
                let json = fs::read_to_string(machine.home.join("out/report.json")).unwrap();
                let table = String::from_utf8(output.stdout).unwrap();
                let table = table.split("\nYour report:").next().unwrap().to_owned();
                (json, page, table, String::from_utf8(output.stderr).unwrap())
            },
        );
    assert!(reports[0].0.contains(r#""kind":"page_title""#));
    assert!(reports[0] == reports[1], "a report depends on what a field held");
}

/// What the two requests of the made-up account carried, in the report for
/// programs and in the words of the page.
#[test]
fn the_report_counts_the_kinds_of_data_requests_carried_and_says_what_that_shows() {
    let machine = Machine::new();
    let (_, report, page) = machine.scan(&["--app-cache"]);
    let sift = claim(&report, "sdk/sift");
    // More is known of the request, and no more of what was done with it.
    assert_eq!(sift.grade, Grade::Contacts);
    let records = evidence(&report, sift);
    let carried: Vec<_> = records.iter().filter_map(|edge| edge.proof.carried.as_ref()).collect();
    assert_eq!(carried.len(), 1);
    let carried = serde_json::to_value(carried[0]).unwrap();
    assert_eq!(carried["requests"], 2);
    assert_eq!((&carried["first"], &carried["last"]), (&"2026-12-28".into(), &"2026-12-30".into()));
    // `sri` and `z`, whose meaning Sift's script does not show.
    assert_eq!((&carried["undated"], &carried["unexplained"]), (&0.into(), &2.into()));
    let kinds = carried["kinds"].as_array().unwrap();
    assert_eq!(kinds.len(), 25);
    for expected in [
        serde_json::json!({"kind": "account_id", "filled": 2, "empty": 0}),
        serde_json::json!({"kind": "page_title", "filled": 0, "empty": 2}),
        serde_json::json!({"kind": "previous_page", "filled": 0, "empty": 0}),
    ] {
        assert!(kinds.contains(&expected), "{expected} is not in {kinds:?}");
    }

    let text = words(&page);
    for sentence in [
        "The 2 requests of this kind in the cache carried: Account ID 2 of 2;",
        "Page title 0 of 2 (sent empty in 2)",
        "First request: 2026-12-28. Last request: 2026-12-30 (days in UTC).",
        "none found here does not prove that none was sent",
        "the finding says which kinds of data they carried",
        "The user ID the app sets with _setUserId.",
        "Not explained by the rule: up to 2 fields of a request.",
    ] {
        assert!(text.contains(sentence), "the page lacks {sentence:?}");
    }
}

/// Runs the binary with a terminal as its standard output, and returns what
/// the terminal was sent.
fn on_a_terminal(machine: &Machine, words: &[&str]) -> (std::process::ExitStatus, String) {
    use std::io::Read as _;

    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

    let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&ours).unwrap();
    unlockpt(&ours).unwrap();
    let name = ptsname(&ours, Vec::new()).unwrap().into_string().unwrap();
    let theirs = fs::OpenOptions::new().read(true).write(true).open(name).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_exposure"))
        .env("HOME", &machine.home)
        .env("TERM", "xterm")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("NO_COLOR")
        .args(words)
        .stdout(theirs)
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // Read while it runs: a terminal holds little. It ends with an error
    // on Linux once nobody has the other side open.
    let (mut ours, mut bytes, mut part) = (fs::File::from(ours), Vec::new(), [0_u8; 4096]);
    while let Ok(count @ 1..) = ours.read(&mut part) {
        bytes.extend_from_slice(&part[..count]);
    }
    (child.wait().unwrap(), String::from_utf8(bytes).unwrap().replace("\r\n", "\n"))
}

/// Titles are shown to the person at the terminal who asked for them, after
/// a warning: each title and no other value, with nothing in one that could
/// drive the terminal, and none in any file.
#[test]
fn titles_asked_for_are_on_the_terminal_and_nowhere_else() {
    let machine = Machine::new();
    let cache = machine.home.join("Library/Application Support/Notes/Cache/Cache_Data");
    let titles = [
        "Trip%20to%20K%C3%B6ln",
        "Trip%20to%20K%C3%B6ln",
        // A title that would clear the screen, rename the window and turn
        // the line around.
        "%1B%5B2J%1B%5D0%3Bowned%07Plans%0D%0A%E2%80%AEfor%C2%9B2Jmay",
    ];
    for (number, title) in (1..).zip(titles) {
        let key = beacon(number, SECRET, title);
        write(&cache.join(format!("{number:016x}_0")), entry_of(&key, 29));
    }
    // And one in a partition named after the account.
    let partition = format!("../../Partitions/{SECRET}@mail.example/Cache/Cache_Data");
    let key = beacon(4, SECRET, titles[0]);
    write(&cache.join(partition).join("0000000000000004_0"), entry_of(&key, 29));
    let app = machine.app.to_str().unwrap();
    let json = machine.home.join("one.json");
    let words = ["scan", app, "--app-cache", "--show-titles", "--json", json.to_str().unwrap()];
    let (status, shown) = on_a_terminal(&machine, &words);
    assert!(status.success(), "{shown}");

    let block = shown.split("\nPage titles\n").nth(1).expect(&shown);
    assert!(block.starts_with("Warning: a page title can be private."), "{block}");
    assert!(
        block.contains(
            "
Notes: 4 of 6 requests to Sift in its cache carried a page title
  Trip to Köln (3 times)
  [2J]0;ownedPlans for2Jmay
"
        ),
        "{block}"
    );
    assert!(block.contains("may have been sent all the same."), "{block}");
    // The table above it is coloured; the titles hold no escape sequence.
    assert!(shown.contains('\u{1b}') && !block.contains('\u{1b}'), "{block:?}");
    assert!(!block.contains(['\u{9b}', '\u{202e}', '\u{7}', '\r']), "{block:?}");
    assert!(!shown.contains(SECRET) && !shown.contains("mail.example"), "{shown}");

    // The same without the titles, to a terminal: nothing shows one.
    let (_, quiet) = on_a_terminal(&machine, &["scan", app, "--app-cache", "--no-open"]);
    assert!(!quiet.contains("Köln") && !quiet.contains("Page titles\n"), "{quiet}");
    for (path, bytes) in files_written(&machine.home) {
        for text in ["Köln", "K%C3%B6ln", "owned", SECRET] {
            assert!(!holds(&bytes, text), "{} holds {text}", path.display());
        }
    }

    // Not to a pipe, and then nothing is read or written.
    fs::remove_file(&json).unwrap();
    let refused = run(&machine, &words);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty() && !json.exists());
    let said = String::from_utf8(refused.stderr).unwrap();
    assert!(said.contains("--show-titles shows titles on a terminal only"), "{said}");
}

/// Every file below `folder`, with its path, but for folders a test locked.
fn files_below(folder: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(folder) else { return };
    for entry in entries {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            files_below(&entry.path(), files);
        } else {
            files.push(entry.path());
        }
    }
}

/// An app can name a partition after the account that uses it. Nothing the
/// scanner prints or writes holds that name, whatever state the partition
/// is in: read, damaged, in the older format, or refused by the system.
#[test]
fn the_name_of_a_partition_reaches_no_output() {
    const NAME: &str = "canary.person@example.test";
    let machine = Machine::new();
    let data = machine.home.join("Library/Application Support/Notes");
    let partitions = data.join("Partitions");
    let partition = |suffix: &str| partitions.join(format!("{NAME}{suffix}")).join("Cache");
    write(&partition("").join("Cache_Data/00000000000000b1_0"), beacon_entry(5, 28));
    write(&partition("-2").join("Cache_Data/00000000000000b1_0"), beacon_entry(5, 28));
    write(&partition("-damaged").join("Cache_Data/00000000000000b2_0"), [0x55; 64]);
    write(&partition("-old").join("data_0"), b"blockfile");
    let refused = partition("-refused");
    fs::create_dir_all(&refused).unwrap();
    let set_mode = |mode: u32| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&refused, fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = mode;
    };
    set_mode(0o000);

    let (_, report, page) = machine.scan(&["--app-cache", "--installed-items"]);
    // The partitions were read: their two beacons are one record, and the
    // page shows the place.
    let counts: Vec<(&str, u32)> = evidence(&report, claim(&report, "sdk/sift"))
        .iter()
        .filter(|edge| edge.proof.matcher == MatcherKind::CacheParam)
        .map(|edge| (edge.proof.location.as_str(), edge.proof.count))
        .collect();
    let place = "Library/Application Support/Notes/Partitions/<partition>/Cache/Cache_Data";
    assert!(counts.contains(&(place, 2)), "{counts:?}");
    assert!(page.contains("Partitions/&lt;partition&gt;/Cache"));

    assert_no_output_holds(&machine, &["--app-cache", "--installed-items"], "canary");
    set_mode(0o755);
}

/// Runs every command that prints or writes something about the app, with
/// `options` for the scans, and requires that none of it holds `mark`: not
/// what is printed, and no file that was not there before.
fn assert_no_output_holds(machine: &Machine, options: &[&str], mark: &str) {
    // The reports come first, so the files that hold the mark are those
    // that were there before any scan.
    let _ = fs::remove_dir_all(machine.home.join("out"));
    let files = || {
        let mut files = Vec::new();
        files_below(&machine.home, &mut files);
        files
    };
    let before = files();
    machine.scan(options);
    let out = machine.home.join("out");
    fs::copy(out.join("report.json"), out.join("first.json")).unwrap();
    // A result is kept only of an app nothing touched for two seconds.
    std::thread::sleep(std::time::Duration::from_secs(4));
    // With the results cache empty and full, to the default place, as the
    // whole table, as JSON on standard output, and by the other commands.
    let scan = |more: &[&'static str]| -> Vec<String> {
        let words = ["scan", "--no-open"].iter().chain(options).chain(more);
        words.map(|word| (*word).to_owned()).chain([machine.app.display().to_string()]).collect()
    };
    let first = out.join("first.json").display().to_string();
    let again = out.join("again.html").display().to_string();
    let commands = [
        scan(&[]),
        scan(&[]),
        scan(&["--table-only"]),
        scan(&["--json", "-"]),
        vec!["report".into(), first.clone(), "--html".into(), again],
        vec!["diff".into(), first.clone(), first, "--json".into(), "-".into()],
    ];
    for arguments in commands {
        let output = Command::new(env!("CARGO_BIN_EXE_exposure"))
            .env("HOME", &machine.home)
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_DATA_HOME")
            .args(&arguments)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let printed = [output.stdout, output.stderr].concat();
        let printed = String::from_utf8_lossy(&printed);
        assert!(!printed.contains(mark), "printed by {arguments:?}: {printed}");
    }

    // The reports, the one in the default place, and the results cache.
    let mut written = files();
    written.retain(|file| !before.contains(file));
    let count =
        |part: &str| written.iter().filter(|file| file.to_string_lossy().contains(part)).count();
    assert!(count(".entry") >= 1, "no results cache: {written:?}");
    assert_eq!(count("exposure/report.html"), 1, "no default report: {written:?}");
    assert_eq!(count("/out/"), 4, "{written:?}");
    for file in &written {
        assert!(!file.to_string_lossy().contains(mark), "{}", file.display());
        let bytes = fs::read(file).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains(mark), "{}", file.display());
    }
}

/// The places of what was set up outside the app, each with its count.
fn items_of<'a>(report: &'a Report, object: &str) -> Vec<(&'a str, u32)> {
    evidence(report, claim(report, object))
        .iter()
        .map(|edge| (edge.proof.location.as_str(), edge.proof.count))
        .collect()
}

/// A path that starts in the bundle and climbs out of it names a program
/// that is not the app's, which can be in a person's own folder.
#[test]
fn a_program_path_that_climbs_out_of_the_bundle_is_nobody_s_and_is_not_told() {
    let machine = Machine::new();
    let (_, before, _) = machine.scan(&["--installed-items"]);
    let program = format!("{}/../../Users/canary.person/bin/agent", machine.app.display());
    write(&machine.home.join("Library/LaunchAgents/com.example.climb.plist"), job_file(&program));
    write(
        &machine
            .home
            .join("Library/Application Support/Google/Chrome/NativeMessagingHosts/climb.json"),
        bridge_manifest(&program),
    );
    let (_, after, _) = machine.scan(&["--installed-items"]);
    for object in ["launch-agent", "browser-bridge"] {
        assert_eq!(items_of(&after, object), items_of(&before, object));
    }
    assert_no_output_holds(&machine, &["--installed-items"], "canary");
}

/// A folder that holds Native Messaging manifests and is no known browser's
/// can be named after a person, such as a second data folder of a browser.
/// What is in it is told, and its name is not.
#[test]
fn a_folder_that_is_no_known_browser_s_is_not_named() {
    let machine = Machine::new();
    let support = machine.home.join("Library/Application Support");
    let manifest =
        bridge_manifest(machine.app.join("Contents/Helpers/native-host").to_str().unwrap());
    for folder in ["canary person", "canary person/canary work", "Google/canary"] {
        let hosts = support.join(folder).join("NativeMessagingHosts");
        write(&hosts.join("com.example.notes.bridge.json"), &manifest);
        // One that is named after the app and cannot be read is noted.
        write(&hosts.join("com.example.notes.broken.json"), b"{ not json");
    }
    let (_, report, page) = machine.scan(&["--installed-items"]);
    let hosts = "Library/Application Support/<folder>/NativeMessagingHosts";
    let place = format!("{hosts}/com.example.notes.bridge.json");
    let told = items_of(&report, "browser-bridge");
    // Per extension: the first folder holds another beside the manifests'
    // and so counts as used, and the other two do not.
    let all: u32 = told.iter().filter(|(at, _)| *at == place).map(|(_, count)| count).sum();
    assert_eq!(all, 6, "{told:?}");
    // The known browser keeps its name.
    assert!(told.iter().any(|(at, _)| at.contains("/Google/Chrome/NativeMessagingHosts/")));
    let notes: Vec<(&str, u32)> = report
        .evidence
        .iter()
        .filter_map(|(_, record)| match record {
            Record::Coverage(gap) if gap.reason == CoverageReason::ParseError => {
                Some((gap.location.as_ref()?.as_str(), gap.count))
            }
            _ => None,
        })
        .collect();
    assert_eq!(notes, [(format!("{hosts}/com.example.notes.broken.json").as_str(), 3)]);
    assert!(page.contains("Application Support/&lt;folder&gt;/NativeMessagingHosts"));
    assert_no_output_holds(&machine, &["--installed-items"], "canary");
}

/// A scan that looked for a cache and found none says so: it must not read
/// as a cache that was read and named nobody.
#[test]
fn an_app_with_no_cache_to_read_is_said_to_have_none() {
    let machine = Machine::new();
    fs::remove_dir_all(machine.home.join("Library/Application Support/Notes")).unwrap();
    let (output, report, page) = machine.scan(&["--app-cache"]);
    let notes = report.evidence.iter().filter(|(_, record)| {
        matches!(record, Record::Coverage(gap)
            if gap.collector == Collector::MacosHttpCache
                && gap.subject.id == "com.example.notes"
                && gap.status == CoverageStatus::Skipped
                && gap.reason == CoverageReason::Missing)
    });
    assert_eq!(notes.count(), 1);
    let sentence = "this report does not show who the app contacted";
    assert!(words(&page).contains(sentence));
    let printed = String::from_utf8_lossy(&output.stderr);
    assert!(printed.contains("exposure: looked for: the HTTP cache"), "{printed}");
    assert!(printed.contains("exposure: app caches: read 0 entries of 0 apps"), "{printed}");
    let unread = "the HTTP cache of 1 app: none was found where the scan looks for one";
    assert!(printed.contains(unread), "{printed}");
    assert!(words(&String::from_utf8_lossy(&output.stdout)).contains(unread));
    assert!(words(&page).contains(unread));
    // With a cache that was read there is no such note.
    let (_, _, page) = Machine::new().scan(&["--app-cache"]);
    assert!(!words(&page).contains(sentence));
}

/// A comparison names a category as the report does: a domain nobody lists
/// is not called a third party there either.
#[test]
fn a_comparison_does_not_call_a_domain_nobody_lists_a_third_party() {
    let machine = Machine::new();
    machine.scan(&[]);
    let (before, after) =
        (machine.home.join("out/before.json"), machine.home.join("out/report.json"));
    fs::copy(&after, &before).unwrap();
    machine.scan(&["--app-cache"]);
    let output = Command::new(env!("CARGO_BIN_EXE_exposure"))
        .env("HOME", &machine.home)
        .arg("diff")
        .arg(&before)
        .arg(&after)
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        printed.contains("  + example.org (Another domain behind a first-party name): contacts\n"),
        "{printed}"
    );
    assert!(
        printed.contains("  + hexagon-cdn.com (Third party behind a first-party name, "),
        "{printed}"
    );
}

/// Off unless asked for: a scan of a path reads the path.
#[test]
fn a_scan_that_is_not_asked_reads_neither_the_cache_nor_the_folders_outside() {
    let machine = Machine::new();
    let (output, report, page) = machine.scan(&[]);
    assert_eq!(report.also_read, []);
    for absent in ["sdk/sift", "hexagon-cdn.com", "sdk/cdn-aws", "launch-agent", "browser-bridge"] {
        assert!(!objects(&report).contains(&absent), "{absent}");
    }
    let outside = [Collector::MacosHttpCache, Collector::MacosInstalledItems];
    assert!(report.evidence.iter().all(|(_, record)| match record {
        Record::Edge(edge) => !outside.contains(&edge.collector),
        Record::Coverage(gap) => !outside.contains(&gap.collector),
        Record::Artifact(_) => true,
    }));
    let printed = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(!printed.contains("also read"));
    assert!(!words(&page).contains("It also read"));
    // It says so, in one line, with the option that reads each.
    let lines: Vec<&str> = printed.lines().filter(|line| line.contains("not read:")).collect();
    assert_eq!(
        lines,
        ["exposure: not read: what the scanned apps set up outside their bundles to be started \
          without being opened (--installed-items reads it); the HTTP cache each scanned app \
          keeps in your home folder (--app-cache reads it)"]
    );
    let text = words(&page);
    for sentence in [
        "This scan did not read what the scanned apps set up outside their bundles to be \
         started without being opened: a scan with --installed-items reads it.",
        "This scan did not read the HTTP cache each scanned app keeps in your home folder: a \
         scan with --app-cache reads it.",
    ] {
        assert!(text.contains(sentence), "the page lacks {sentence:?}");
    }

    // A scan that read one of the two names only the other.
    let (output, _, page) = machine.scan(&["--app-cache"]);
    let printed = String::from_utf8_lossy(&output.stderr).into_owned();
    let lines: Vec<&str> = printed.lines().filter(|line| line.contains("not read:")).collect();
    assert_eq!(
        lines,
        ["exposure: not read: what the scanned apps set up outside their bundles to be started \
          without being opened (--installed-items reads it)"]
    );
    assert!(!words(&page).contains("This scan did not read the HTTP cache"));
}

/// Code that can inspect the device is found in the binary, the script and
/// a dependency, and is reported as a capability with no company.
#[test]
fn code_that_can_inspect_the_device_is_a_graded_capability_and_not_a_company() {
    let machine = Machine::new();
    let (_, report, page) = machine.scan(&[]);

    let found = |object: &str| proofs(&report, object);
    assert_eq!(
        found("sdk/capability-input-monitoring"),
        [(MatcherKind::MachoToken, "_CGEventTapCreate", 1, None)]
    );
    assert_eq!(
        found("sdk/capability-window-list"),
        [(MatcherKind::MachoToken, "_CGWindowListCopyWindowInfo", 1, None)]
    );
    assert_eq!(
        found("sdk/capability-screen-capture"),
        [(MatcherKind::ContentLiteral, "desktopCapturer.getSources(", 1, Some("main.js"))]
    );
    assert_eq!(
        found("sdk/capability-network-interfaces"),
        [(MatcherKind::ContentLiteral, "networkInterfaces", 1, Some("main.js"))]
    );
    assert_eq!(
        found("sdk/capability-hardware-id"),
        [
            (
                MatcherKind::NpmPackage,
                "node-machine-id",
                1,
                Some("node_modules/node-machine-id/package.json")
            ),
            (
                MatcherKind::ContentLiteral,
                "IOPlatformExpertDevice",
                1,
                Some("node_modules/node-machine-id/index.js")
            ),
            (MatcherKind::MachoToken, "IOPlatformSerialNumber", 1, None),
        ]
    );
    for capability in report.claims.iter().filter(|claim| claim.category == "device_inspection") {
        // Present, which is all a file shows; nobody is named and nothing
        // is counted.
        assert_eq!(capability.edge, EdgeType::Channel);
        assert_eq!(capability.grade, Grade::Contains, "{}", capability.object.id);
        assert_eq!((capability.company.as_deref(), capability.headline), (None, false));
    }

    let text = words(&page);
    for sentence in [
        "Code that can inspect the device",
        "Input monitoring outside the app",
        "It does not show that the code runs, what it is used for, or that anything it reads \
         leaves the device",
    ] {
        assert!(text.contains(sentence), "the page lacks {sentence:?}");
    }
    // What was found is described; the app is not called names.
    let lower = text.to_lowercase();
    for word in ["spyware", "malware", "malicious"] {
        assert!(!lower.contains(word), "the page says {word:?}");
    }
}

/// A compiled script is searched for what it stores as plain text, and is
/// still reported as not understood.
#[test]
fn a_compiled_script_is_searched_as_bytes_and_said_to_be_not_understood() {
    let machine = Machine::new();
    let (_, report, page) = machine.scan(&[]);

    let fingerprint = claim(&report, "sdk/fingerprint");
    assert_eq!(fingerprint.category, "fraud_detection");
    assert_eq!(fingerprint.company.as_deref(), Some("fingerprintjs"));
    assert_eq!(fingerprint.grade, Grade::Contains);
    assert_eq!(
        proofs(&report, "sdk/fingerprint"),
        [(
            MatcherKind::ContentLiteral,
            "api.fpjs.io",
            1,
            Some("compile-cache/worker.js.arm64.jsc")
        )]
    );

    let gaps: Vec<_> = report
        .evidence
        .iter()
        .filter_map(|(_, record)| match record {
            Record::Coverage(gap) => Some((
                gap.status,
                gap.reason,
                gap.location.as_ref().map(|place| place.as_str().to_owned()),
                gap.count,
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        gaps,
        [(
            CoverageStatus::Unrecognized,
            CoverageReason::CompiledScript,
            Some("Contents/Resources/app.asar".to_owned()),
            1
        )]
    );
    let text = words(&page);
    assert!(text.contains("Read, not understood"));
    assert!(text.contains("Compiled JavaScript (a V8 code cache, .jsc)"));
}

/// What the app set up to be started without being opened, and which
/// browser extensions it let in.
#[test]
fn what_the_app_set_up_outside_its_bundle_is_reported_as_access() {
    let machine = Machine::new();
    let (_, report, page) = machine.scan(&["--installed-items"]);
    assert_eq!(report.also_read, [AlsoRead::InstalledItems]);

    let agent = claim(&report, "launch-agent");
    assert_eq!((agent.edge, agent.grade), (EdgeType::Access, Grade::Requested));
    assert_eq!(agent.category, "background");
    let [job] = evidence(&report, agent)[..] else { panic!("one job file") };
    assert_eq!(job.collector, Collector::MacosInstalledItems);
    assert_eq!(job.proof.matcher, MatcherKind::InstalledItem);
    assert_eq!(job.proof.location.as_str(), "Library/LaunchAgents/com.example.notes.agent.plist");
    // The program it starts, as a place inside the app.
    assert_eq!(job.proof.example.as_deref(), Some("Contents/Helpers/notes-agent"));

    let bridge = claim(&report, "browser-bridge");
    assert_eq!((bridge.edge, bridge.grade), (EdgeType::Access, Grade::Requested));
    let mut let_in: Vec<(Option<&str>, Option<ItemState>)> = evidence(&report, bridge)
        .into_iter()
        .map(|edge| {
            assert_eq!(
                edge.proof.location.as_str(),
                "Library/Application Support/Google/Chrome/NativeMessagingHosts/\
                 com.example.notes.bridge.json"
            );
            (edge.proof.example.as_deref(), edge.proof.state)
        })
        .collect();
    let_in.sort();
    assert_eq!(
        let_in,
        [
            (Some(EXTENSION_THERE), Some(ItemState::ExtensionInstalled)),
            (Some(EXTENSION_ABSENT), Some(ItemState::ExtensionAbsent)),
        ]
    );

    let text = words(&page);
    for sentence in [
        "Starting without being opened",
        "Link to browser extensions",
        EXTENSION_THERE,
        "is in place, or the app ships one.",
        "Login Items & Extensions",
    ] {
        assert!(text.contains(sentence), "the page lacks {sentence:?}");
    }
}
