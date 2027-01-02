//! Browser extensions through the `exposure` binary: what a scan of the
//! committed fixture extensions reports, byte for byte, and the properties
//! every report keeps (determinism, no path of the machine, no headline).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "test code")]
#![allow(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    reason = "tests run the binary and may read the environment"
)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::report_options;
use xs_formats::testkit::ZipBuilder;
use xs_model::record::{EdgeType, Grade, ObjectKind, Platform, Record, SubjectKind};
use xs_model::{Headline, Party, Report, permission};

/// The rules built into the binary.
const PACK: &[u8] = include_bytes!("../../../rules/dist/core.pack.json");

/// Two Chromium extensions, as a profile's `Extensions` folder holds them.
const EXTENSIONS: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/browser/Extensions");
/// One Firefox add-on, written by [`addon`].
const ADDON: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/browser/addon@example.org.xpi");
const GOLDEN: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/browser/Extensions.report.json");

fn exposure(args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_exposure"));
    match args.split_first() {
        Some((&"scan", rest)) => command.arg("scan").args(report_options(rest)).args(rest),
        _ => command.args(args),
    };
    command.output().unwrap()
}

fn stdout(output: &Output) -> String {
    assert!(output.status.success(), "exit {:?}: {}", output.status.code(), stderr(output));
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn scan(paths: &[&str], threads: usize) -> String {
    let threads = threads.to_string();
    let mut args = vec!["scan", "--threads", &threads];
    args.extend(paths);
    stdout(&exposure(&args))
}

fn blessing() -> bool {
    std::env::var_os("EXPOSURE_BLESS").is_some()
}

/// The fixture add-on, byte for byte: a version 2 manifest, as Firefox
/// still accepts, with its site patterns among its permissions and its
/// publisher under `developer`.
fn addon() -> Vec<u8> {
    let manifest = br#"{
  "manifest_version": 2,
  "name": "Example Proxy",
  "version": "0.9.1",
  "developer": { "name": "Example Foundation", "url": "https://addons.example.org/proxy" },
  "browser_specific_settings": { "gecko": { "id": "addon@example.org" } },
  "permissions": ["<all_urls>", "webRequest", "webRequestBlocking", "proxy", "nativeMessaging"],
  "optional_permissions": ["history", "*://*.com/*"]
}
"#;
    ZipBuilder::new()
        .deflated("manifest.json", manifest)
        .deflated("background.js", b"// Never runs.\n")
        .finish()
}

#[test]
fn the_fixture_add_on_is_what_its_writer_produces() {
    let bytes = addon();
    if blessing() {
        fs::write(ADDON, &bytes).unwrap();
    }
    assert!(
        fs::read(ADDON).unwrap() == bytes,
        "tests/fixtures/browser/addon@example.org.xpi is not what `addon()` writes. \
         If the change is intended, run: EXPOSURE_BLESS=1 cargo test -p exposure"
    );
}

#[test]
fn the_report_of_the_fixture_extensions_is_byte_for_byte_the_committed_one() {
    let report = scan(&[EXTENSIONS, ADDON], 2);
    if blessing() {
        fs::write(GOLDEN, &report).unwrap();
    }
    let golden = fs::read_to_string(GOLDEN).unwrap();
    assert!(
        report == golden,
        "the report for the fixture extensions changed.\n--- committed\n{golden}\n--- now\n{report}\n\
         If the change is intended, run: EXPOSURE_BLESS=1 cargo test -p exposure"
    );
}

/// What each extension asks for, as `extension permission [manifest keys]
/// notes`, in the order claims are listed: by subject, then by object id.
/// The keys are those of the records behind the claim, sorted.
#[test]
fn each_extension_is_reported_for_what_its_manifest_asks_for() {
    let report: Report = serde_json::from_str(&scan(&[EXTENSIONS, ADDON], 1)).unwrap();
    let found: Vec<String> = (0..report.claims.len())
        .map(|index| {
            let claim = &report.claims[index];
            let keys = found_keys(&report, index).join(" ");
            format!("{} {} [{keys}] {:?}", claim.subject.id, claim.object.id, claim.notes)
        })
        .collect();
    assert_eq!(
        found,
        [
            "abcdefghijklmnopabcdefghijklmnop extension/all-sites [content_scripts host_permissions] []",
            "abcdefghijklmnopabcdefghijklmnop extension/clipboard-read [optional_permissions] [\"optional\"]",
            "abcdefghijklmnopabcdefghijklmnop extension/cookies [permissions] []",
            "abcdefghijklmnopabcdefghijklmnop extension/tabs [permissions] []",
            "addon@example.org extension/all-sites [permissions] []",
            "addon@example.org extension/history [optional_permissions] [\"optional\"]",
            "addon@example.org extension/native-messaging [permissions] []",
            "addon@example.org extension/proxy [permissions] []",
            "addon@example.org extension/web-request [permissions] []",
        ]
    );

    for claim in &report.claims {
        assert_eq!(claim.edge, EdgeType::Access);
        assert_eq!(claim.grade, Grade::Requested);
        assert_eq!(claim.object.kind, ObjectKind::Permission);
        assert_eq!(claim.category, permission::CATEGORY);
        assert_eq!(
            (claim.company.as_deref(), claim.party, claim.headline),
            (None, Party::Unknown, false)
        );
        assert_eq!(claim.subject.kind, SubjectKind::Extension);
    }
    // A permission is not a company: nothing here counts in the headline.
    assert_eq!(report.headline, Headline::default());

    // The quiet extension asks for nothing broad, and is still accounted for.
    let mut artifacts: Vec<Facts> = report
        .evidence
        .iter()
        .filter_map(|(_, record)| match record {
            Record::Artifact(artifact) => Some((
                artifact.subject.id.clone(),
                artifact.subject.platform,
                artifact.facts.name.clone(),
                artifact.facts.publisher.clone(),
                artifact.facts.homepage.clone(),
            )),
            _ => None,
        })
        .collect();
    artifacts.sort();
    assert_eq!(
        artifacts,
        [
            (
                "abcdefghijklmnopabcdefghijklmnop".into(),
                Platform::Chromium,
                Some("Example Helper".into()),
                Some("Example Ltd".into()),
                Some("www.example.com".into())
            ),
            (
                "addon@example.org".into(),
                Platform::Firefox,
                Some("Example Proxy".into()),
                Some("Example Foundation".into()),
                Some("addons.example.org".into())
            ),
            (
                "ponmlkjihgfedcbaponmlkjihgfedcba".into(),
                Platform::Chromium,
                Some("Quiet Theme".into()),
                None,
                None
            ),
        ]
    );
    // Extensions given by path were found in no browser's profile.
    assert!(report.evidence.iter().all(|(_, record)| match record {
        Record::Artifact(artifact) => artifact.facts.browser.is_none(),
        _ => true,
    }));
}

/// The subject id, platform, name, publisher and home page of an extension.
type Facts = (String, Platform, Option<String>, Option<String>, Option<String>);

/// The manifest keys of the records behind claim number `index`, sorted.
fn found_keys(report: &Report, index: usize) -> Vec<String> {
    let mut keys: Vec<String> = report.claims[index]
        .evidence
        .iter()
        .map(|id| match report.evidence.get(id) {
            Some(Record::Edge(edge)) => edge.proof.token.clone(),
            _ => String::new(),
        })
        .collect();
    keys.sort();
    keys
}

#[test]
fn the_report_depends_on_neither_threads_nor_path_order() {
    let one = scan(&[EXTENSIONS, ADDON], 1);
    assert_eq!(scan(&[ADDON, EXTENSIONS], 4), one);
    assert_eq!(scan(&[EXTENSIONS, ADDON, EXTENSIONS], 8), one);
}

/// The report holds no path of the machine, wherever the extensions sit,
/// and the terminal summary counts them apart from apps.
#[test]
fn the_report_names_no_path_of_the_machine() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("Some Profile/Extensions");
    copy_tree(Path::new(EXTENSIONS), &copy);
    let output = exposure(&["scan", copy.to_str().unwrap(), ADDON]);
    let report = stdout(&output);
    assert_eq!(report, scan(&[EXTENSIONS, ADDON], 2), "the report depends on where the files are");
    for path in [dir.path().to_str().unwrap(), "Some Profile", "/Users/", "tests/fixtures"] {
        assert!(!report.contains(path), "{path}");
    }
    let summary = stderr(&output);
    assert!(summary.contains("scanned 0 apps and 3 browser extensions"), "{summary}");
}

/// `exposure report` derives the same report again from the saved evidence.
#[test]
fn a_saved_report_renders_again_to_the_same_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let saved = dir.path().join("report.json");
    let output = exposure(&["scan", EXTENSIONS, ADDON, "--json", saved.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));
    let again = stdout(&exposure(&["report", saved.to_str().unwrap()]));
    assert_eq!(again, fs::read_to_string(&saved).unwrap());
}

/// A single version folder and a single add-on may be named directly.
#[test]
fn one_extension_may_be_named_by_its_own_path() {
    let version = format!("{EXTENSIONS}/abcdefghijklmnopabcdefghijklmnop/2.1.0_0");
    let report: Report = serde_json::from_str(&scan(&[&version], 1)).unwrap();
    assert_eq!(report.claims.len(), 4);
    let report: Report = serde_json::from_str(&scan(&[ADDON], 1)).unwrap();
    assert_eq!(report.claims.len(), 5);
    // The folder above a version folder is not an extension by itself.
    let id_folder = format!("{EXTENSIONS}/abcdefghijklmnopabcdefghijklmnop");
    let report: Report = serde_json::from_str(&scan(&[&id_folder], 1)).unwrap();
    assert_eq!(report.claims.len(), 4, "the versions below an id folder are found");
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// An unpacked extension with these scripts, in a folder of its own below
/// `dir`, as a browser keeps one.
fn unpacked(dir: &Path, id: char, scripts: &[(&str, &str)]) -> PathBuf {
    let version = dir.join(String::from(id).repeat(32)).join("1.0_0");
    fs::create_dir_all(&version).unwrap();
    let manifest = br#"{"manifest_version": 3, "name": "Example", "version": "1.0"}"#;
    fs::write(version.join("manifest.json"), manifest).unwrap();
    for (name, text) in scripts {
        let path = version.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    version
}

/// What the scripts of an extension were said to hold: `id grade where count`.
fn shipped(report: &Report) -> Vec<String> {
    let mut found: Vec<String> = report
        .evidence
        .iter()
        .filter_map(|(_, record)| match record {
            Record::Edge(edge) if edge.edge == EdgeType::Channel => Some(format!(
                "{} {} {} {}",
                edge.object.id, edge.proof.token, edge.proof.location, edge.proof.count
            )),
            _ => None,
        })
        .collect();
    found.sort();
    found
}

/// The code of an SDK in an extension's scripts is found, in an unpacked
/// extension and in an archive, and is told as code it ships.
#[test]
fn an_sdk_in_the_scripts_of_an_extension_is_found() {
    const SEGMENT: &str =
        r#"this.lib={name:"analytics-node"};this.host=o.host||"https://api.segment.io";"#;
    const SECRET: &str = "canary-5b1f";
    let dir = tempfile::tempdir().unwrap();
    let text = format!("const key=\"{SECRET}\";{SEGMENT}");
    let folder = unpacked(dir.path(), 'a', &[("js/b.js", &text), ("js/a.mjs", SEGMENT)]);
    let addon = dir.path().join("shipped@example.org.xpi");
    let manifest = br#"{"manifest_version": 2, "name": "Example", "version": "1.0"}"#;
    let archive = ZipBuilder::new()
        .deflated("manifest.json", manifest)
        .deflated("js/b.js", text.as_bytes())
        .stored("js/a.mjs", SEGMENT.as_bytes());
    fs::write(&addon, archive.finish()).unwrap();
    for path in [&folder, &addon] {
        let html = dir.path().join("report.html");
        let (path, page) = (path.to_str().unwrap(), html.to_str().unwrap());
        let output = exposure(&["scan", path, "--json", "-", "--html", page]);
        let json = stdout(&output);
        let report: Report = serde_json::from_str(&json).unwrap();
        assert_eq!(shipped(&report), ["sdk/segment api.segment.io js/a.mjs 2"]);
        let claim =
            report.claims.iter().find(|claim| claim.object.id == "sdk/segment").expect("a claim");
        assert_eq!((claim.grade, claim.party), (Grade::Contains, Party::Unknown));
        assert!(claim.headline);
        let page = fs::read_to_string(&html).unwrap();
        assert!(page.contains("the contents of the extension's scripts"), "{page}");
        for said in [json, page, stderr(&output)] {
            assert!(!said.contains(SECRET), "text of a script got out");
        }
    }
}

/// What an extension blocks, looks for or compares with is not code it ships.
#[test]
fn a_host_an_extension_only_names_is_no_finding() {
    let names_nobody = [
        // A short block list: too short to be told by its length.
        r#"const block=["api.segment.io","bam.nr-data.net","api-js.mixpanel.com"];"#,
        // Google's script loader, which no extension can load.
        r#"if (src.startsWith("https://www.googletagmanager.com/gtag/js?id=")) hide(node);"#,
        r#"if (sender.origin === "https://challenges.cloudflare.com") allow();"#,
        r#"allow("https://challenges.cloudflare.com/turnstile/v0/api.js");"#,
        // The name alone, as the library's forks carry it.
        r#"lib={name:"analytics-node"};host="https://events.example.org";"#,
        // Two hosts of one company, as a block list has them.
        r#"const block=["us.i.posthog.com","app.posthog.com"];"#,
        // A CAPTCHA's script, which the extension lets through.
        r#"allow("https://www.google.com/recaptcha/api.js","www.recaptcha.net/recaptcha/");"#,
        // The patterns a browser takes for what to stop.
        r#"chrome.webRequest.onBeforeRequest.addListener(f,{urls:["*://api.segment.io/*","*://api-js.mixpanel.com/*"]},["blocking"]);"#,
        r#"const urls=["*://api.segment.io/v1/*","https://bam.nr-data.net/*","*://*.google-analytics.com/mp/collect*"];"#,
        r#"const filters="||api.segment.io/v1/t\n||heapanalytics.com/api^$third-party";"#,
        // An address that is no host token, alone in a list.
        r#"const block=["https://fpnpmcdn.net/"];"#,
        // The two names of Matomo's endpoint.
        r#"const block=["/matomo.php","/piwik.php"];"#,
    ];
    let dir = tempfile::tempdir().unwrap();
    for (number, script) in names_nobody.iter().enumerate() {
        let id = char::from(b'a' + u8::try_from(number).unwrap());
        let path = unpacked(dir.path(), id, &[("background.js", script)]);
        let report: Report = serde_json::from_str(&scan(&[path.to_str().unwrap()], 1)).unwrap();
        assert_eq!(shipped(&report), Vec::<String>::new(), "{script}");
    }
}

/// A polyfill of a Node module has the names of what an extension cannot do,
/// and a tool against fingerprinting has the names of what it overrides.
/// Neither shows that the extension is able to inspect the device.
#[test]
fn an_extension_is_not_said_to_inspect_the_device() {
    let scripts = [
        "exports.networkInterfaces = exports.getNetworkInterfaces = function () { return {} };",
        "override(window.OfflineAudioContext);override(gl.UNMASKED_RENDERER_WEBGL);\
         override(navigator.hardwareConcurrency);",
    ];
    let dir = tempfile::tempdir().unwrap();
    for script in scripts {
        let path = unpacked(dir.path(), 'a', &[("main.js", script)]);
        let report: Report = serde_json::from_str(&scan(&[path.to_str().unwrap()], 1)).unwrap();
        assert!(report.claims.is_empty(), "{script}");
    }
}

/// The addresses in the rules that take a service's data and serve no script.
/// Any other is one a page loads the service's script from.
const TAKES_DATA: [&str; 35] = [
    "api-iam.intercom.io",
    "api-js.datadome.co",
    "api-js.mixpanel.com",
    "api.amplitude.com",
    "api.eu.amplitude.com",
    "api.fpjs.io",
    "api.hcaptcha.com",
    "api.mixpanel.com",
    "api.raygun.io",
    "api.rollbar.com",
    "api.segment.io",
    "api.statsigcdn.com",
    "api2.amplitude.com",
    "api3.siftscience.com",
    "bam.nr-data.net",
    "collector.newrelic.com",
    "eu.aptabase.com",
    // Where PostHog's library sends its events, as `us.i.posthog.com` is.
    "eu.i.posthog.com",
    "featureassets.org/v1",
    "google-analytics.com/mp/collect",
    "h-sdk.online-metrix.net",
    "heapanalytics.com/api",
    "m.castle.io",
    "nom.telemetrydeck.com",
    "notify.bugsnag.com",
    "play.googleapis.com/log",
    "prodregistryv2.org/v1",
    "r.logrocket.io",
    "r.lr-ingest.io",
    "sessions.bugsnag.com",
    "statsigapi.net/v1",
    "track-eu.customer.io",
    "track.customer.io",
    "us.aptabase.com",
    "us.i.posthog.com",
];

/// An extension cannot load a script from the web, so the address of one in
/// its code is something it looks for. This goes through every address in the
/// rules: a new one that serves a script must be known as such, and one that
/// does not must be added to the list above.
#[test]
fn the_address_of_a_script_on_the_web_names_nobody() {
    let pack: serde_json::Value = serde_json::from_slice(PACK).unwrap();
    let mut addresses: Vec<&str> = pack["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|rule| rule["match"]["content_literal"].as_array())
        .flatten()
        .filter(|token| token["at"] == "host" || token["lit"].as_str().unwrap().contains('/'))
        .map(|token| token["lit"].as_str().unwrap())
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    let dir = tempfile::tempdir().unwrap();
    let mut named = Vec::new();
    for address in &addresses {
        let below = address.trim_start_matches("https://").trim_end_matches('/');
        let script = format!("if (src.startsWith(\"https://{below}/a/b.js\")) hide(node);");
        let path = unpacked(dir.path(), 'a', &[("main.js", &script)]);
        let report: Report = serde_json::from_str(&scan(&[path.to_str().unwrap()], 1)).unwrap();
        if !shipped(&report).is_empty() {
            named.push(*address);
        }
    }
    assert_eq!(named, TAKES_DATA);
}

/// PostHog's library holds its default host as a bare string and starts each
/// line it logs with its name. A blocker has the host without the name, and a
/// program that only speaks of the library has the name without a host.
#[test]
fn the_name_of_posthog_s_library_tells_it_from_a_block_list() {
    let (us, eu) = (r#"host="https://us.i.posthog.com";"#, r#"host="https://eu.i.posthog.com";"#);
    let name = r#"log("[PostHog.js]");"#;
    let dir = tempfile::tempdir().unwrap();
    for (script, named) in [
        (format!("{name}{us}"), true),
        (format!("{name}{eu}"), true),
        (us.to_owned(), false),
        (eu.to_owned(), false),
        (name.to_owned(), false),
    ] {
        let path = unpacked(dir.path(), 'a', &[("main.js", &script)]);
        let report: Report = serde_json::from_str(&scan(&[path.to_str().unwrap()], 1)).unwrap();
        let claims = report.claims.iter().filter(|claim| claim.object.id == "sdk/posthog");
        assert_eq!(claims.count(), usize::from(named), "{script}");
    }
}

/// Beside another marker of its rule the address of a script is told too.
#[test]
fn the_address_of_a_script_is_told_beside_another_marker() {
    let dir = tempfile::tempdir().unwrap();
    let script =
        r#"load("https://cdn.segment.com/v1/projects");post("https://api.segment.io/v1/t");"#;
    let path = unpacked(dir.path(), 'a', &[("main.js", script)]);
    let report: Report = serde_json::from_str(&scan(&[path.to_str().unwrap()], 1)).unwrap();
    assert_eq!(
        shipped(&report),
        ["sdk/segment api.segment.io main.js 1", "sdk/segment cdn.segment.com main.js 1"]
    );
}

/// The digest covers every script, a link is not followed, and a script that
/// was passed over is said.
#[cfg(unix)]
#[test]
fn every_script_is_covered_and_none_outside_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside.js");
    fs::write(&outside, "https://api.eu.amplitude.com/2/httpapi api2.amplitude.com").unwrap();
    let path = unpacked(dir.path(), 'a', &[("main.js", "one")]);
    std::os::unix::fs::symlink(&outside, path.join("linked.js")).unwrap();
    let read = || -> Report { serde_json::from_str(&scan(&[path.to_str().unwrap()], 1)).unwrap() };
    let digest = |report: &Report| {
        report.evidence.iter().find_map(|(_, record)| match record {
            Record::Artifact(artifact) => Some(artifact.subject.digest),
            _ => None,
        })
    };
    let before = read();
    assert_eq!(shipped(&before), Vec::<String>::new());
    let notes: Vec<String> = before
        .evidence
        .iter()
        .filter_map(|(_, record)| match record {
            Record::Coverage(note) => Some(format!(
                "{:?} {:?}",
                note.reason,
                note.location.as_ref().map(ToString::to_string)
            )),
            _ => None,
        })
        .collect();
    assert_eq!(notes, [r#"Link Some("linked.js")"#]);
    fs::write(path.join("main.js"), "two").unwrap();
    assert_ne!(digest(&before), digest(&read()));
}
