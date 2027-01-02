//! The rule-pack source compiler and its lints.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "test code")]

use xs_model::carried::DataKind;
use xs_model::matcher::{Boundary, MatcherKind};
use xs_rules::compile::{Compiled, Problem, SourceFile, compile};

const PACK: &str = r#"
layer = "core"
version = 3
license = "CC-BY-4.0"

[[category]]
id = "crash_reporting"
name = "Crash reporting"
headline = false

[[category]]
id = "analytics"
name = "Analytics"
headline = true

[[category]]
id = "component"
name = "Component"
headline = false
"#;

const ENTITIES: &str = r#"
[[entity]]
id = "sentry"
name = "Functional Software, Inc. (Sentry)"
website = "https://sentry.io/"
domains = ["sentry.io", "sentry-cdn.com"]
sources = ["https://sentry.io/terms/", "https://sentry.io/about/"]

[[entity]]
id = "posthog"
name = "PostHog Inc."
website = "https://posthog.com/"
team_ids = ["PH0000TEAM", "ABCDE12345"]
app_ids = ["com.posthog", "com.posthog.android"]
domains = ["posthog.com"]
sources = ["https://posthog.com/terms"]
"#;

const SENTRY: &str = r#"
id = "sdk/sentry"
name = "Sentry"
entity = "sentry"
category = "crash_reporting"
sources = ["https://example.com/b", "https://example.com/a"]
notes = ["note:two", "note:one"]

[match]
npm_package = ["@sentry/electron", "@sentry/browser"]
apple_framework = ["Sentry.framework"]
content_literal = [{ lit = "sentry.javascript.", at = "word" }]
macho_token = [{ lit = "SentryCrashMonitor", at = "word" }, { lit = "SentryAppStartTracker", at = "word" }]
min_distinct = { macho_token = 2 }
"#;

const SPARKLE: &str = r#"
id = "sdk/sparkle"
name = "Sparkle"
component = true
category = "component"
sources = ["https://example.com/sparkle"]

[match]
apple_framework = ["Sparkle.framework"]
"#;

fn files<'a>(rules: &[(&'a str, &'a str)]) -> Vec<SourceFile<'a>> {
    let mut files = vec![
        SourceFile { path: "pack.toml", text: PACK },
        SourceFile { path: "entities.toml", text: ENTITIES },
    ];
    files.extend(rules.iter().map(|&(path, text)| SourceFile { path, text }));
    files
}

fn good() -> Vec<SourceFile<'static>> {
    files(&[("sdk/sentry.toml", SENTRY), ("sdk/sparkle.toml", SPARKLE)])
}

fn compiled(files: &[SourceFile<'_>]) -> Compiled {
    compile(files).unwrap_or_else(|problems| panic!("{problems:#?}"))
}

/// The problems for one rule file that replaces the Sentry rule.
fn problems_for(rule: &str) -> Vec<String> {
    let files = files(&[("sdk/sentry.toml", rule), ("sdk/sparkle.toml", SPARKLE)]);
    problems(&files)
}

fn problems(files: &[SourceFile<'_>]) -> Vec<String> {
    compile(files)
        .expect_err("expected the sources to be refused")
        .iter()
        .map(Problem::to_string)
        .collect()
}

/// The Sentry rule with its `[match]` table replaced.
fn with_match(table: &str) -> String {
    let head = SENTRY.split("[match]").next().unwrap();
    format!("{head}[match]\n{table}\n")
}

fn assert_one(problems: &[String], needle: &str) {
    assert_eq!(problems.len(), 1, "{problems:#?}");
    assert!(problems[0].contains(needle), "{problems:#?}\n  does not mention: {needle}");
}

#[test]
fn good_sources_compile_to_a_sorted_layer() {
    let Compiled { layer, bytes } = compiled(&good());
    assert_eq!(
        (layer.layer.as_str(), layer.version, layer.license.as_str()),
        ("core", 3, "CC-BY-4.0")
    );
    let ids = |list: Vec<&str>| list.join(",");
    assert_eq!(
        ids(layer.categories.iter().map(|c| c.id.as_str()).collect()),
        "analytics,component,crash_reporting"
    );
    assert_eq!(ids(layer.entities.iter().map(|e| e.id.as_str()).collect()), "posthog,sentry");
    assert_eq!(ids(layer.rules.iter().map(|r| r.id.as_str()).collect()), "sdk/sentry,sdk/sparkle");

    let sentry = &layer.rules[0];
    assert_eq!(sentry.entity.as_deref(), Some("sentry"));
    assert_eq!(sentry.sources, ["https://example.com/a", "https://example.com/b"]);
    assert_eq!(sentry.notes, ["note:one", "note:two"]);
    let npm = &sentry.matchers[&MatcherKind::NpmPackage];
    assert_eq!(
        npm.iter().map(|t| t.lit.as_str()).collect::<Vec<_>>(),
        ["@sentry/browser", "@sentry/electron"]
    );
    assert!(
        npm.iter().all(|token| token.at == Boundary::Exact),
        "bare strings get the kind's default"
    );
    assert_eq!(sentry.matchers[&MatcherKind::ContentLiteral][0].at, Boundary::Word);
    assert_eq!(sentry.min_distinct[&MatcherKind::MachoToken], 2);

    let sparkle = &layer.rules[1];
    assert_eq!(sparkle.entity, None, "a component has no entity");

    // The bytes are the canonical JSON of the layer and nothing else.
    assert_eq!(bytes, xs_model::canon::to_vec(&layer).unwrap());
    assert_eq!(serde_json::from_slice::<xs_model::pack::Layer>(&bytes).unwrap(), layer);
}

/// Build plan, task 3: compiling twice gives identical bytes.
#[test]
fn compiling_twice_gives_identical_bytes() {
    assert_eq!(compiled(&good()).bytes, compiled(&good()).bytes);
}

#[test]
fn file_order_and_table_order_do_not_reach_the_bytes() {
    let reference = compiled(&good()).bytes;

    let mut reversed = good();
    reversed.reverse();
    assert_eq!(compiled(&reversed).bytes, reference);

    // The same rule with its keys, tokens and lists written in another order.
    let reordered = r#"
category = "crash_reporting"
notes = ["note:one", "note:two"]
sources = ["https://example.com/a", "https://example.com/b", "https://example.com/a"]
name = "Sentry"
entity = "sentry"
id = "sdk/sentry"

[match]
min_distinct = { macho_token = 2 }
macho_token = [{ at = "word", lit = "SentryAppStartTracker" }, { lit = "SentryCrashMonitor", at = "word" }]
content_literal = [{ lit = "sentry.javascript.", at = "word" }]
apple_framework = ["Sentry.framework"]
npm_package = ["@sentry/browser", "@sentry/electron"]
"#;
    let files = files(&[("sdk/sparkle.toml", SPARKLE), ("sdk/sentry.toml", reordered)]);
    assert_eq!(compiled(&files).bytes, reference);
}

/// Build plan, task 3: a 5-byte unanchored token is rejected.
#[test]
fn a_five_byte_unanchored_token_is_rejected() {
    let problems =
        problems_for(&with_match(r#"content_literal = [{ lit = "abcde", at = "none" }]"#));
    assert_one(&problems, "content_literal token `abcde` is 5 bytes");
    assert!(problems[0].starts_with("sdk/sentry.toml: "));
}

#[test]
fn short_content_tokens_are_refused_with_advice_the_matcher_allows() {
    // `content_literal` and `macho_token` have no `exact` boundary
    // (`MatcherKind::boundaries`), so the only way out is a longer token.
    for (table, kind) in [
        (r#"content_literal = [{ lit = "abcdefg", at = "word" }]"#, "content_literal"),
        (r#"content_literal = [{ lit = "x.a.co", at = "host" }]"#, "content_literal"),
        (r#"macho_token = [{ lit = "abcdefg", at = "none" }]"#, "macho_token"),
    ] {
        let problems = problems_for(&with_match(table));
        assert_one(&problems, &format!("{kind} token"));
        assert!(problems[0].contains("must be at least 8 bytes"), "{problems:#?}");
        assert!(!problems[0].contains("exact"), "{problems:#?}");
    }
    // Which is why `exact` must not be offered: taking it is refused.
    let exact =
        problems_for(&with_match(r#"content_literal = [{ lit = "abcdefg", at = "exact" }]"#));
    assert_one(&exact, "cannot use the `exact` boundary");
    // `dex_string` does allow `exact`, so there the advice stands.
    let dex = problems_for(&with_match(r#"dex_string = [{ lit = "abcdefg", at = "word" }]"#));
    assert_one(&dex, "dex_string token");
    assert!(dex[0].contains("needs the `exact` boundary"), "{dex:#?}");
    // Eight bytes is long enough, and a short token may be exact.
    compiled(&files(&[(
        "sdk/sentry.toml",
        &with_match(r#"content_literal = [{ lit = "abcdefgh", at = "none" }]"#),
    )]));
    compiled(&files(&[(
        "sdk/sentry.toml",
        &with_match(r#"dex_string = [{ lit = "abc", at = "exact" }]"#),
    )]));
    // Table matchers are not content matchers; their tokens may be short.
    compiled(&files(&[("sdk/sentry.toml", &with_match(r#"npm_package = ["ws"]"#))]));
}

#[test]
fn bare_brand_domains_are_rejected_as_content_tokens() {
    for domain in [
        "doubleclick.net",
        ".google.com",
        "google-analytics.com",
        "example.co.uk",
        "googleapis.com",
        "DoubleClick.NET",
    ] {
        let table = format!(r#"content_literal = [{{ lit = "{domain}", at = "host" }}]"#);
        let problems = problems_for(&with_match(&table));
        assert_one(&problems, "bare registrable domain");
    }
    // Specific endpoints, and dotted identifiers that are not domains.
    for fine in [
        "us.i.posthog.com",
        "firebase-settings.crashlytics.com",
        "firebaseinstallations.googleapis.com",
        "api.example.co.uk",
        "sentry.javascript.",
        "posthog.capture",
        "com.google.firebase.crashlytics",
    ] {
        let table = format!(r#"content_literal = [{{ lit = "{fine}", at = "word" }}]"#);
        compiled(&files(&[("sdk/sentry.toml", &with_match(&table))]));
    }
    // A privacy manifest declares tracking domains; a bare one is expected there.
    compiled(&files(&[(
        "sdk/sentry.toml",
        &with_match(r#"privacy_manifest = ["doubleclick.net"]"#),
    )]));
}

#[test]
fn content_tokens_must_state_their_boundary() {
    let problems = problems_for(&with_match(r#"content_literal = ["sentry.javascript."]"#));
    assert_one(&problems, "must state its boundary");
}

#[test]
fn a_boundary_must_suit_its_matcher() {
    let problems = problems_for(&with_match(
        r#"apple_framework = [{ lit = "Sentry.framework", at = "none" }]"#,
    ));
    assert_one(
        &problems,
        "apple_framework token `Sentry.framework` cannot use the `none` boundary",
    );
    let problems = problems_for(&with_match(
        r#"content_literal = [{ lit = "sentry.javascript.", at = "prefix" }]"#,
    ));
    assert_one(&problems, "cannot use the `prefix` boundary");
    let problems = problems_for(&with_match(
        r#"content_literal = [{ lit = "sentry.javascript.", at = "regex" }]"#,
    ));
    assert_one(&problems, "unknown boundary `regex`");
}

/// Only a token that is searched for in text can be marked as no evidence,
/// and a rule needs one that is.
#[test]
fn a_content_token_can_be_marked_as_no_evidence() {
    let marked = r#"{ lit = "js.example.com", at = "host", alone = false }"#;
    let other = r#"{ lit = "js.example.com/load/", at = "none" }"#;
    let rule = with_match(&format!("content_literal = [{marked}, {other}]"));
    let files = files(&[("sdk/sentry.toml", &rule), ("sdk/sparkle.toml", SPARKLE)]);
    let layer = compiled(&files).layer;
    let tokens: Vec<(&str, bool)> = layer.rules[0].matchers[&MatcherKind::ContentLiteral]
        .iter()
        .map(|token| (token.lit.as_str(), token.alone))
        .collect();
    assert_eq!(tokens, [("js.example.com", false), ("js.example.com/load/", true)]);

    let only = "only a content token can have `alone`";
    for refused in [
        r#"privacy_manifest = [{ lit = "js.example.com", at = "host", alone = false }]"#,
        r#"content_literal = [{ lit = "js.example.com", at = "host", alone = true }]"#,
    ] {
        assert_one(&problems_for(&with_match(refused)), only);
    }
    let problems = problems_for(&with_match(&format!("content_literal = [{marked}]")));
    assert_one(&problems, "has no tokens that are evidence");
}

/// The matcher for hosts a privacy manifest declares: a token is a whole
/// host or, with the `host` boundary, a parent of one. Nothing is searched
/// for.
#[test]
fn privacy_manifest_takes_exact_and_host_tokens() {
    let table = r#"
privacy_manifest = ["eu.i.posthog.com", { lit = "i.posthog.com", at = "host" }]
"#;
    let rule = with_match(table);
    let files = files(&[("sdk/sentry.toml", &rule), ("sdk/sparkle.toml", SPARKLE)]);
    let layer = compiled(&files).layer;
    let tokens: Vec<(&str, Boundary)> = layer.rules[0].matchers[&MatcherKind::PrivacyManifest]
        .iter()
        .map(|token| (token.lit.as_str(), token.at))
        .collect();
    assert_eq!(tokens, [("eu.i.posthog.com", Boundary::Exact), ("i.posthog.com", Boundary::Host)]);

    for refused in ["word", "prefix", "none"] {
        let table =
            format!(r#"privacy_manifest = [{{ lit = "i.posthog.com", at = "{refused}" }}]"#);
        assert_one(
            &problems_for(&with_match(&table)),
            &format!("cannot use the `{refused}` boundary"),
        );
    }
}

/// An update feed host is reported as itself and no rule maps it to an SDK
/// (rules/README.md), so `update_feed` is not a matcher a rule may name.
#[test]
fn a_rule_cannot_list_update_feed_tokens() {
    for table in [
        r#"update_feed = ["updates.vendor.example"]"#,
        r#"update_feed = [{ lit = "vendor.example", at = "host" }]"#,
        r#"update_feed = [{ lit = "updates.vendor.example", at = "exact" }]"#,
    ] {
        let table = format!("npm_package = [\"@sentry/electron\"]\n{table}");
        assert_one(&problems_for(&with_match(&table)), "unknown matcher `update_feed`");
    }
    let table = "npm_package = [\"a\", \"b\"]\n[match.min_distinct]\nupdate_feed = 2";
    assert_one(
        &problems_for(&with_match(table)),
        "min_distinct names unknown matcher `update_feed`",
    );
}

#[test]
fn malformed_tokens_and_tables_are_rejected() {
    assert_one(&problems_for(&with_match(r#"npm_package = ["has space"]"#)), "printable ASCII");
    assert_one(&problems_for(&with_match(r#"npm_package = [""]"#)), "printable ASCII");
    assert_one(&problems_for(&with_match(r#"npm_package = ["café"]"#)), "printable ASCII");
    assert_one(
        &problems_for(&with_match(r#"npm_package = [7]"#)),
        "must be a string or a { lit, at } table",
    );
    assert_one(&problems_for(&with_match(r#"npm_package = "left-pad""#)), "must be an array");
    assert_one(&problems_for(&with_match(r#"npm_package = []"#)), "has no tokens");
    assert_one(&problems_for(&with_match(r#"npm_package = ["a", "a"]"#)), "lists token `a` twice");
    assert_one(
        &problems_for(&with_match(
            r#"content_literal = [{ lit = "sentry.javascript.", at = "word", extra = 1 }]"#,
        )),
        "must be { lit",
    );
    // `alone` is a boolean, and one token of a rule at least stands alone.
    assert_one(
        &problems_for(&with_match(
            r#"content_literal = [{ lit = "acme-library", at = "word", alone = "no" }]"#,
        )),
        "only a content token can have `alone`",
    );
    assert_one(
        &problems_for(&with_match(
            r#"content_literal = [{ lit = "acme-library", at = "word", alone = false }]"#,
        )),
        "no tokens that are evidence",
    );
    assert_one(&problems_for(&with_match(r#"regex = ["sentry.*"]"#)), "unknown matcher `regex`");
    assert_one(&problems_for(&with_match("")), "has no tokens");
}

#[test]
fn min_distinct_is_checked() {
    let rule = |minimum: &str| {
        with_match(&format!(
            "macho_token = [{{ lit = \"SentryCrashMonitor\", at = \"word\" }}, {{ lit = \"SentryAppStartTracker\", at = \"word\" }}]\n\
             min_distinct = {minimum}"
        ))
    };
    assert_one(&problems_for(&rule("{ macho_token = 3 }")), "min_distinct for macho_token");
    assert_one(&problems_for(&rule("{ macho_token = 1 }")), "min_distinct for macho_token");
    assert_one(&problems_for(&rule("{ dex_string = 2 }")), "min_distinct for dex_string");
    assert_one(&problems_for(&rule("{ nonsense = 2 }")), "unknown matcher `nonsense`");
    assert_one(&problems_for(&rule("{ macho_token = \"two\" }")), "must be a whole number");
    assert_one(&problems_for(&rule("2")), "must be a table");
}

/// What a vendor's request carries is compiled in one order, and refused
/// where a report could not count it.
#[test]
fn what_a_request_carries_is_checked_and_sorted() {
    let rule = |carried: &str| {
        let table = "cache_param = [\"aa\", \"bb\", \"cc\"]\nmin_distinct = { cache_param = 2 }\n";
        format!("{}{carried}", with_match(table))
    };
    let title = "[[carried]]\nkind = \"page_title\"\nnames = [\"t\"]\nabout = \"The title.\"\n";
    let account =
        "[[carried]]\nkind = \"account_id\"\nnames = [\"uid\", \"ui\"]\nabout = \"The ID.\"\n";
    let text = rule(&format!("{title}{account}"));
    let layer = compiled(&files(&[("sdk/sentry.toml", &text)])).layer;
    let carried = &layer.rules[0].carried;
    assert_eq!(carried[0].kind, DataKind::AccountId);
    assert_eq!(carried[0].names, ["ui", "uid"]);
    assert_eq!(carried[1].kind, DataKind::PageTitle);

    for (carried, needle) in [
        (title.replace("page_title", "mood"), "unknown variant"),
        (format!("{title}{title}"), "listed twice or out of order"),
        (format!("{title}{}", account.replace("uid", "t")), "a parameter is listed twice"),
        (title.replace("[\"t\"]", "[]"), "names no parameter"),
        (title.replace("[\"t\"]", "[\"a b\"]"), "not one a query parameter can have"),
        (title.replace("about", "source"), "unknown field"),
    ] {
        assert_one(&problems_for(&rule(&carried)), needle);
    }
    let bare = format!("{}{title}", with_match("npm_package = [\"@sentry/electron\"]\n"));
    assert_one(&problems_for(&bare), "no `cache_param` tokens");
}

#[test]
fn a_rule_names_an_entity_or_is_a_component() {
    let neither = SENTRY.replace("entity = \"sentry\"\n", "");
    assert_one(&problems_for(&neither), "name the `entity`");
    let both = SENTRY.replace("entity = \"sentry\"\n", "entity = \"sentry\"\ncomponent = true\n");
    assert_one(&problems_for(&both), "not both");
}

#[test]
fn ids_sources_and_notes_are_checked() {
    assert_one(
        &problems_for(&SENTRY.replace("sdk/sentry", "sdk/sentri")),
        "must be `sdk/sentry` to match the file name",
    );
    assert_one(
        &problems_for(
            &SENTRY.replace(r#"["https://example.com/b", "https://example.com/a"]"#, "[]"),
        ),
        "cite at least one source",
    );
    assert_one(
        &problems_for(&SENTRY.replace("https://example.com/b", "http://example.com/b")),
        "must be an https:// URL",
    );
    assert_one(&problems_for(&SENTRY.replace("note:two", "Has Spaces")), "note `Has Spaces`");
    assert_one(&problems_for(&SENTRY.replace("name = \"Sentry\"", "nmae = \"Sentry\"")), "nmae");
}

#[test]
fn references_must_resolve() {
    assert_one(
        &problems_for(&SENTRY.replace("entity = \"sentry\"", "entity = \"nobody\"")),
        "unknown entity `nobody`",
    );
    assert_one(
        &problems_for(&SENTRY.replace("crash_reporting", "astrology")),
        "unknown category `astrology`",
    );
}

#[test]
fn two_rules_cannot_claim_one_token() {
    let thief = SPARKLE.replace("Sparkle.framework", "Sentry.framework");
    let files = files(&[("sdk/sentry.toml", SENTRY), ("sdk/sparkle.toml", &thief)]);
    let problems = problems(&files);
    assert_one(
        &problems,
        "apple_framework token `Sentry.framework` is already claimed by `sdk/sentry`",
    );
}

/// The entities file with one line replaced.
fn entities_with(from: &str, to: &str) -> Vec<String> {
    assert!(ENTITIES.contains(from), "{from}");
    let entities = ENTITIES.replace(from, to);
    let files = [
        SourceFile { path: "pack.toml", text: PACK },
        SourceFile { path: "entities.toml", text: &entities },
        SourceFile { path: "sdk/sparkle.toml", text: SPARKLE },
    ];
    problems(&files)
}

#[test]
fn entities_need_https_sources() {
    assert_one(
        &entities_with("\"https://sentry.io/terms/\"", "\"see wikipedia\""),
        "source `see wikipedia` must be an https:// URL",
    );
    assert_one(
        &entities_with("sources = [\"https://posthog.com/terms\"]", "sources = []"),
        "entity `posthog` must cite at least one source",
    );
    assert_one(&entities_with("sources = [\"https://posthog.com/terms\"]\n", ""), "sources");
}

#[test]
fn the_identifiers_of_an_entity_compile_in_a_fixed_order() {
    let layer = compiled(&good()).layer;
    let posthog = layer.entities.iter().find(|entity| entity.id == "posthog").unwrap();
    assert_eq!(posthog.team_ids, ["ABCDE12345", "PH0000TEAM"]);
    assert_eq!(posthog.app_ids, ["com.posthog", "com.posthog.android"]);
    assert_eq!(posthog.domains, ["posthog.com"]);
    let sentry = layer.entities.iter().find(|entity| entity.id == "sentry").unwrap();
    assert_eq!(sentry.domains, ["sentry-cdn.com", "sentry.io"]);
    assert_eq!(sentry.sources, ["https://sentry.io/about/", "https://sentry.io/terms/"]);
    assert!(sentry.team_ids.is_empty() && sentry.app_ids.is_empty());
}

#[test]
fn a_listed_domain_must_be_somebody_s_own() {
    let with_domain = |domain: &str| {
        entities_with("domains = [\"posthog.com\"]", &format!("domains = [\"{domain}\"]"))
    };
    // A suffix registries operate belongs to no company.
    assert_one(&with_domain("co.uk"), "domain `co.uk` is a public suffix");
    assert_one(
        &with_domain("posthog.notatld"),
        "domain `posthog.notatld` is under no public suffix",
    );
    // A suffix a company operates for its users is that company's.
    assert_eq!(compile(&files_with_domain("githubusercontent.com")).err(), None);
    assert_eq!(compile(&files_with_domain("eu.posthog.com")).err(), None);
    // The shape of a host is a structural check, which every loader repeats.
    assert_one(&with_domain("PostHog.com"), "malformed domain `PostHog.com`");
    assert_one(&with_domain("https://posthog.com"), "malformed domain `https://posthog.com`");
    // One domain, one entity.
    assert_one(&with_domain("sentry.io"), "domain `sentry.io` is listed more than once");
}

/// The good sources with PostHog's domain replaced. The text is leaked so
/// that the files can borrow it; a test process is short-lived.
fn files_with_domain(domain: &str) -> Vec<SourceFile<'static>> {
    let entities: &'static str = Box::leak(
        ENTITIES
            .replace("domains = [\"posthog.com\"]", &format!("domains = [\"{domain}\"]"))
            .into_boxed_str(),
    );
    vec![
        SourceFile { path: "pack.toml", text: PACK },
        SourceFile { path: "entities.toml", text: entities },
        SourceFile { path: "sdk/sparkle.toml", text: SPARKLE },
    ]
}

#[test]
fn a_listed_app_id_must_be_as_long_as_a_registrable_domain() {
    let with_app_ids = |list: &str| {
        entities_with(
            "app_ids = [\"com.posthog\", \"com.posthog.android\"]",
            &format!("app_ids = [{list}]"),
        )
    };
    // `uk.co` would cover every app id of every company under `co.uk`.
    assert_one(&with_app_ids("\"uk.co\""), "app id `uk.co` read backwards (`co.uk`) is no domain");
    assert_one(&with_app_ids("\"notatld.posthog\""), "app id `notatld.posthog` read backwards");
    assert_one(&with_app_ids("\"com\""), "app id `com` read backwards (`com`) is no domain");
    assert_one(&with_app_ids("\"com.PostHog\""), "malformed app id `com.PostHog`");
    assert_one(
        &with_app_ids("\"com.posthog\", \"com.posthog\""),
        "app id `com.posthog` is listed more than once",
    );
}

#[test]
fn a_listed_team_id_must_have_the_shape_of_one() {
    let with_team_ids = |list: &str| {
        entities_with(
            "team_ids = [\"PH0000TEAM\", \"ABCDE12345\"]",
            &format!("team_ids = [{list}]"),
        )
    };
    assert_one(&with_team_ids("\"ph0000team\""), "malformed team id `ph0000team`");
    assert_one(&with_team_ids("\"PH0000\""), "malformed team id `PH0000`");
    assert_one(
        &with_team_ids("\"PH0000TEAM\", \"PH0000TEAM\""),
        "team id `PH0000TEAM` is listed more than once",
    );
}

#[test]
fn the_layer_files_themselves_are_checked() {
    let no_pack = [SourceFile { path: "entities.toml", text: ENTITIES }];
    assert_one(&problems(&no_pack), "pack.toml: missing");

    let mut stray = good();
    stray.push(SourceFile { path: "sdk/nested/x.toml", text: SPARKLE });
    assert_one(&problems(&stray), "unexpected file");

    let mut twice = good();
    twice.push(SourceFile { path: "sdk/sparkle.toml", text: SPARKLE });
    assert_one(&problems(&twice), "listed more than once");

    let zero = PACK.replace("version = 3", "version = 0");
    let files = [
        SourceFile { path: "pack.toml", text: &zero },
        SourceFile { path: "sdk/sparkle.toml", text: SPARKLE },
    ];
    assert_one(&problems(&files), "version must be at least 1");

    let broken = [SourceFile { path: "pack.toml", text: "layer = " }];
    assert_eq!(problems(&broken).len(), 1);
}

#[test]
fn fixtures_are_checked_and_stay_out_of_the_compiled_layer() {
    let fixture = |sha: &str, expect: &str| {
        format!(
            "{SENTRY}\n[[fixture]]\nsha256 = \"{sha}\"\nurl = \"https://example.com/app.zip\"\nexpect = [{expect}]\n"
        )
    };
    let sha = "8aa0e5bf089ace014976eb8cae42a857ceb0604a7d2f00870419a3f03c588293";
    compiled(&files(&[("sdk/sentry.toml", &fixture(sha, "\"content_literal\""))]));

    assert_one(&problems_for(&fixture("8AA0", "\"content_literal\"")), "64 lowercase hex");
    assert_one(&problems_for(&fixture(sha, "\"dex_string\"")), "which the rule has no tokens for");
    assert_one(&problems_for(&fixture(sha, "\"guesswork\"")), "unknown matcher `guesswork`");
    assert_one(&problems_for(&fixture(sha, "")), "at least one matcher");

    // Fixtures stay out of the compiled layer; they are for CI.
    let with = compiled(&files(&[("sdk/sentry.toml", &fixture(sha, "\"content_literal\""))]));
    let without = compiled(&files(&[("sdk/sentry.toml", SENTRY)]));
    assert_eq!(with.bytes, without.bytes);
}

#[test]
fn every_problem_is_reported_at_once_in_a_fixed_order() {
    let bad_sentry = with_match(
        r#"content_literal = [{ lit = "abcde", at = "none" }, { lit = "doubleclick.net", at = "host" }]"#,
    );
    let bad_sparkle = SPARKLE.replace("component = true\n", "");
    let forward = files(&[("sdk/sentry.toml", &bad_sentry), ("sdk/sparkle.toml", &bad_sparkle)]);
    let mut backward = forward.clone();
    backward.reverse();

    let found = problems(&forward);
    assert_eq!(found.len(), 3, "{found:#?}");
    assert_eq!(found, problems(&backward));
    assert!(found.is_sorted());
}

const POSTHOG: &str = r#"
id = "sdk/posthog"
name = "PostHog"
entity = "posthog"
category = "analytics"
sources = ["https://example.com/posthog"]

[match]
npm_package = ["posthog-js"]
"#;

/// Advice about one app, and hosts added to the PostHog rule.
const FIXES: &str = r#"
[[app]]
id = "example-notes"
name = "Example Notes"
apps = [
    { platform = "macos", id = "com.example.Notes" },
    { platform = "android", id = "com.example.notes" },
]
sources = ["https://example.com/help/privacy", "https://example.com/help/privacy"]

[[app.setting]]
covers = ["crash_reporting", "analytics"]
steps = "Settings > Privacy > Share usage data: off"

[[app.setting]]
covers = ["analytics"]
steps = "Settings > Account > Product emails: off"
note = "The account setting applies to every device you sign in on."

[[app.no_setting]]
covers = ["component"]
says = "Example documents no setting for its updater."

[[app.alternative]]
name = "Other Notes"
website = "https://other.example/"
about = "a notes app built without telemetry"

[[sdk]]
rule = "sdk/posthog"
block = ["us.i.posthog.com", "eu.i.posthog.com"]
sources = ["https://posthog.com/docs/advanced/proxy"]
"#;

fn with_fixes(fixes: &str) -> Vec<SourceFile<'_>> {
    let mut files = files(&[
        ("sdk/sentry.toml", SENTRY),
        ("sdk/sparkle.toml", SPARKLE),
        ("sdk/posthog.toml", POSTHOG),
    ]);
    files.push(SourceFile { path: "fixes.toml", text: fixes });
    files
}

#[test]
fn fixes_compile_into_the_layer_in_a_fixed_order() {
    let layer = compiled(&with_fixes(FIXES)).layer;
    let [app] = layer.fixes.apps.as_slice() else { panic!("{:#?}", layer.fixes) };
    assert_eq!(app.id, "example-notes");
    // The apps and what a setting covers are sets; the steps keep the
    // order a reader is told them in.
    assert_eq!(app.apps[0].id, "com.example.notes");
    assert_eq!(app.settings[0].covers, ["analytics", "crash_reporting"]);
    assert!(app.settings[1].steps.contains("Product emails"));
    assert_eq!(app.sources, ["https://example.com/help/privacy"]);
    assert_eq!(layer.fixes.sdks[0].block, ["eu.i.posthog.com", "us.i.posthog.com"]);

    // The same advice in another order of tables gives the same bytes.
    let reordered = FIXES.replace(
        "    { platform = \"macos\", id = \"com.example.Notes\" },\n    { platform = \"android\", id = \"com.example.notes\" },",
        "    { platform = \"android\", id = \"com.example.notes\" },\n    { platform = \"macos\", id = \"com.example.Notes\" },",
    );
    assert_ne!(reordered, FIXES);
    assert_eq!(compiled(&with_fixes(&reordered)).bytes, compiled(&with_fixes(FIXES)).bytes);

    // A layer without the file gives the layer it gave before the file
    // existed: no `fixes` key at all.
    let plain = String::from_utf8(compiled(&good()).bytes).unwrap();
    assert!(!plain.contains("\"fixes\""));
}

#[test]
fn fixes_must_cite_https_sources() {
    let fixes = FIXES.replace(
        "sources = [\"https://example.com/help/privacy\", \"https://example.com/help/privacy\"]",
        "sources = [\"http://example.com/help\"]",
    );
    assert_one(&problems(&with_fixes(&fixes)), "must be an https:// URL");
    let fixes =
        FIXES.replace("website = \"https://other.example/\"", "website = \"other.example\"");
    assert_one(&problems(&with_fixes(&fixes)), "website `other.example` must be an https:// URL");
    let fixes =
        FIXES.replace("sources = [\"https://posthog.com/docs/advanced/proxy\"]", "sources = []");
    assert_one(&problems(&with_fixes(&fixes)), "must cite at least one source");
}

/// Block lists are conservative: hosts of counted categories only, and
/// never another company's.
#[test]
fn block_lists_hold_only_hosts_of_counted_services_of_the_sdk_s_own_company() {
    let crash = FIXES
        .replace("rule = \"sdk/posthog\"", "rule = \"sdk/sentry\"")
        .replace("[\"us.i.posthog.com\", \"eu.i.posthog.com\"]", "[\"o1.ingest.sentry.io\"]");
    assert_one(
        &problems(&with_fixes(&crash)),
        "a block list is only for a rule in a category the headline counts",
    );
    let other = FIXES.replace("\"eu.i.posthog.com\"", "\"o1.ingest.sentry.io\"");
    assert_one(&problems(&with_fixes(&other)), "is under a domain of `sentry`");
    let suffix = FIXES.replace("\"eu.i.posthog.com\"", "\"posthog.invalidtld\"");
    assert_one(&problems(&with_fixes(&suffix)), "is under no public suffix");
}

#[test]
fn fixes_are_checked_like_the_rest_of_the_layer() {
    let dangling = FIXES.replace("covers = [\"component\"]", "covers = [\"astrology\"]");
    assert_one(&problems(&with_fixes(&dangling)), "unknown category `astrology`");
    let unknown_key = FIXES.replace("[[sdk]]", "[[sdk]]\nhosts = []");
    assert_one(&problems(&with_fixes(&unknown_key)), "unknown field");
    let both = FIXES.replace("covers = [\"component\"]", "covers = [\"analytics\"]");
    assert_one(&problems(&with_fixes(&both)), "both covered by a setting and said to have none");
}
