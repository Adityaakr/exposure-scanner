//! What of a host and a path may be shown, and whose a host is.
//!
//! A path can name a person, a document or a session, and so can a part of a
//! host name. Both are cut down here before anything is added up, so a
//! report cannot hold more than these functions let through.

use std::net::IpAddr;

use xs_match::{HitAcc, Matchers};
use xs_model::Pack;
use xs_model::matcher::{Boundary, MatcherKind};
use xs_model::record::Scope;
use xs_rules::{SignedLayer, TRUSTED_KEYS};

use crate::Result;

const PACK: &[u8] = include_bytes!("../../../rules/dist/core.pack.json");
const SIGNATURE: &str = include_str!("../../../rules/dist/core.pack.json.minisig");

/// The kinds of token that are compared with a host.
const HOST_KINDS: [MatcherKind; 2] = [MatcherKind::CacheHost, MatcherKind::PrivacyManifest];
/// The kinds of token that are searched for where a file names an address.
const URL_KINDS: [MatcherKind; 3] =
    [MatcherKind::ContentLiteral, MatcherKind::DexString, MatcherKind::MachoToken];

/// Most segments of a path that are spelled out.
const MAX_SEGMENTS: usize = 8;
/// Longest word kept as it is.
const MAX_WORD: usize = 24;
/// Longest name made of several words, such as `recordSomethingAnalytics`.
const MAX_NAME: usize = 48;
/// From this length on, a part of a host name that holds a digit is taken
/// for an id.
const MIN_HOST_ID: usize = 24;

/// Words that come before the name or the number of a person or an account.
const OWNERS: &[&str] = &[
    "account",
    "accounts",
    "customer",
    "customers",
    "group",
    "groups",
    "member",
    "members",
    "org",
    "organization",
    "organizations",
    "orgs",
    "profile",
    "profiles",
    "project",
    "projects",
    "session",
    "sessions",
    "team",
    "teams",
    "tenant",
    "tenants",
    "u",
    "user",
    "users",
    "workspace",
    "workspaces",
];

/// A host as a report shows it. `secrets` are the run's fake secrets and
/// their halves: one that was put into a host name is named, not shown.
pub(crate) fn host(raw: &str, secrets: &[&str]) -> String {
    if let Ok(address) = raw.parse::<IpAddr>() {
        return address.to_string();
    }
    let Some(mut name) = xs_formats::host::of_name(raw) else {
        return String::from("<not a host name>");
    };
    for secret in secrets {
        name = name.replace(secret, "<secret>");
    }
    let shown = |label: &str| {
        let id = label.len() >= MIN_HOST_ID && label.bytes().any(|byte| byte.is_ascii_digit());
        if id { String::from("<id>") } else { label.to_owned() }
    };
    name.split('.').map(shown).collect::<Vec<_>>().join(".")
}

/// The shape of a path: its words, without what could say who or which.
///
/// A segment is taken apart at `:` and `.`. A part is kept when it is a
/// word, a name made of words, or a version such as `v1internal`. A number
/// becomes `<n>` and everything else `<id>`, and so does whatever follows a
/// word such as `users`.
pub(crate) fn path_shape(path: &str) -> String {
    let mut shape = String::new();
    let mut owned = false;
    for (index, segment) in path.split('/').skip(1).enumerate() {
        shape.push('/');
        if index >= MAX_SEGMENTS {
            shape.push('…');
            break;
        }
        if owned && !segment.is_empty() {
            shape.push_str("<id>");
            owned = false;
            continue;
        }
        owned = OWNERS.contains(&segment.to_ascii_lowercase().as_str());
        let mut part = String::new();
        for character in segment.chars() {
            if matches!(character, ':' | '.') {
                shape.push_str(part_shape(&part));
                shape.push(character);
                part.clear();
            } else {
                part.push(character);
            }
        }
        shape.push_str(part_shape(&part));
    }
    if shape.is_empty() { String::from("/") } else { shape }
}

fn part_shape(part: &str) -> &str {
    if part.is_empty() || is_word(part) || is_version(part) {
        part
    } else if part.bytes().all(|byte| byte.is_ascii_digit()) {
        "<n>"
    } else {
        "<id>"
    }
}

fn is_word(part: &str) -> bool {
    let letters =
        part.bytes().all(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'-' | b'_'));
    if !letters || part.len() > MAX_NAME {
        return false;
    }
    if part.len() <= MAX_WORD {
        return true;
    }
    // Longer: words written together, each begun by a capital or a mark.
    // Random letters change case every letter or two.
    let mut lengths = vec![0_usize];
    for byte in part.bytes() {
        if byte.is_ascii_uppercase() || !byte.is_ascii_alphabetic() {
            lengths.push(0);
        }
        if let Some(last) = lengths.last_mut() {
            *last = last.saturating_add(1);
        }
    }
    let lengths = lengths.strip_prefix(&[0]).unwrap_or(&lengths);
    lengths.len() > 1 && lengths.iter().all(|length| (3..=MAX_WORD).contains(length))
}

/// `v1`, `v2beta`, `v1internal`.
fn is_version(part: &str) -> bool {
    let Some(rest) = part.strip_prefix('v') else { return false };
    let word = rest.trim_start_matches(|character: char| character.is_ascii_digit());
    let digits = rest.len().saturating_sub(word.len());
    (1..=3).contains(&digits)
        && word.len() <= 12
        && word.bytes().all(|byte| byte.is_ascii_lowercase())
}

/// The signed rule pack this build holds, the scanner's own.
pub(crate) fn rule_pack() -> Result<Pack> {
    xs_rules::load_pack(&[SignedLayer { bytes: PACK, signature: SIGNATURE }], TRUSTED_KEYS)
        .map_err(|error| format!("the built-in rule pack was refused: {error}"))
}

/// The company a rule gives `host` to, by its name. `None` when no rule
/// names the host: nothing is guessed from how a name looks. A host of a
/// delivery network gives `None` too, because whoever rents it is who
/// receives the data. A rule that names an address with a path gives the
/// company only when one of `paths` is under it: the host may serve others.
///
/// What a rule means is decided by the scanner's matchers alone. They are
/// given the host, and each address as the scanner would find it in a file.
pub(crate) fn company<'a>(
    matchers: &Matchers<'_>,
    host: &str,
    paths: impl Iterator<Item = &'a str>,
) -> Option<String> {
    let hits = |kinds: &[MatcherKind], value: &str| {
        let mut hits = HitAcc::new();
        for &kind in kinds {
            matchers.match_value(kind, Scope::AppCode, value.as_bytes(), &mut hits);
        }
        hits
    };
    if !hits(&[MatcherKind::CacheDelivery], host).is_empty() {
        return None;
    }
    let by_host = matchers.judge(&hits(&HOST_KINDS, host)).edges;
    let by_address = paths.flat_map(|path| {
        // A name that is only in the path is not who receives the request.
        let in_path = hits(&URL_KINDS, path);
        let mut found = matchers.judge(&hits(&URL_KINDS, &format!("https://{host}{path}"))).edges;
        // Nor is a word of a script that a host is called by.
        found.retain(|finding| {
            in_path.count(finding.pattern) == 0
                && (finding.token.at == Boundary::Host || finding.token.lit.contains('/'))
        });
        found
    });
    let pack = matchers.pack();
    let by_rule =
        by_host.into_iter().chain(by_address).find_map(|found| found.rule.entity.as_deref());
    let entity = by_rule.or_else(|| Some(pack.entity_by_host(host)?.id.as_str()))?;
    pack.company_of(entity).map(|company| company.name.clone())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;

    use xs_collect::{ScanOptions, scan};

    use super::*;

    #[test]
    fn a_path_keeps_its_words_and_hides_who_and_which() {
        for (path, shape) in [
            ("", "/"),
            ("/", "/"),
            ("/log", "/log"),
            ("/v1internal:recordTrajectoryAnalytics", "/v1internal:recordTrajectoryAnalytics"),
            ("/google.internal.Service/Method", "/google.internal.Service/Method"),
            ("/api/v2/users/janedoe/files", "/api/v2/users/<id>/files"),
            ("/users/jane.doe@example.com", "/users/<id>"),
            ("/o/4508/envelope", "/o/<n>/envelope"),
            ("/b/4f9c2a77/photo.jpg", "/b/<id>/photo.jpg"),
            ("/QmFzZVNpeHR5Rm91clRleHRIZXJl", "/<id>"),
            ("/abcdefghijklmnopqrstuvwxyzabcdef", "/<id>"),
            ("/a%20b", "/<id>"),
            ("/caf\u{e9}", "/<id>"),
            ("/a/b/c/d/e/f/g/h/i/j", "/a/b/c/d/e/f/g/h/…"),
        ] {
            assert_eq!(path_shape(path), shape, "{path}");
        }
    }

    #[test]
    fn a_host_is_shown_without_a_secret_or_a_long_id() {
        let secrets = ["xsenvabc123", "xsenv"];
        for (raw, shown) in [
            ("Telemetry.Example.com.", "telemetry.example.com"),
            ("xsenvabc123.drop.example.com", "<secret>.drop.example.com"),
            ("0f9a8b7c6d5e4f3a2b1c0d9e8f7a.example.com", "<id>.example.com"),
            ("127.0.0.1", "127.0.0.1"),
            ("2001:db8::1", "2001:db8::1"),
            ("\u{1b}[2J", "<not a host name>"),
        ] {
            assert_eq!(host(raw, &secrets), shown, "{raw}");
        }
    }

    /// The companies the scanner names for an app whose script holds the
    /// address and whose privacy manifest declares the host.
    fn by_the_scanner(matchers: &Matchers<'_>, host: &str, path: &str) -> BTreeSet<String> {
        let folder = tempfile::tempdir().unwrap();
        let app = folder.path().join("MadeUp.app");
        let code = app.join("Contents/Resources/app");
        fs::create_dir_all(&code).unwrap();
        let list = |body: &str| format!("<plist version=\"1.0\"><dict>{body}</dict></plist>");
        for (file, text) in [
            (
                "Contents/Info.plist",
                list("<key>CFBundleIdentifier</key><string>org.example.made-up</string>"),
            ),
            (
                "Contents/Resources/PrivacyInfo.xcprivacy",
                list(&format!(
                    "<key>NSPrivacyTrackingDomains</key><array><string>{host}</string></array>"
                )),
            ),
            ("Contents/Resources/app/package.json", String::from("{\"name\":\"made-up\"}")),
            ("Contents/Resources/app/main.js", format!("fetch(\"https://{host}{path}\");")),
        ] {
            fs::write(app.join(file), text).unwrap();
        }
        let found = scan(&[app], matchers, ScanOptions::default()).unwrap();
        let claims = xs_derive::derive(&found.evidence, matchers.pack()).unwrap();
        assert!(claims.iter().any(|claim| claim.object.id == host), "{host} was not read");
        let companies = claims.iter().filter_map(|claim| claim.company.as_deref());
        companies.map(|id| matchers.pack().entity(id).unwrap().name.clone()).collect()
    }

    #[test]
    fn a_company_is_the_one_the_scanner_names_and_never_guessed() {
        let pack = rule_pack().unwrap();
        let matchers = Matchers::build(&pack).unwrap();
        for (host, path, company) in [
            ("us.i.posthog.com", "/e", Some("PostHog Inc.")),
            ("b-0.hexagon-cdn.com", "/", Some("Sift Science, Inc.")),
            ("policies.google.com", "/", Some("Google LLC")),
            // Look-alikes.
            ("notposthog.com", "/", None),
            ("us.i.posthog.com.example.com", "/", None),
            ("www.gstatic.com.example.com", "/recaptcha/api.js", None),
            ("telemetry.example.com", "/v1/plain", None),
            // Named by a rule with a path only.
            ("www.gstatic.com", "/recaptcha/api.js", Some("Google LLC")),
            ("www.gstatic.com", "/recaptchas", None),
            ("www.gstatic.com", "/", None),
            ("www.googletagmanager.com", "/gtag/js", Some("Google LLC")),
            ("www.googletagmanager.com", "/gtag/jsx", None),
            // A delivery network's.
            ("someone.run.app", "/", None),
            ("someone.cloudfront.net", "/", None),
        ] {
            let named = super::company(&matchers, host, [path].into_iter());
            assert_eq!(named.as_deref(), company, "{host}{path}");
            let scanner = by_the_scanner(&matchers, host, path);
            assert_eq!(named.into_iter().collect::<BTreeSet<_>>(), scanner, "{host}{path}");
        }
        // A script that holds these names somebody. A request is received by
        // its host, whatever its path or its host is called like.
        for (host, path) in [
            ("proxy.example.com", "/us.i.posthog.com/e"),
            ("proxy.example.com", "/www.gstatic.com/recaptcha/api.js"),
            ("browser-rum-sdk.example.com", "/"),
        ] {
            assert_eq!(super::company(&matchers, host, [path].into_iter()), None, "{host}{path}");
        }
        let paths = ["/x", "/recaptcha/api.js"].into_iter();
        let named = super::company(&matchers, "www.gstatic.com", paths);
        assert_eq!(named.as_deref(), Some("Google LLC"));
    }
}
