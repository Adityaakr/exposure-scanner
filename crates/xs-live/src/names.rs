//! What of a host and a path may be shown, and whose a host is.
//!
//! A path can name a person, a document or a session, and so can a part of a
//! host name. Both are cut down here before anything is added up, so a
//! report cannot hold more than these functions let through.

use std::net::IpAddr;

use xs_model::Pack;
use xs_model::matcher::{Boundary, MatcherKind};
use xs_rules::{SignedLayer, TRUSTED_KEYS};

use crate::Result;

const PACK: &[u8] = include_bytes!("../../../rules/dist/core.pack.json");
const SIGNATURE: &str = include_str!("../../../rules/dist/core.pack.json.minisig");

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

/// The rule pack, asked for the company behind a host.
pub(crate) struct Companies(Pack);

impl Companies {
    /// The signed pack this build holds, the scanner's own.
    pub(crate) fn built_in() -> Result<Self> {
        xs_rules::load_pack(&[SignedLayer { bytes: PACK, signature: SIGNATURE }], TRUSTED_KEYS)
            .map(Self)
            .map_err(|error| format!("the built-in rule pack was refused: {error}"))
    }

    /// The company a rule gives `host` to, by its name. `None` when no rule
    /// names the host: nothing is guessed from how a name looks. A host of a
    /// delivery network gives `None` too, because whoever rents it is who
    /// receives the data. A rule that names an address with a path gives the
    /// company only when one of `paths` is under it: the host may serve others.
    pub(crate) fn of<'a>(
        &self,
        host: &str,
        paths: impl Iterator<Item = &'a str> + Clone,
    ) -> Option<String> {
        let under = |domain: &str| {
            host.strip_suffix(domain).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        };
        let by_rule = self.0.rules().find(|rule| {
            rule.matchers.iter().any(|(&kind, tokens)| {
                kind != MatcherKind::CacheDelivery
                    && tokens.iter().any(|token| {
                        if let Some((of, path)) = token.lit.split_once('/') {
                            let path = path.trim_end_matches('/');
                            return of == host && paths.clone().any(|sent| begins(sent, path));
                        }
                        let names_a_host =
                            token.at == Boundary::Host || kind == MatcherKind::CacheHost;
                        names_a_host && under(&token.lit)
                    })
            })
        });
        let entity = match by_rule.and_then(|rule| rule.entity.as_deref()) {
            Some(entity) => entity,
            None => self.0.entity_by_host(host)?.id.as_str(),
        };
        self.0.company_of(entity).map(|company| company.name.clone())
    }
}

/// Whether the path `sent` is `path`, given without its first slash, or is
/// under it.
fn begins(sent: &str, path: &str) -> bool {
    let rest = sent.strip_prefix('/').and_then(|sent| sent.strip_prefix(path));
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn a_company_is_named_by_a_rule_and_never_guessed() {
        let companies = Companies::built_in().unwrap();
        for (host, company) in [
            ("us.i.posthog.com", Some("PostHog Inc.")),
            ("b-0.hexagon-cdn.com", Some("Sift Science, Inc.")),
            ("policies.google.com", Some("Google LLC")),
            ("notposthog.com", None),
            ("posthog.com.example.com", None),
            ("telemetry.example.com", None),
            ("someone.run.app", None),
            ("127.0.0.1", None),
        ] {
            assert_eq!(companies.of(host, ["/"].into_iter()).as_deref(), company, "{host}");
        }
        // A rule that names a path of a host names nobody for the others.
        for (path, company) in
            [("/recaptcha/api.js", Some("Google LLC")), ("/recaptchas", None), ("/", None)]
        {
            let named = companies.of("www.gstatic.com", ["/x", path].into_iter());
            assert_eq!(named.as_deref(), company, "{path}");
        }
    }
}
