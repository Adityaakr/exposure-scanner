//! From hits to evidence: the controls that need the whole haystack.
//!
//! A hit says that a token was found. Whether that is evidence of an SDK
//! depends on what else the same haystack holds (design report, section
//! 5.2). Two of the false-positive controls can only be applied once a
//! haystack has been searched to the end, and they are applied here, in one
//! place, for every collector:
//!
//! * **Breadth guard** (control 4). A file that names eight or more companies
//!   in its free-form bytes is a list, such as the filter list of an ad
//!   blocker, and not code that talks to all of them. In the lab run one 129
//!   KB script named 25 ad and analytics domains. The guard counts companies
//!   over content-matcher hits only and holds back content-matcher hits
//!   only. Table-matcher hits add no breadth and stay edges, because a table
//!   says what a file is made of. `dex_string` is a content matcher, so the
//!   `dex_string` hits of an Android app whose string table names eight or
//!   more companies are mentions: the strings show that the app handles
//!   those names, not that it sends data, and its edges come from the class
//!   table and the manifest.
//!   Two kinds of list hold fewer companies the pack knows, and in script
//!   text they are seen by where a token stands (see
//!   [`crate::surroundings`]). A token found only among many other domains is
//!   an entry of a catalogue. And when [`BARE_LIMIT`] fraud and
//!   bot-detection companies are found only as bare hosts, the file is a
//!   content policy or a block list: such services are named together there,
//!   and an app that ships the code of one goes on with a path, or names a
//!   variable of its script.
//! * **Distinct-token minimum** (control 5). A rule may demand that several
//!   different tokens of one matcher kind hit before that kind counts, so a
//!   single coincidental string proves nothing.
//!
//! A token the pack marks `alone = false` is never evidence. It is a bare host
//! that stands in lists as often as in code. It counts its company in the
//! breadth guard and among the bare hosts, and it adds nothing to a minimum.
//!
//! The scope control (control 1) is not applied here. It is enforced before
//! the search, by [`Matchers::content`](crate::Matchers::content) and
//! [`Matchers::match_value`](crate::Matchers::match_value), which find
//! nothing for a content matcher in a runtime file.
//!
//! A hit that a control holds back is a **mention**: it is reported to the
//! collector with the reason, and it must never become an edge.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use xs_model::claim::CATEGORY_FRAUD_DETECTION;
use xs_model::matcher::{Boundary, MatcherKind};
use xs_model::pack::{Rule, Token};
use xs_model::text;

use crate::hits::{HitAcc, PatternId};
use crate::matchers::{Matchers, TokenRef};

/// A haystack whose content hits name this many companies or more is
/// list-like.
pub const BREADTH_LIMIT: usize = 8;

/// This many fraud and bot-detection companies whose hosts are only found
/// bare in one script are entries of a list.
pub(crate) const BARE_LIMIT: usize = 3;

/// One token that was found in a haystack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding<'p> {
    /// The token's id in the matchers that found it, for a collector that
    /// gathers the findings of many haystacks in a [`HitAcc`] of its own.
    pub pattern: PatternId,
    /// The rule the token belongs to.
    pub rule: &'p Rule,
    /// The kind of witness.
    pub matcher: MatcherKind,
    /// The token.
    pub token: &'p Token,
    /// How often it was found: occurrences in free-form bytes, or matching
    /// entries of a table.
    pub count: u32,
    /// For a table, the smallest entry that matched, cleaned and cut to what
    /// a record may carry. Free-form bytes are never copied.
    pub example: Option<String>,
    /// For a literal in script text: whether every occurrence stands bare, with
    /// nothing after it, as an entry of a list does. See [`crate::surroundings`].
    pub bare: bool,
    /// For a literal in script text: whether every occurrence is in a pattern
    /// for addresses, such as `*://host/*`. Such a one is also bare.
    pub patterned: bool,
}

/// Why a hit is not evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Held {
    /// It stands in a list and not in code: the content hits of the haystack
    /// name [`BREADTH_LIMIT`] companies or more, or the token is an entry of
    /// a list of hosts. Only content hits are held back for this.
    ListLike,
    /// Fewer different tokens of the rule hit than its `min_distinct` asks
    /// of this matcher kind.
    BelowMinimum,
    /// The token is marked as no evidence by itself.
    NotAlone,
}

/// A hit that was held back, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mention<'p> {
    /// What was found.
    pub finding: Finding<'p>,
    /// The control that held it back.
    pub held: Held,
}

/// What the hits of one haystack are evidence of.
///
/// Both lists are in pattern order: by rule id, then matcher kind, then the
/// order of the tokens in the rule.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Verdict<'p> {
    /// Hits that are evidence. Each one supports an edge record.
    pub edges: Vec<Finding<'p>>,
    /// Hits that are not evidence. None of them may become an edge.
    pub mentions: Vec<Mention<'p>>,
}

impl Verdict<'_> {
    /// Whether the haystack is a list, or holds one a hit was found in.
    #[must_use]
    pub fn is_list_like(&self) -> bool {
        self.mentions.iter().any(|mention| mention.held == Held::ListLike)
    }

    /// Whether a hit of `matcher` was held back because it stands in a list.
    #[must_use]
    pub fn is_list_like_in(&self, matcher: MatcherKind) -> bool {
        self.mentions
            .iter()
            .any(|mention| mention.held == Held::ListLike && mention.finding.matcher == matcher)
    }
}

pub(crate) fn judge<'p>(matchers: &Matchers<'p>, hits: &HitAcc) -> Verdict<'p> {
    // An id from another pack's matchers has no token here and is dropped.
    let found: Vec<(TokenRef<'p>, Finding<'p>)> = hits
        .iter()
        .filter_map(|(pattern, count)| {
            let token = matchers.pattern(pattern)?;
            let example = hits
                .example(pattern)
                .map(|bytes| text::clean(&String::from_utf8_lossy(bytes), text::MAX_EXAMPLE_BYTES));
            let finding = Finding {
                pattern,
                rule: token.rule,
                matcher: token.matcher,
                token: token.token,
                count,
                example,
                bare: token.matcher == MatcherKind::ContentLiteral && hits.only_bare(pattern),
                patterned: token.matcher == MatcherKind::ContentLiteral
                    && hits.only_patterned(pattern),
            };
            Some((token, finding))
        })
        .collect();

    // Breadth is a property of the haystack, so it is measured on every
    // content hit, also on those a minimum would hold back. A company is the
    // top of an ownership chain: Firebase and Google are one. A component
    // has no company and adds no breadth.
    let companies: BTreeSet<&str> = found
        .iter()
        .filter(|(token, _)| token.matcher.is_content())
        .filter_map(|(token, _)| matchers.pack().company_of(token.rule.entity.as_deref()?))
        .map(|company| company.id.as_str())
        .collect();
    let list_like = companies.len() >= BREADTH_LIMIT;

    let in_script = |finding: &Finding<'_>| finding.matcher == MatcherKind::ContentLiteral;
    let fraud_company = |token: &TokenRef<'p>, finding: &Finding<'p>| {
        if !in_script(finding) || token.rule.category != CATEGORY_FRAUD_DETECTION {
            return None;
        }
        let company = matchers.pack().company_of(token.rule.entity.as_deref()?)?;
        Some(company.id.as_str())
    };
    // A company is an entry of a list only if all that names it is bare
    // addresses. A word is the name of a variable: that is code, whatever
    // comes after it.
    let mut bare_companies: BTreeMap<&str, bool> = BTreeMap::new();
    for (token, finding) in &found {
        if let Some(company) = fraud_company(token, finding) {
            let bare = token.token.at != Boundary::Word && hits.only_bare(finding.pattern);
            *bare_companies.entry(company).or_insert(true) &= bare;
        }
    }
    bare_companies.retain(|_, bare| *bare);
    let bare_list = bare_companies.len() >= BARE_LIMIT;

    // Tokens are unique within a rule and matcher kind, and the accumulator
    // holds each pattern once, so this counts different tokens.
    let mut distinct: BTreeMap<(&str, MatcherKind), u32> = BTreeMap::new();
    for (token, _) in found.iter().filter(|(token, _)| token.token.alone) {
        let count = distinct.entry((token.rule.id.as_str(), token.matcher)).or_insert(0);
        *count = count.saturating_add(1);
    }

    let mut verdict = Verdict::default();
    for (token, finding) in found {
        let minimum = token.rule.min_distinct.get(&token.matcher).copied().unwrap_or(1);
        let hit = distinct.get(&(token.rule.id.as_str(), token.matcher)).copied().unwrap_or(0);
        let listed = (list_like && token.matcher.is_content())
            || (in_script(&finding) && hits.only_listed(finding.pattern))
            || (bare_list
                && fraud_company(&token, &finding)
                    .is_some_and(|company| bare_companies.contains_key(company)));
        let held = if listed {
            Some(Held::ListLike)
        } else if !token.token.alone {
            Some(Held::NotAlone)
        } else if hit < minimum {
            Some(Held::BelowMinimum)
        } else {
            None
        };
        match held {
            Some(held) => verdict.mentions.push(Mention { finding, held }),
            None => verdict.edges.push(finding),
        }
    }
    verdict
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::ToString as _;
    use alloc::vec;

    use xs_model::Pack;
    use xs_model::pack::Entity;
    use xs_model::record::Scope;

    use super::*;
    use crate::content::ContentMatcher as _;
    use crate::testkit::{entity, pack_of, rule};

    const SCRIPT: Scope = Scope::AppCode;

    /// Ten rules `sdk/vendor-0` to `sdk/vendor-9`, each with its own company
    /// and one script literal `collect.vendor-N.example`.
    fn vendors() -> Pack {
        vendors_in(None)
    }

    /// The same, with every rule in `category` when one is given.
    fn vendors_in(category: Option<&str>) -> Pack {
        let entities: Vec<Entity> = (0..10).map(|n| entity(&format!("vendor-{n}"), None)).collect();
        let literals: Vec<String> =
            (0..10).map(|n| format!("collect.vendor-{n}.example")).collect();
        let rules = (0..10)
            .map(|n| {
                let mut rule = rule(
                    &format!("sdk/vendor-{n}"),
                    Some(&format!("vendor-{n}")),
                    &[(MatcherKind::ContentLiteral, literals[n].as_str(), Boundary::Host)],
                );
                if let Some(category) = category {
                    rule.category = category.into();
                }
                rule
            })
            .collect();
        pack_of(entities, rules)
    }

    /// A script that names the first `count` vendors.
    fn script_naming(count: usize) -> String {
        (0..count).map(|n| format!("fetch('https://collect.vendor-{n}.example/e');\n")).collect()
    }

    fn scan(matchers: &Matchers<'_>, matcher: MatcherKind, scope: Scope, data: &[u8]) -> HitAcc {
        let mut hits = HitAcc::new();
        matchers.content(matcher, scope).scan(data, 0, true, &mut hits);
        hits
    }

    fn rule_ids<'p>(findings: impl IntoIterator<Item = &'p Finding<'p>>) -> Vec<&'p str> {
        findings.into_iter().map(|finding| finding.rule.id.as_str()).collect()
    }

    #[test]
    fn a_plain_hit_is_an_edge_with_its_count_and_no_copied_bytes() {
        let pack = vendors();
        let matchers = Matchers::build(&pack).unwrap();
        let script = "x('collect.vendor-3.example'); y('collect.vendor-3.example')";
        let hits = scan(&matchers, MatcherKind::ContentLiteral, SCRIPT, script.as_bytes());
        let verdict = matchers.judge(&hits);
        assert!(verdict.mentions.is_empty());
        assert!(!verdict.is_list_like());
        assert_eq!(verdict.edges.len(), 1);
        let edge = &verdict.edges[0];
        assert_eq!(edge.rule.id, "sdk/vendor-3");
        assert_eq!(edge.matcher, MatcherKind::ContentLiteral);
        assert_eq!(edge.token.lit, "collect.vendor-3.example");
        assert_eq!(edge.count, 2);
        assert_eq!(edge.example, None);
    }

    #[test]
    fn nothing_found_is_an_empty_verdict() {
        let pack = vendors();
        let matchers = Matchers::build(&pack).unwrap();
        assert_eq!(matchers.judge(&HitAcc::new()), Verdict::default());
    }

    /// Design report, section 5.2 control 4.
    #[test]
    fn a_file_naming_eight_companies_is_a_list_and_yields_no_edge() {
        let pack = vendors();
        let matchers = Matchers::build(&pack).unwrap();
        for count in 0..=10 {
            let script = script_naming(count);
            let hits = scan(&matchers, MatcherKind::ContentLiteral, SCRIPT, script.as_bytes());
            let verdict = matchers.judge(&hits);
            if count >= BREADTH_LIMIT {
                assert!(verdict.is_list_like(), "{count} companies");
                assert!(verdict.edges.is_empty(), "{count} companies");
                assert_eq!(verdict.mentions.len(), count);
                assert!(verdict.mentions.iter().all(|mention| mention.held == Held::ListLike));
            } else {
                assert!(!verdict.is_list_like(), "{count} companies");
                assert!(verdict.mentions.is_empty(), "{count} companies");
                assert_eq!(verdict.edges.len(), count);
            }
        }
    }

    #[test]
    fn breadth_counts_companies_not_rules_tokens_or_components() {
        // Nine rules, but seven companies: two brands share a parent, and
        // one rule is a component. Each rule has two literals.
        let mut entities: Vec<Entity> =
            (0..6).map(|n| entity(&format!("vendor-{n}"), None)).collect();
        entities.push(entity("brand-a", Some("holding")));
        entities.push(entity("brand-b", Some("holding")));
        entities.push(entity("holding", None));
        let owners: [Option<&str>; 9] = [
            Some("vendor-0"),
            Some("vendor-1"),
            Some("vendor-2"),
            Some("vendor-3"),
            Some("vendor-4"),
            Some("vendor-5"),
            Some("brand-a"),
            Some("brand-b"),
            None,
        ];
        let literals: Vec<(String, String)> = (0..9)
            .map(|n| (format!("collect.sdk-{n}.example"), format!("ingest.sdk-{n}.example")))
            .collect();
        let rules = owners
            .iter()
            .enumerate()
            .map(|(n, owner)| {
                rule(
                    &format!("sdk/sdk-{n}"),
                    *owner,
                    &[
                        (MatcherKind::ContentLiteral, literals[n].0.as_str(), Boundary::Host),
                        (MatcherKind::ContentLiteral, literals[n].1.as_str(), Boundary::Host),
                    ],
                )
            })
            .collect();
        let pack = pack_of(entities, rules);
        let matchers = Matchers::build(&pack).unwrap();

        let script: String = literals.iter().map(|(a, b)| format!("'{a}' '{b}'\n")).collect();
        let hits = scan(&matchers, MatcherKind::ContentLiteral, SCRIPT, script.as_bytes());
        let verdict = matchers.judge(&hits);
        // 18 tokens of 9 rules hit, from 7 companies: not a list.
        assert_eq!(verdict.edges.len(), 18);
        assert!(verdict.mentions.is_empty());
    }

    /// A catalogue of third parties, with the hosts of two vendors the pack
    /// knows among 60 it does not. It ships in page auditors.
    #[test]
    fn a_vendor_named_only_in_a_catalogue_is_a_mention() {
        let pack = vendors();
        let matchers = Matchers::build(&pack).unwrap();
        let others = |from: usize| -> String {
            (from..from + 30).map(|n| format!("{{name:'V{n}',domains:['*.v{n}.com']}},")).collect()
        };
        let known =
            "{domains:['collect.vendor-1.example']},{domains:['collect.vendor-2.example']},";
        let catalogue = format!("[{}{known}{}]", others(0), others(30));
        let hits = scan(&matchers, MatcherKind::ContentLiteral, SCRIPT, catalogue.as_bytes());
        let verdict = matchers.judge(&hits);
        assert!(verdict.is_list_like());
        assert!(verdict.edges.is_empty());
        assert_eq!(verdict.mentions.len(), 2);

        // The same file can hold the code of one of them as well.
        let code = format!("{}{}", " ".repeat(5000), script_naming(2));
        let both = format!("{catalogue}{code}");
        let verdict =
            matchers.judge(&scan(&matchers, MatcherKind::ContentLiteral, SCRIPT, both.as_bytes()));
        assert_eq!(rule_ids(&verdict.edges), ["sdk/vendor-0", "sdk/vendor-1"]);
        let held = verdict.mentions.iter().map(|mention| &mention.finding);
        assert_eq!(rule_ids(held), ["sdk/vendor-2"]);
    }

    /// An app that bundles several SDKs is no list, however it is packed.
    #[test]
    fn a_bundle_of_seven_sdks_keeps_all_of_them() {
        let pack = vendors();
        let matchers = Matchers::build(&pack).unwrap();
        for filler in [0, 400, 4000] {
            let bundle: String = (0..7)
                .map(|n| {
                    let code = "function(e,t){return e.app=t.io}".repeat(filler / 32);
                    format!("{code}var h='https://collect.vendor-{n}.example',c='https://cdn.vendor-{n}.com/a.js';")
                })
                .collect();
            let hits = scan(&matchers, MatcherKind::ContentLiteral, SCRIPT, bundle.as_bytes());
            let verdict = matchers.judge(&hits);
            assert_eq!(verdict.edges.len(), 7, "{filler}");
            assert!(verdict.mentions.is_empty(), "{filler}");
        }
    }

    #[test]
    fn three_fraud_services_named_bare_are_a_list_and_two_are_not() {
        let pack = vendors_in(Some(CATEGORY_FRAUD_DETECTION));
        let matchers = Matchers::build(&pack).unwrap();
        let found = |script: &str| {
            let hits = scan(&matchers, MatcherKind::ContentLiteral, SCRIPT, script.as_bytes());
            let verdict = matchers.judge(&hits);
            (verdict.edges.len(), verdict.mentions.len())
        };
        let policy = |count: usize| -> String {
            let hosts: String =
                (0..count).map(|n| format!(" https://collect.vendor-{n}.example")).collect();
            format!("csp=\"script-src 'self'{hosts}; img-src *\";")
        };
        assert_eq!(found(&policy(2)), (2, 0));
        assert_eq!(found(&policy(3)), (0, 3));
        let array: String = (0..7).map(|n| format!("'collect.vendor-{n}.example',")).collect();
        assert_eq!(found(&format!("[{array}]")), (0, 7));
        // An app can load three such services. Each then goes on with a path.
        assert_eq!(found(&script_naming(3)), (3, 0));
        // One of them loaded and three named: the one stays.
        assert_eq!(found(&format!("{}{}", policy(4), script_naming(1))), (1, 3));
    }

    /// The snippet a page loads such a service with names a variable and an
    /// address with a path. Beside it, two bare hosts are no list.
    #[test]
    fn a_fraud_service_that_is_loaded_is_no_entry_of_a_list_of_bare_hosts() {
        let hosts = ["cdn.vendor-0.example", "js.vendor-1.example", "js.vendor-2.example"];
        let rules = (0..3)
            .map(|n| {
                let mut tokens = vec![(MatcherKind::ContentLiteral, hosts[n], Boundary::Host)];
                if n == 0 {
                    tokens.push((MatcherKind::ContentLiteral, "window._vendor", Boundary::Word));
                }
                let mut rule =
                    rule(&format!("sdk/vendor-{n}"), Some(&format!("vendor-{n}")), &tokens);
                rule.category = CATEGORY_FRAUD_DETECTION.into();
                rule
            })
            .collect();
        let entities = (0..3).map(|n| entity(&format!("vendor-{n}"), None)).collect();
        let pack = pack_of(entities, rules);
        let matchers = Matchers::build(&pack).unwrap();
        let named = |script: &str| {
            let hits = scan(&matchers, MatcherKind::ContentLiteral, SCRIPT, script.as_bytes());
            let verdict = matchers.judge(&hits);
            let mut ids: Vec<String> =
                rule_ids(&verdict.edges).into_iter().map(String::from).collect();
            ids.dedup();
            (ids, verdict.is_list_like())
        };
        let others = "a('https://js.vendor-1.example');b('https://js.vendor-2.example');";
        let variable = "var _v = window._vendor = window._vendor || [];";
        let all = ["sdk/vendor-0", "sdk/vendor-1", "sdk/vendor-2"].map(String::from).to_vec();
        for own in [
            format!("{variable} s.src='https://cdn.vendor-0.example/s.js';"),
            format!("{variable} s.src='https://cdn.vendor-0.example';"),
            variable.to_string(),
        ] {
            assert_eq!(named(&format!("{own}{others}")), (all.clone(), false), "{own}");
        }
        // Without its code, the three bare hosts are the list they look like.
        assert_eq!(named(&format!("{others}c('https://cdn.vendor-0.example');")), (vec![], true));
    }

    /// A token marked as no evidence makes no finding and meets no minimum,
    /// and its company still counts in both guards, for every kind of text.
    #[test]
    fn a_token_that_does_not_stand_alone_only_helps_to_tell_a_list() {
        let kinds = [MatcherKind::ContentLiteral, MatcherKind::MachoToken, MatcherKind::DexString];
        for kind in kinds {
            let hosts: Vec<String> = (0..8).map(|n| format!("js.vendor-{n}.example")).collect();
            let rules = (0..8)
                .map(|n| {
                    let mut tokens = vec![(kind, hosts[n].as_str(), Boundary::Host)];
                    if n == 0 {
                        tokens.push((kind, "js.vendor-0.example/load/", Boundary::None));
                        tokens.push((kind, "vendor-0-loader", Boundary::None));
                    }
                    let mut rule =
                        rule(&format!("sdk/vendor-{n}"), Some(&format!("vendor-{n}")), &tokens);
                    rule.category = CATEGORY_FRAUD_DETECTION.into();
                    if n == 0 {
                        rule.matchers.get_mut(&kind).unwrap()[0].alone = false;
                        rule.min_distinct.insert(kind, 2);
                    }
                    rule
                })
                .collect();
            let entities = (0..8).map(|n| entity(&format!("vendor-{n}"), None)).collect();
            let pack = pack_of(entities, rules);
            let matchers = Matchers::build(&pack).unwrap();
            let judged = |texts: &[String]| {
                let mut hits = HitAcc::new();
                if kind == MatcherKind::DexString {
                    for text in texts {
                        matchers.match_value(kind, SCRIPT, text.as_bytes(), &mut hits);
                    }
                } else {
                    hits = scan(&matchers, kind, SCRIPT, texts.join("\n").as_bytes());
                }
                let verdict = matchers.judge(&hits);
                (verdict.edges.len(), verdict.is_list_like())
            };
            let bare = |range: core::ops::Range<usize>| -> Vec<String> {
                range.map(|n| format!("https://{}", hosts[n])).collect()
            };
            assert_eq!(judged(&bare(0..1)), (0, false), "{kind}");
            let path = String::from("https://js.vendor-0.example/load/x.js");
            assert_eq!(judged(core::slice::from_ref(&path)), (0, false), "{kind}");
            assert_eq!(judged(&[path, "vendor-0-loader".into()]), (2, false), "{kind}");
            assert_eq!(judged(&bare(1..8)).1, kind == MatcherKind::ContentLiteral, "{kind}");
            assert_eq!(judged(&bare(0..8)), (0, true), "{kind}");
            if kind == MatcherKind::ContentLiteral {
                assert_eq!(judged(&bare(1..3)), (2, false));
                assert_eq!(judged(&bare(0..3)), (0, true));
            }
        }
    }

    #[test]
    fn the_breadth_guard_holds_back_content_hits_only() {
        // Eight companies, each recognised by a script literal and by a
        // framework folder. An app that ships eight SDKs is not a list.
        let entities: Vec<Entity> = (0..8).map(|n| entity(&format!("vendor-{n}"), None)).collect();
        let names: Vec<(String, String)> = (0..8)
            .map(|n| (format!("collect.vendor-{n}.example"), format!("Vendor{n}.framework")))
            .collect();
        let rules = (0..8)
            .map(|n| {
                rule(
                    &format!("sdk/vendor-{n}"),
                    Some(&format!("vendor-{n}")),
                    &[
                        (MatcherKind::ContentLiteral, names[n].0.as_str(), Boundary::Host),
                        (MatcherKind::AppleFramework, names[n].1.as_str(), Boundary::Exact),
                    ],
                )
            })
            .collect();
        let pack = pack_of(entities, rules);
        let matchers = Matchers::build(&pack).unwrap();

        // Only the folders: eight edges.
        let mut folders = HitAcc::new();
        for (_, folder) in &names {
            matchers.match_value(
                MatcherKind::AppleFramework,
                Scope::Dependency,
                folder.as_bytes(),
                &mut folders,
            );
        }
        let verdict = matchers.judge(&folders);
        assert_eq!(verdict.edges.len(), 8);
        assert!(!verdict.is_list_like());

        // Folders and a list in one accumulator: the list is held back, the
        // folders still count.
        let script: String = names.iter().map(|(host, _)| format!("||{host}^\n")).collect();
        let mut both = scan(&matchers, MatcherKind::ContentLiteral, SCRIPT, script.as_bytes());
        both.merge(&folders);
        let verdict = matchers.judge(&both);
        assert!(verdict.is_list_like());
        assert_eq!(verdict.edges.len(), 8);
        assert!(verdict.edges.iter().all(|edge| edge.matcher == MatcherKind::AppleFramework));
        assert_eq!(verdict.mentions.len(), 8);
        assert!(verdict.mentions.iter().all(|mention| {
            mention.held == Held::ListLike && mention.finding.matcher == MatcherKind::ContentLiteral
        }));
    }

    /// A rule with a two-token minimum on its binary tokens and none on its
    /// class names.
    fn crashlytics() -> Pack {
        let mut crashlytics = rule(
            "sdk/firebase-crashlytics",
            None,
            &[
                (MatcherKind::MachoToken, "FIRCLSReportManager", Boundary::Word),
                (MatcherKind::MachoToken, "FIRCLSSettings", Boundary::Word),
                (MatcherKind::MachoToken, "FIRCLSExistingReportManager", Boundary::Word),
                (MatcherKind::MachoObjcClass, "FIRCrashlytics", Boundary::Exact),
            ],
        );
        crashlytics.min_distinct.insert(MatcherKind::MachoToken, 2);
        let other =
            rule("sdk/other", None, &[(MatcherKind::MachoToken, "OTHRReporter", Boundary::Word)]);
        pack_of(vec![], vec![crashlytics, other])
    }

    /// Design report, section 5.2 control 5.
    #[test]
    fn a_rule_with_a_minimum_needs_that_many_different_tokens() {
        let pack = crashlytics();
        let matchers = Matchers::build(&pack).unwrap();
        let judge = |binary: &[u8]| {
            let hits = scan(&matchers, MatcherKind::MachoToken, SCRIPT, binary);
            matchers.judge(&hits)
        };

        // One token, however often, is a coincidence.
        let verdict = judge(b"FIRCLSSettings\0FIRCLSSettings\0FIRCLSSettings\0");
        assert!(verdict.edges.is_empty());
        assert_eq!(verdict.mentions.len(), 1);
        assert_eq!(verdict.mentions[0].held, Held::BelowMinimum);
        assert_eq!(verdict.mentions[0].finding.count, 3);
        assert!(!verdict.is_list_like());

        // Two different tokens fire, and both are evidence.
        let verdict = judge(b"FIRCLSSettings\0FIRCLSReportManager\0");
        assert!(verdict.mentions.is_empty());
        assert_eq!(verdict.edges.len(), 2);
        assert_eq!(
            judge(b"FIRCLSSettings\0FIRCLSReportManager\0FIRCLSExistingReportManager\0")
                .edges
                .len(),
            3
        );

        // The minimum counts tokens of the same rule. Another rule's token
        // in the same file does not help, and needs no help itself.
        let verdict = judge(b"FIRCLSSettings\0OTHRReporter\0");
        assert_eq!(rule_ids(&verdict.edges), ["sdk/other"]);
        assert_eq!(verdict.mentions.len(), 1);
        assert_eq!(verdict.mentions[0].finding.rule.id, "sdk/firebase-crashlytics");
    }

    #[test]
    fn a_minimum_is_per_matcher_kind() {
        let pack = crashlytics();
        let matchers = Matchers::build(&pack).unwrap();
        let mut hits = scan(&matchers, MatcherKind::MachoToken, SCRIPT, b"FIRCLSSettings\0");
        matchers.match_value(MatcherKind::MachoObjcClass, SCRIPT, b"FIRCrashlytics", &mut hits);
        let verdict = matchers.judge(&hits);
        // The class name has no minimum and counts. It does not make up for
        // the missing second binary token.
        assert_eq!(verdict.edges.len(), 1);
        assert_eq!(verdict.edges[0].matcher, MatcherKind::MachoObjcClass);
        assert_eq!(verdict.edges[0].example.as_deref(), Some("FIRCrashlytics"));
        assert_eq!(verdict.mentions.len(), 1);
        assert_eq!(verdict.mentions[0].finding.matcher, MatcherKind::MachoToken);
        assert_eq!(verdict.mentions[0].held, Held::BelowMinimum);
    }

    #[test]
    fn a_minimum_applies_to_table_matchers_too() {
        let mut sdk = rule(
            "sdk/two-classes",
            None,
            &[
                (MatcherKind::MachoObjcClass, "TWOAlpha", Boundary::Exact),
                (MatcherKind::MachoObjcClass, "TWOBeta", Boundary::Prefix),
            ],
        );
        sdk.min_distinct.insert(MatcherKind::MachoObjcClass, 2);
        let pack = pack_of(vec![], vec![sdk]);
        let matchers = Matchers::build(&pack).unwrap();

        let mut hits = HitAcc::new();
        // Two entries, one token.
        for class in [&b"TWOBetaOne"[..], b"TWOBetaTwo"] {
            matchers.match_value(MatcherKind::MachoObjcClass, SCRIPT, class, &mut hits);
        }
        assert!(matchers.judge(&hits).edges.is_empty());
        matchers.match_value(MatcherKind::MachoObjcClass, SCRIPT, b"TWOAlpha", &mut hits);
        let verdict = matchers.judge(&hits);
        assert!(verdict.mentions.is_empty());
        let counts: Vec<u32> = verdict.edges.iter().map(|edge| edge.count).collect();
        assert_eq!(counts, [1, 2]);
        assert_eq!(verdict.edges[1].example.as_deref(), Some("TWOBetaOne"));
    }

    #[test]
    fn an_example_is_cleaned_and_cut_for_a_record() {
        let sdk = rule(
            "sdk/long",
            None,
            &[(MatcherKind::AndroidClassPrefix, "com.long.", Boundary::Prefix)],
        );
        let pack = pack_of(vec![], vec![sdk]);
        let matchers = Matchers::build(&pack).unwrap();
        let example = |value: &[u8]| {
            let mut hits = HitAcc::new();
            matchers.match_value(MatcherKind::AndroidClassPrefix, SCRIPT, value, &mut hits);
            matchers.judge(&hits).edges.remove(0).example.unwrap()
        };

        let long = format!("com.long.{}", "x".repeat(4000));
        let cut = example(long.as_bytes());
        assert_eq!(cut, text::clean(&long, text::MAX_EXAMPLE_BYTES));
        assert!(cut.len() <= text::MAX_EXAMPLE_BYTES && cut.ends_with('…'));

        // A value of exactly the budget is kept whole, with no cut mark.
        let fits = format!("com.long.{}", "x".repeat(text::MAX_EXAMPLE_BYTES - 9));
        assert_eq!(example(fits.as_bytes()), fits);

        // Bytes that are not text, and text that would disturb a terminal.
        let hostile = example(b"com.long.\x1b[31m\xff\xfe");
        assert!(text::is_clean(&hostile, text::MAX_EXAMPLE_BYTES), "{hostile:?}");
        assert!(hostile.starts_with("com.long."));
    }

    #[test]
    fn ids_from_other_matchers_are_dropped() {
        let pack = crashlytics();
        let matchers = Matchers::build(&pack).unwrap();
        let mut hits = HitAcc::new();
        hits.hit(crate::PatternId(4000));
        assert_eq!(matchers.judge(&hits), Verdict::default());
    }
}
