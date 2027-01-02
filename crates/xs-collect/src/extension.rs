//! The scripts of a browser extension: whose code is in them.
//!
//! They are searched with the matchers that search the scripts of an
//! Electron app (see [`crate::electron`]), file by file, and the same
//! controls apply to each file. Two more apply, because an extension is not
//! an app and many extensions exist to block the very hosts a rule names:
//!
//! * **A link to a script on the web proves nothing.** An extension cannot
//!   load code from the web: Chrome's extension platform and Mozilla's
//!   add-on policies both rule it out. So an address that serves a service's
//!   script is in an extension something it looks for in pages, lets through
//!   or blocks ([`LOADERS`]). It is told beside another marker of its rule.
//! * **A bare host needs a second marker.** A host with nothing after it is
//!   what an entry of a block list looks like, and so is a pattern such as
//!   `*://host/*`. Alone it is not reported. It is when another marker of the
//!   same rule is in the extension too: a host with a path after it, or a name
//!   from the SDK's code. A second bare host is not enough: a block list has
//!   all the hosts of a company.
//!
//! Code that can inspect the device is not looked for. The rules for it name
//! what Electron, Node and native code can do, which an extension cannot, and
//! the readout of a page's details is also named by tools that override it.
//!
//! Only files named `.js`, `.cjs` and `.mjs` are searched. A page is not: the
//! code it runs is in files of its own, since the platform allows none in the
//! page. Links are not followed, so an extension cannot point the scan at a
//! file outside itself. Every file that is searched is covered by the
//! extension's digest.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use xs_match::{Held, HitAcc, Matchers};
use xs_model::claim::CATEGORY_DEVICE_INSPECTION;
use xs_model::matcher::Boundary;
use xs_model::record::{CoverageReason, CoverageStatus, Scope};
use xs_model::{MatcherKind, RelPath, Sha256Digest};

use crate::electron::{in_dependency, is_script, split_name};
use crate::read;

/// Largest script read: 256 MiB. Chrome's store takes packages of 2 GiB, and
/// scripts of more than a few megabytes are rare.
pub(crate) const MAX_SCRIPT_BYTES: u64 = 256 << 20;
/// Most bytes of scripts read of one extension: 1 GiB.
pub(crate) const MAX_SCRIPTS_BYTES: u64 = 1 << 30;
/// Most entries of an extension's folders that are looked at. One with more
/// has none of its scripts read.
const MAX_ENTRIES: usize = 100_000;
/// Deepest folder that is looked into.
const MAX_DEPTH: usize = 32;

/// Every address in the rules that serves a service's script, also one that
/// takes its data as well. A page loads the script from there, and an
/// extension cannot. The rules name them because they are in what an app or a
/// page ships. `i.posthog.com` is here for the hosts below it that serve
/// PostHog's script, such as `us-assets.i.posthog.com`.
const LOADERS: [&str; 43] = [
    "api.sandbox.sardine.ai",
    "api.sardine.ai",
    "app.posthog.com",
    "beacon.riskified.com",
    "captcha.px-cdn.net",
    "cdn.arkoselabs.com",
    "cdn.deviceinf.com",
    "cdn.dfsdk.com",
    "cdn.getdeviceinf.com",
    "cdn.logrocket.io",
    "cdn.lr-in-prod.com",
    "cdn.lr-in.com",
    "cdn.lr-ingest.com",
    "cdn.lr-ingest.io",
    "cdn.lr-intake.com",
    "cdn.mxpnl.com",
    "cdn.onesignal.com",
    "cdn.raygun.io",
    "cdn.segment.com",
    "cdn.seondf.com",
    "cdn.seonintelligence.com",
    "cdn.sift.com",
    "cdp-eu.customer.io",
    "cdp.customer.io",
    "challenges.cloudflare-cn.com/turnstile/",
    "challenges.cloudflare.com/turnstile/",
    "client-api.arkoselabs.com",
    "client.perimeterx.net",
    "ct.captcha-delivery.com",
    "edge.fullstory.com",
    "h.online-metrix.net",
    "https://fpnpmcdn.net/",
    "i.posthog.com",
    "js.datadome.co",
    "js.hcaptcha.com",
    "newassets.hcaptcha.com",
    "static.hotjar.com",
    "web-sdk.smartlook.com",
    "widget.intercom.io",
    "www.google.com/recaptcha/",
    "www.googletagmanager.com/gtag/js",
    "www.gstatic.com/recaptcha/",
    "www.recaptcha.net",
];

/// What the scripts of an extension came to.
#[derive(Debug, Default)]
pub(crate) struct Scripts {
    /// Per token and kind of code: in how many files, and the least of them.
    found: BTreeMap<(xs_match::PatternId, Scope), (u32, RelPath)>,
    /// The tokens that stood somewhere as code has them: a host with more
    /// after it, an address outside a pattern, or a name.
    in_code: BTreeSet<xs_match::PatternId>,
    /// The rules with a host in a file that also holds a name of the SDK's
    /// which is no evidence by itself.
    supported: BTreeSet<String>,
    /// Items that were not read or not understood, by why.
    gaps: BTreeMap<(CoverageStatus, CoverageReason), (u32, Option<RelPath>)>,
}

/// One marker, as its record tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Marker {
    pub(crate) rule: String,
    pub(crate) matcher: MatcherKind,
    pub(crate) token: String,
    pub(crate) scope: Scope,
    /// How many files it is in.
    pub(crate) files: u32,
    /// The least of them.
    pub(crate) location: RelPath,
}

impl Scripts {
    /// Counts an item that was not covered. Its place is told when it is the
    /// only one.
    pub(crate) fn gap(
        &mut self,
        status: CoverageStatus,
        reason: CoverageReason,
        location: Option<RelPath>,
    ) {
        let entry = self.gaps.entry((status, reason)).or_insert((0, location.clone()));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 > 1 && entry.1 != location {
            entry.1 = None;
        }
    }

    pub(crate) fn gaps(
        &self,
    ) -> impl Iterator<Item = (CoverageStatus, CoverageReason, u32, Option<RelPath>)> + '_ {
        self.gaps
            .iter()
            .map(|((status, reason), (count, place))| (*status, *reason, *count, place.clone()))
    }

    /// Takes in what the script at `path` matched.
    pub(crate) fn file(&mut self, path: &RelPath, hits: &HitAcc, matchers: &Matchers<'_>) {
        if hits.is_empty() {
            return;
        }
        let (folders, _) = split_name(path.as_str());
        let scope = if in_dependency(folders) { Scope::Dependency } else { Scope::AppCode };
        let verdict = matchers.judge(hits);
        for finding in &verdict.edges {
            if finding.rule.category == CATEGORY_DEVICE_INSPECTION {
                continue;
            }
            let listed = match finding.token.at {
                Boundary::Host => finding.bare,
                _ => finding.patterned && finding.token.lit.contains('/'),
            };
            if !listed {
                self.in_code.insert(finding.pattern);
            }
            let (count, least) =
                self.found.entry((finding.pattern, scope)).or_insert((0, path.clone()));
            *count = count.saturating_add(1);
            if path < least {
                *least = path.clone();
            }
        }
        // A host marked so supports nothing: it is in the same lists.
        for mention in &verdict.mentions {
            let rule = &mention.finding.rule.id;
            if mention.held == Held::NotAlone
                && mention.finding.token.at != Boundary::Host
                && verdict.edges.iter().any(|finding| finding.rule.id == *rule)
            {
                self.supported.insert(rule.clone());
            }
        }
        if verdict.is_list_like() {
            let status = CoverageStatus::Unrecognized;
            self.gap(status, CoverageReason::HostList, Some(path.clone()));
        }
    }

    /// The markers that are evidence once all scripts were searched.
    pub(crate) fn markers(&self, matchers: &Matchers<'_>) -> Vec<Marker> {
        // The rules with a marker that stands by itself.
        let proven: BTreeSet<&str> = self
            .found
            .keys()
            .filter_map(|(pattern, _)| {
                let token = matchers.pattern(*pattern)?;
                let lit = token.token.lit.as_str();
                let stands = !LOADERS.contains(&lit)
                    && (self.in_code.contains(pattern) || self.supported.contains(&token.rule.id));
                stands.then_some(token.rule.id.as_str())
            })
            .collect();
        self.found
            .iter()
            .filter_map(|((pattern, scope), (files, location))| {
                let token = matchers.pattern(*pattern)?;
                if !proven.contains(token.rule.id.as_str()) {
                    return None;
                }
                Some(Marker {
                    rule: token.rule.id.clone(),
                    matcher: token.matcher,
                    token: token.token.lit.clone(),
                    scope: *scope,
                    files: *files,
                    location: location.clone(),
                })
            })
            .collect()
    }
}

/// A script of an unpacked extension.
pub(crate) struct Script {
    pub(crate) location: RelPath,
    path: PathBuf,
    pub(crate) bytes: u64,
}

/// Finds the scripts below `root`, in path order, and notes in `scripts`
/// what could not be looked at.
pub(crate) fn list(root: &Path, scripts: &mut Scripts) -> Vec<Script> {
    let mut found: Vec<Script> = Vec::new();
    let mut folders = vec![(root.to_path_buf(), String::new(), 0_usize)];
    let mut seen: usize = 0;
    let skipped = CoverageStatus::Skipped;
    while let Some((folder, place, depth)) = folders.pop() {
        let here = || RelPath::new(&place).ok();
        let Ok(entries) = fs::read_dir(&folder) else {
            scripts.gap(skipped, CoverageReason::Unreadable, here());
            continue;
        };
        for entry in entries {
            seen = seen.saturating_add(1);
            if seen > MAX_ENTRIES {
                // Which entries came first is the file system's choice, and a
                // report must not depend on it: none is kept.
                scripts.gap(skipped, CoverageReason::OverBudget, None);
                return Vec::new();
            }
            let Ok(entry) = entry else {
                scripts.gap(skipped, CoverageReason::Unreadable, here());
                continue;
            };
            let (Ok(kind), name) = (entry.file_type(), entry.file_name()) else {
                scripts.gap(skipped, CoverageReason::Unreadable, here());
                continue;
            };
            let name = name.to_string_lossy();
            let inner = if place.is_empty() { name.to_string() } else { format!("{place}/{name}") };
            if kind.is_dir() {
                if depth >= MAX_DEPTH {
                    scripts.gap(skipped, CoverageReason::OverBudget, RelPath::new(&inner).ok());
                } else {
                    folders.push((entry.path(), inner, depth.saturating_add(1)));
                }
            } else if kind.is_file() && is_script(&name) {
                match (RelPath::new(&inner), entry.metadata()) {
                    (Ok(location), Ok(metadata)) => {
                        found.push(Script { location, path: entry.path(), bytes: metadata.len() });
                    }
                    (location, _) => {
                        scripts.gap(skipped, CoverageReason::Unreadable, location.ok());
                    }
                }
            } else if kind.is_symlink() && is_script(&name) {
                scripts.gap(skipped, CoverageReason::Link, RelPath::new(&inner).ok());
            }
        }
    }
    found.sort_unstable_by(|a, b| a.location.cmp(&b.location));
    found
}

/// Reads `script` once: hashes it and searches it.
pub(crate) fn search(
    script: &Script,
    buf: &mut Vec<u8>,
    matchers: &Matchers<'_>,
) -> io::Result<(Sha256Digest, u64, HitAcc)> {
    let engine = matchers.content(MatcherKind::ContentLiteral, Scope::AppCode);
    buf.resize(read::buffer_len(engine, read::WINDOW), 0);
    // A file that grew since it was listed is read to where it ended then.
    let mut file = io::Read::take(File::open(&script.path)?, script.bytes);
    let read = read::one_pass(&mut file, buf, read::WINDOW, engine, |_| true)?;
    read.map(|read| (read.sha256, read.bytes, read.hits))
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "the script was not read"))
}

/// Searches a script that is in memory.
pub(crate) fn search_bytes(script: &[u8], matchers: &Matchers<'_>) -> HitAcc {
    use xs_match::ContentMatcher as _;
    let mut hits = HitAcc::new();
    matchers.content(MatcherKind::ContentLiteral, Scope::AppCode).scan(script, 0, true, &mut hits);
    hits
}
