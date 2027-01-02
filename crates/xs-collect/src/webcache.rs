//! The HTTP cache an app keeps in the user's home folder: who the app
//! fetched from, who answered, and for a request whose fields a rule
//! explains, which kinds of data it carried.
//!
//! An Electron or other Chromium-based app stores the responses it fetched
//! in `~/Library/Application Support/<its name>/Cache/Cache_Data`, and one
//! such folder per partition under `Partitions/`. Each entry names the
//! address it came from, the DNS aliases the network stack followed to
//! reach the host, and the certificate the server presented. That is the
//! app's own record of a connection it made, on this device, which no file
//! of the bundle can give: it is what the `contacts` grade means.
//!
//! **This is a new kind of reading, so it is off unless the scan is asked
//! for it**, and it is narrow:
//!
//! * Only the cache folders of the scanned app itself. A browser keeps its
//!   cache per profile in another place; that place is not looked at, so
//!   nobody's browsing is read.
//! * Only a folder that is one app's. Nothing in a data folder says which
//!   app wrote it: it is found by the names the app declares, which are its
//!   id and what its property list calls it, as macOS apps name their data
//!   folders. When scanned apps with different ids declare the name of one
//!   folder, it is read for none and each gets a coverage note. See
//!   [`assign`].
//! * Of an entry, only its two ends: the address it was fetched from, cut
//!   to its host, the shape of its path, the names of its query parameters
//!   and which of them are filled; and the day of the request, the aliases
//!   and the first certificate. The body in the middle is never opened.
//!   Response headers, and so cookies, are stepped over. See
//!   [`xs_formats::http_cache`].
//! * Of a parameter's value, one thing is asked, in memory: whether there is
//!   one. No record holds a value, its length or a hash of it.
//! * The one exception is a page title, when the scan was asked to show
//!   titles ([`ScanOptions::titles`](crate::ScanOptions::titles)). Those
//!   leave by a way of their own, [`PageTitles`], which is no record, so
//!   that no report and no cache of results can hold one.
//! * Of all that, a record keeps a host only if a rule of the pack names
//!   it, or if it is under a domain of the app's own: the one its id spells,
//!   and those its signature names. Every other host the cache holds is
//!   counted, in a coverage note, and forgotten: an app that shows web pages caches
//!   what its user looked at, and no report should list that.
//! * The name of a partition is used to open its folder and for nothing
//!   else. An app can name one after an account or an email address, so
//!   everything that leaves this module says [`PARTITION`] in its place.
//!   The partitions of one data folder are therefore one place, and what
//!   they hold is added up before any record is made: two equal records
//!   would be one in the evidence, and a count would be lost.
//!
//! What comes out, per place, which is the cache folder of the default
//! session or those of all partitions together:
//!
//! * an edge to an SDK for each `cache_host` token that a request host or
//!   one of its aliases matches;
//! * an edge to an SDK for each rule whose `cache_param` tokens are the
//!   names of the query parameters of one request: the shape of a beacon.
//!   When the rule says what the fields of its vendor's request hold, with
//!   it in how many of the requests each kind of data was filled, and the
//!   days of the first and the last ([`xs_model::carried`]);
//! * for a host under the app's own domain whose alias or certificate is
//!   under another domain: an edge to the SDK of a `cache_delivery` rule
//!   that names the other domain, a delivery network; or else an edge to
//!   the host itself, under the built-in rule
//!   [`declared::CLOAKED_HOST`], with the other name as its proof. Who is
//!   behind that name is for the derivation to say, or to say it does not
//!   know. A hosting platform puts many customers on one certificate and
//!   names it after one of them, so the name on a certificate counts only
//!   when something else agrees with it: see [`certificate_agrees`].
//!
//! The app's own domain is the one its app id spells backwards
//! (`com.example.app` gives `example.com`). An app whose id spells no
//! domain has no host of its own here.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

use xs_formats::{FormatError, http_cache, x509};
use xs_match::{HitAcc, Matchers};
use xs_model::carried::{Carried, DataKind, Day, KindCount};
use xs_model::domain::{is_shared, registrable};
use xs_model::pack::Rule;
use xs_model::record::{
    Collector, CoverageReason, CoverageStatus, EdgeRecord, EdgeType, ObjectKind, ObjectRef, Proof,
    Record, Region, Scope, Subject, V1, declared,
};
use xs_model::{MatcherKind, RelPath, text};

use crate::outside::{self, App, Listing};

/// Most entries read of the cache folders of one app. A cache is capped by
/// the app itself, a few hundred megabytes, so this is far above real ones.
pub const MAX_ENTRIES: usize = 200_000;
/// Most partitions of one app whose cache is read.
pub const MAX_PARTITIONS: usize = 256;
/// Most different pairs of a host and another name kept for one place.
/// Each becomes a record.
pub const MAX_CLOAKED: usize = 64;

/// Most different page titles kept for one place and one rule, for the
/// person who asked to see them.
pub const MAX_TITLES: usize = 1000;

const CACHE: &str = "Cache";
const CACHE_DATA: &str = "Cache_Data";
const PARTITIONS: &str = "Partitions";
/// What stands in every place that leaves this module for the name of a
/// partition, which can be an account name or an email address.
const PARTITION: &str = "<partition>";
/// The first file of Chromium's older "blockfile" cache, which this build
/// has no reader for.
const BLOCKFILE_MARKER: &str = "data_0";
/// The first database of the cache newer Chromium keeps in `Cache_Data`
/// in place of one file per response (Chrome for Testing 153 does), which
/// this build has no reader for either.
const SQL_MARKER: &str = "sqldb0";

/// What reading the caches of one app gave.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    pub(crate) records: Vec<Record>,
    /// Cache entries read.
    pub(crate) entries: u64,
    /// Whether a cache folder of the app was listed: one that is there
    /// and could not be read leaves a coverage note and is not counted.
    pub(crate) found: bool,
    /// What could not be read, added up per place and reason until the
    /// records are made.
    gaps: BTreeMap<(Option<RelPath>, CoverageStatus, CoverageReason), u64>,
    /// The page titles of the requests, when they were asked for.
    pub(crate) titles: Vec<PageTitles>,
}

/// The page titles that the requests to one vendor carried, out of one
/// place of one app, its default session's cache or those of all partitions
/// together: for the screen of the person who asked to see them, and for
/// nothing else.
///
/// It can be neither serialized nor turned into a record, and its `Debug`
/// form says how many titles there are and not what they say, so no report,
/// stored result or message holds one by mistake.
#[derive(Clone, PartialEq, Eq)]
pub struct PageTitles {
    /// The app whose cache it was.
    pub subject: Subject,
    /// The id of the rule that recognised the requests.
    pub rule: String,
    /// How many requests it recognised whose address was read to its end.
    pub requests: u32,
    /// Each title, as text that is safe to print, with how many requests
    /// carried it.
    pub titles: BTreeMap<String, u32>,
    /// How many requests carried a title that [`MAX_TITLES`] left out.
    pub left_out: u32,
}

impl std::fmt::Debug for PageTitles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PageTitles")
            .field("rule", &self.rule)
            .field("requests", &self.requests)
            .field("titles", &self.titles.len())
            .finish_non_exhaustive()
    }
}

/// The registrable domain an app id spells when its labels are read
/// backwards, unless many developers' apps spell it. The same rule as the
/// derivation's, which says whether a host is the app's own.
pub(crate) fn own_domain(app_id: &str) -> Option<String> {
    let lowercase = app_id.to_ascii_lowercase();
    let mut labels: Vec<&str> = lowercase.split('.').collect();
    labels.reverse();
    let host = labels.join(".");
    if !text::is_host(&host) {
        return None;
    }
    registrable(&host).filter(|domain| !is_shared(domain)).map(str::to_owned)
}

/// The domains of the app's own: the one its id spells, and those its
/// signature names, without one the rule pack lists as a company's. An app
/// can name the website of a service it signs in with.
fn own_domains(app: &App, matchers: &Matchers<'_>) -> BTreeSet<String> {
    let named = app.domains.iter().filter(|domain| {
        matchers.pack().entity_by_host(domain).is_none() && !is_named(domain, matchers)
    });
    named.cloned().chain(own_domain(&app.subject.id)).collect()
}

/// Whether a rule names `host` as one its service answers from.
fn is_named(host: &str, matchers: &Matchers<'_>) -> bool {
    let mut service = HitAcc::new();
    matchers.match_value(MatcherKind::CacheHost, Scope::Resource, host.as_bytes(), &mut service);
    !service.is_empty()
}

/// The data folders that were found for one app.
#[derive(Debug, Default, Clone)]
pub(crate) struct Folders {
    /// Those that are this app's.
    owned: Vec<Owned>,
    /// The places of those that another scanned app, with another id, goes
    /// by the name of just as much.
    shared: Vec<String>,
    /// The places of the app's own that its data may be in and that were not
    /// looked into, each with why: the system would not let the scan, or it
    /// is a link.
    refused: Vec<(String, CoverageReason)>,
}

/// A data folder that is an app's.
#[derive(Debug, Clone)]
struct Owned {
    folder: PathBuf,
    /// Its place from the home folder on.
    place: String,
    /// Whether this is the first of the installs the folder belongs to. Page
    /// titles are handed over for that one only, so each request counts once.
    first: bool,
}

/// Gives each data folder below `home` that one of `apps` declares the
/// name of to one app id, and returns what each app got, in the order of
/// `apps`.
///
/// Two installs of one app (the same id) keep the same data, so a folder is
/// both's. A folder that apps with different ids declare the name of is
/// nobody's: nothing in it says which of them wrote it.
///
/// With it, why `Library/Application Support` could not be looked into, if
/// the system would not let the scan: that folder is every app's, so it is
/// so for the scan and not for one app.
pub(crate) fn assign(home: &Path, apps: &[App]) -> (Vec<Folders>, Option<CoverageReason>) {
    let mut claims: BTreeMap<PathBuf, Vec<(usize, String)>> = BTreeMap::new();
    let mut assigned = vec![Folders::default(); apps.len()];
    let (support, refused) = match names_in(home, outside::APPLICATION_SUPPORT) {
        Ok(support) => (support, None),
        Err(reason) => (None, Some(reason)),
    };
    for ((index, app), folders) in apps.iter().enumerate().zip(&mut assigned) {
        let mut roots: Vec<(String, DataRoot)> = Vec::new();
        roots.extend(support.clone().map(|root| (outside::APPLICATION_SUPPORT.to_owned(), root)));
        if outside::is_component(&app.subject.id) {
            // The app's own container: what refuses there is the app's.
            let root = format!(
                "Library/Containers/{}/Data/{}",
                app.subject.id,
                outside::APPLICATION_SUPPORT
            );
            match names_in(home, &root) {
                Ok(listed) => roots.extend(listed.map(|listed| (root, listed))),
                Err(reason) => folders.refused.push((root, reason)),
            }
        }
        let known = |name: &&String| app.names.iter().any(|own| own.eq_ignore_ascii_case(name));
        for (root, DataRoot { folder, names, links }) in roots {
            for name in names.iter().filter(known) {
                claims
                    .entry(folder.join(name))
                    .or_default()
                    .push((index, format!("{root}/{name}")));
            }
            for name in links.iter().filter(known) {
                folders.refused.push((format!("{root}/{name}"), CoverageReason::Link));
            }
        }
    }
    for (folder, claimants) in claims {
        let ids: BTreeSet<&str> = claimants
            .iter()
            .filter_map(|(index, _)| apps.get(*index).map(|app| app.subject.id.as_str()))
            .collect();
        for (nth, (index, place)) in claimants.into_iter().enumerate() {
            let Some(folders) = assigned.get_mut(index) else { continue };
            if ids.len() == 1 {
                folders.owned.push(Owned { folder: folder.clone(), place, first: nth == 0 });
            } else {
                folders.shared.push(place);
            }
        }
    }
    (assigned, refused)
}

/// Reads the HTTP caches in the data `folders` of `app`. When there is none
/// and nothing says why, a note says that none was found, if `searched`:
/// if the folder every app keeps its data in could be looked into at all.
///
/// Only with `titles` are page titles taken out of the caches, into
/// [`Outcome::titles`], and of a folder that several installs share only for
/// the first of them.
pub(crate) fn read(
    app: &App,
    folders: &Folders,
    searched: bool,
    matchers: &Matchers<'_>,
    titles: bool,
) -> Outcome {
    let mut outcome = Outcome::default();
    let own = own_domains(app, matchers);
    let mut left = MAX_ENTRIES;
    // Per place a record names. All partitions of a data folder are one.
    let mut tallies: BTreeMap<String, Tally<'_>> = BTreeMap::new();
    for place in &folders.shared {
        outcome.gap(CoverageReason::SharedName, place, 1);
    }
    for (place, reason) in &folders.refused {
        outcome.gap(*reason, place, 1);
    }
    for Owned { folder, place, first } in &folders.owned {
        let mut caches: Vec<(PathBuf, String)> =
            vec![(folder.join(CACHE), format!("{place}/{CACHE}"))];
        let partitions = folder.join(PARTITIONS);
        match outside::real_dir(&partitions) {
            Ok(true) => match outside::list(&partitions, true, MAX_PARTITIONS) {
                Listing::Names(names, over, links) => {
                    if !links.is_empty() {
                        outcome.gap(
                            CoverageReason::Link,
                            &format!("{place}/{PARTITIONS}"),
                            links.len() as u64,
                        );
                    }
                    // The name opens the folder and goes no further.
                    caches.extend(names.iter().map(|name| {
                        (
                            partitions.join(name).join(CACHE),
                            format!("{place}/{PARTITIONS}/{PARTITION}/{CACHE}"),
                        )
                    }));
                    if over > 0 {
                        outcome.gap(
                            CoverageReason::OverBudget,
                            &format!("{place}/{PARTITIONS}"),
                            over,
                        );
                    }
                }
                Listing::Refused(reason) => {
                    outcome.gap(reason, &format!("{place}/{PARTITIONS}"), 1);
                }
                Listing::Absent => {}
            },
            Ok(false) if outside::is_link(&partitions) => {
                outcome.gap(CoverageReason::Link, &format!("{place}/{PARTITIONS}"), 1);
            }
            Ok(false) => {}
            // The data folder itself cannot be entered.
            Err(reason) => {
                outcome.gap(reason, place, 1);
                continue;
            }
        }
        for (cache, place) in caches {
            // What refuses here is the folder the cache is in, or the cache.
            let data = cache.join(CACHE_DATA);
            let kept = outside::real_dir(&cache).and_then(|real| {
                Ok(if !real {
                    None
                } else if outside::real_dir(&data)? {
                    Some((true, outside::real_file(&data.join(SQL_MARKER))?))
                } else {
                    Some((false, outside::real_file(&cache.join(BLOCKFILE_MARKER))?))
                })
            });
            match kept {
                Ok(None) if outside::is_link(&cache) => {
                    outcome.gap(CoverageReason::Link, &place, 1);
                }
                Ok(Some((false, _))) if outside::is_link(&data) => {
                    outcome.gap(CoverageReason::Link, &format!("{place}/{CACHE_DATA}"), 1);
                }
                Ok(None | Some((false, false))) => {}
                Ok(Some((true, databases))) => {
                    let place = format!("{place}/{CACHE_DATA}");
                    if databases {
                        outcome.gap(CoverageReason::UnsupportedFormat, &place, 1);
                    }
                    match outside::list(&data, false, usize::MAX) {
                        Listing::Names(names, _, links) => {
                            if !links.is_empty() {
                                outcome.gap(CoverageReason::Link, &place, links.len() as u64);
                            }
                            outcome.found = true;
                            let tally = tallies.entry(place).or_default();
                            tally.wants_titles = titles && *first;
                            let read = tally.folder(&data, &names, &own, matchers, left);
                            left = left.saturating_sub(read.taken);
                            outcome.entries = outcome.entries.saturating_add(read.entries);
                        }
                        Listing::Refused(reason) => outcome.gap(reason, &place, 1),
                        Listing::Absent => {}
                    }
                }
                Ok(Some((false, true))) => {
                    outcome.gap(CoverageReason::UnsupportedFormat, &place, 1);
                }
                Err(reason) => outcome.gap(reason, &place, 1),
            }
        }
    }
    if searched && !outcome.found && outcome.gaps.is_empty() {
        // Without this, a scan that read nothing of the app would look like
        // one that read its cache and found nobody in it.
        outcome.add_gap(None, CoverageStatus::Skipped, CoverageReason::Missing, 1);
    }
    // Once for the app: a host in the default session and in a partition is
    // one host.
    let named: BTreeSet<&String> = tallies.values().flat_map(|tally| &tally.named).collect();
    let unlisted: BTreeSet<&String> = tallies
        .values()
        .flat_map(|tally| &tally.unlisted)
        .filter(|host| !named.contains(host))
        .collect();
    let unlisted = unlisted.len() as u64;
    if unlisted > 0 {
        let status = CoverageStatus::Unrecognized;
        outcome.add_gap(None, status, CoverageReason::UnlistedHost, unlisted);
    }
    for (place, tally) in &mut tallies {
        outcome.tell(app, place, tally, matchers);
        if tally.wants_titles {
            outcome.titles.extend(tally.titles(&app.subject));
        }
    }
    outcome.records.extend(outcome.gaps.iter().map(|((location, status, reason), count)| {
        outside::gap(
            Collector::MacosHttpCache,
            &app.subject,
            *status,
            *reason,
            location.clone(),
            *count,
        )
    }));
    outcome
}

impl Outcome {
    fn gap(&mut self, reason: CoverageReason, place: &str, count: u64) {
        let status = if reason == CoverageReason::ParseError {
            CoverageStatus::Unrecognized
        } else {
            CoverageStatus::Skipped
        };
        self.add_gap(outside::place(place), status, reason, count);
    }

    fn add_gap(
        &mut self,
        location: Option<RelPath>,
        status: CoverageStatus,
        reason: CoverageReason,
        count: u64,
    ) {
        let total = self.gaps.entry((location, status, reason)).or_insert(0);
        *total = total.saturating_add(count);
    }

    /// Makes the records of what the cache folders at `place` add up to.
    fn tell(&mut self, app: &App, place: &str, tally: &Tally<'_>, matchers: &Matchers<'_>) {
        let Some(location) = outside::place(place) else {
            // A folder whose name no record can carry: what it holds was
            // read and cannot be told.
            return self.add_gap(None, CoverageStatus::Skipped, CoverageReason::Unreadable, 1);
        };
        tally.records(&app.subject, &location, matchers, &mut self.records);
        for (reason, count) in [
            (CoverageReason::OverBudget, tally.over_budget.saturating_add(tally.cloaked_dropped)),
            (CoverageReason::ParseError, tally.malformed),
            (CoverageReason::Unreadable, tally.unreadable),
        ] {
            if count > 0 {
                self.gap(reason, place, count);
            }
        }
        if tally.aliases_unread > 0 {
            // Read, and not to the end: what such an entry says of its host
            // and its certificate is kept, and its aliases are not known.
            self.add_gap(
                Some(location),
                CoverageStatus::Unrecognized,
                CoverageReason::UnsupportedFormat,
                tally.aliases_unread,
            );
        }
    }
}

/// A folder apps keep their data in, in folders named after them.
#[derive(Clone)]
struct DataRoot {
    folder: PathBuf,
    /// The names of the folders in it.
    names: Vec<String>,
    /// The names of the links in it.
    links: Vec<String>,
}

/// The folder at `root` below `home` and the names of what is in it, if it
/// is there. Letter case is not told apart by who looks a name up in it, as
/// on the volumes macOS installs on.
///
/// # Errors
///
/// Why it was not looked into: the system would not let the scan, or it is
/// a link.
fn names_in(home: &Path, root: &str) -> Result<Option<DataRoot>, CoverageReason> {
    let Some(folder) = outside::real_folder(home, root)? else { return Ok(None) };
    match outside::list(&folder, true, usize::MAX) {
        Listing::Names(names, _, links) => Ok(Some(DataRoot { folder, names, links })),
        Listing::Refused(reason) => Err(reason),
        Listing::Absent => Ok(None),
    }
}

/// Whether `name` is the name of an entry file: sixteen hexadecimal digits
/// and `_0`, the file that holds the key and the answer's description.
fn is_entry_name(name: &str) -> bool {
    name.strip_suffix("_0")
        .is_some_and(|hash| hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// What one entry says, as far as it is read.
struct Entry {
    request: http_cache::Request,
    aliases: Vec<String>,
    /// Whether the entry's aliases could not be read.
    aliases_unread: bool,
    /// The subject of the certificate: its common name as a host, and its
    /// organization.
    certificate: Option<(String, Option<String>)>,
    /// The day of the request, when the entry holds one that can be
    /// trusted.
    day: Option<Day>,
    /// The start of the entry file, which holds the whole address: kept only
    /// when page titles were asked for, until the entry was looked at.
    head: Option<Vec<u8>>,
}

/// Why an entry gave nothing.
enum Miss {
    /// It holds no `http` or `https` address: not a gap.
    NoAddress,
    Unreadable,
    Malformed,
    OverBudget,
}

impl From<FormatError> for Miss {
    fn from(error: FormatError) -> Self {
        match error {
            FormatError::OverBudget(_) => Self::OverBudget,
            FormatError::Malformed => Self::Malformed,
        }
    }
}

fn read_exact_at(file: &mut File, from: SeekFrom, length: usize) -> Result<Vec<u8>, Miss> {
    let mut bytes = vec![0; length];
    file.seek(from).and_then(|_| file.read_exact(&mut bytes)).map_err(|error| {
        // A file shorter than its own header says is damaged, not refused.
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            Miss::Malformed
        } else {
            Miss::Unreadable
        }
    })?;
    Ok(bytes)
}

/// Reads the two ends of the entry file at `path`. The body between them is
/// never read. The start is kept in the result only with `keep_head`.
fn read_entry(path: &Path, keep_head: bool) -> Result<Entry, Miss> {
    let mut file = File::open(path).map_err(|_| Miss::Unreadable)?;
    let header = read_exact_at(&mut file, SeekFrom::Start(0), http_cache::HEADER_BYTES)?;
    let span = http_cache::key_span(&header)?;
    let head = read_exact_at(&mut file, SeekFrom::Start(0), span)?;
    let request = http_cache::request(&head)?.ok_or(Miss::NoAddress)?;

    let eof = i64::try_from(http_cache::EOF_BYTES).map_err(|_| Miss::Malformed)?;
    let tail =
        read_exact_at(&mut file, SeekFrom::End(eof.saturating_neg()), http_cache::EOF_BYTES)?;
    let (back, size) = http_cache::stream0_span(&tail)?;
    let back = i64::try_from(back).map_err(|_| Miss::Malformed)?;
    let stream0 = read_exact_at(&mut file, SeekFrom::End(back.saturating_neg()), size)?;
    let answer = http_cache::answer(&stream0)?;
    let certificate = answer.certificate.and_then(|der| x509::names(der).ok()).and_then(|names| {
        let name = names.common_name?.to_ascii_lowercase();
        // A wildcard stands for every host under the rest of the name.
        let host = name.strip_prefix("*.").unwrap_or(&name).to_owned();
        text::is_host(&host).then_some((host, names.organization))
    });
    Ok(Entry {
        request,
        aliases: answer.aliases,
        aliases_unread: answer.aliases_unread,
        certificate,
        day: answer.requested.and_then(Day::from_windows_micros),
        head: keep_head.then_some(head),
    })
}

/// A beacon shape found at one place.
struct Beacon<'p> {
    /// The smallest of the rule's tokens that a request carried.
    token: &'p str,
    /// How many requests had the shape.
    count: u32,
    /// The smallest description of such a request.
    example: String,
    /// What those requests carried, by what the rule says of its fields.
    load: Load<'p>,
}

/// What the requests of one beacon shape carried, counted.
struct Load<'p> {
    rule: &'p Rule,
    /// Requests whose address was read to its end: only those say what they
    /// did not carry.
    requests: u32,
    /// Per kind of data, how many requests had it filled and how many empty.
    kinds: BTreeMap<DataKind, (u32, u32)>,
    days: Option<(Day, Day)>,
    undated: u32,
    unexplained: u32,
    titles: BTreeMap<String, u32>,
    titles_left_out: u32,
}

impl<'p> Load<'p> {
    fn new(rule: &'p Rule) -> Self {
        Self {
            rule,
            requests: 0,
            kinds: rule.carried.iter().map(|data| (data.kind, (0, 0))).collect(),
            days: None,
            undated: 0,
            unexplained: 0,
            titles: BTreeMap::new(),
            titles_left_out: 0,
        }
    }

    /// Counts one request.
    fn add(&mut self, entry: &Entry) {
        let request = &entry.request;
        if !request.whole || self.rule.carried.is_empty() {
            return;
        }
        self.requests = self.requests.saturating_add(1);
        match entry.day {
            Some(day) => {
                let (first, last) = self.days.unwrap_or((day, day));
                self.days = Some((first.min(day), last.max(day)));
            }
            None => self.undated = self.undated.saturating_add(1),
        }
        for data in &self.rule.carried {
            let any = |names: &[String]| data.names.iter().any(|name| names.contains(name));
            let counts = self.kinds.entry(data.kind).or_default();
            if any(&request.filled) {
                counts.0 = counts.0.saturating_add(1);
            } else if any(&request.parameters) {
                counts.1 = counts.1.saturating_add(1);
            }
        }
        let unexplained = request
            .parameters
            .iter()
            .filter(|name| !self.rule.carried.iter().any(|data| data.names.contains(name)))
            .count();
        self.unexplained = self.unexplained.max(u32::try_from(unexplained).unwrap_or(u32::MAX));
        self.add_title(entry);
    }

    /// Takes the page title out of the entry, if it was kept for that.
    fn add_title(&mut self, entry: &Entry) {
        let Some(head) = &entry.head else { return };
        let title = self.rule.carried.iter().find(|data| data.kind == DataKind::PageTitle);
        let Some(Ok(Some(title))) = title.map(|data| http_cache::text_of(head, &data.names)) else {
            return;
        };
        if self.titles.len() >= MAX_TITLES && !self.titles.contains_key(&title) {
            self.titles_left_out = self.titles_left_out.saturating_add(1);
            return;
        }
        let count = self.titles.entry(title).or_insert(0);
        *count = count.saturating_add(1);
    }

    fn carried(&self) -> Option<Carried> {
        (self.requests > 0).then(|| Carried {
            requests: self.requests,
            first: self.days.map(|(first, _)| first),
            last: self.days.map(|(_, last)| last),
            undated: self.undated,
            kinds: self
                .kinds
                .iter()
                .map(|(&kind, &(filled, empty))| KindCount { kind, filled, empty })
                .collect(),
            unexplained: self.unexplained,
        })
    }
}

/// Whether `name`, the name on the certificate an entry was answered with,
/// says who answers.
///
/// Alone it does not: a certificate shared by the customers of a hosting
/// platform is named after any one of them, and would make that customer
/// answer for the hosts of all the others. It does when an alias of the
/// host is under the same domain. And it does when a rule names it as a
/// host its service answers from, unless an alias leads to another domain
/// than the host's: then the host is served from there, whatever its
/// certificate is called.
fn certificate_agrees(entry: &Entry, name: &str, matchers: &Matchers<'_>) -> bool {
    let under = |alias: &str, other: &str| {
        alias == other
            || registrable(other).is_some_and(|domain| registrable(alias) == Some(domain))
    };
    if entry.aliases.iter().any(|alias| under(alias, name)) {
        return true;
    }
    if entry.aliases.iter().any(|alias| !under(alias, &entry.request.host)) {
        return false;
    }
    is_named(name, matchers)
}

/// What the entries of the cache folders at one place add up to.
#[derive(Default)]
struct Tally<'p> {
    hosts: HitAcc,
    delivery: HitAcc,
    beacons: BTreeMap<&'p str, Beacon<'p>>,
    /// Per domain that answers for a host of the app's own, kind of name
    /// and that host: how many answers, and the smallest description of the
    /// name that answered.
    cloaked: BTreeMap<(String, MatcherKind, String), (u32, String)>,
    cloaked_dropped: u64,
    /// The hosts of answers that led to no rule and are not the app's own,
    /// and those that led to one: another answer of the same host can hold
    /// less. Only how many are left is told.
    unlisted: BTreeSet<String>,
    named: BTreeSet<String>,
    /// Whether page titles are taken out of the entries.
    wants_titles: bool,
    /// Entries that were read as far as their certificate and no further.
    aliases_unread: u64,
    malformed: u64,
    unreadable: u64,
    /// Entries past a budget, whether the reader's or the app's.
    over_budget: u64,
}

/// What reading one cache folder took and gave.
#[derive(Default)]
struct Read {
    /// Entry files that were opened.
    taken: usize,
    /// Those that were read.
    entries: u64,
}

/// Adds one entry's hits to a place's: a cached answer counts once for a
/// token, whichever and however many of its names hit it.
fn count_once(folder: &mut HitAcc, entry: &HitAcc) {
    for (pattern, _) in entry.iter() {
        if let Some(example) = entry.example(pattern) {
            folder.hit_value(pattern, example);
        }
    }
}

impl<'p> Tally<'p> {
    /// Adds the entries among the files `names` of `folder`, at most
    /// `limit` of them. The rest is counted as over the budget.
    fn folder(
        &mut self,
        folder: &Path,
        names: &[String],
        own: &BTreeSet<String>,
        matchers: &Matchers<'p>,
        limit: usize,
    ) -> Read {
        let mut read = Read::default();
        for name in names.iter().filter(|name| is_entry_name(name)) {
            if read.taken >= limit {
                self.over_budget = self.over_budget.saturating_add(1);
                continue;
            }
            read.taken = read.taken.saturating_add(1);
            match read_entry(&folder.join(name), self.wants_titles) {
                Ok(entry) => {
                    read.entries = read.entries.saturating_add(1);
                    self.add(&entry, own, matchers);
                }
                Err(Miss::NoAddress) => read.entries = read.entries.saturating_add(1),
                Err(Miss::Unreadable) => self.unreadable = self.unreadable.saturating_add(1),
                Err(Miss::Malformed) => self.malformed = self.malformed.saturating_add(1),
                Err(Miss::OverBudget) => self.over_budget = self.over_budget.saturating_add(1),
            }
        }
        read
    }

    fn add(&mut self, entry: &Entry, own: &BTreeSet<String>, matchers: &Matchers<'p>) {
        if entry.aliases_unread {
            self.aliases_unread = self.aliases_unread.saturating_add(1);
        }
        let host = entry.request.host.as_str();
        let host_domain = registrable(host);
        let is_own = host_domain.is_some_and(|domain| own.contains(domain));
        let mut named = false;

        // The host and the names that answer for it, against the hosts the
        // rules name. A token counts an entry once, whichever name it hit.
        let mut seen = HitAcc::new();
        for name in std::iter::once(host).chain(entry.aliases.iter().map(String::as_str)) {
            matchers.match_value(
                MatcherKind::CacheHost,
                Scope::Resource,
                name.as_bytes(),
                &mut seen,
            );
        }
        count_once(&mut self.hosts, &seen);
        named |= !seen.is_empty();

        if !entry.request.parameters.is_empty() {
            let mut names = HitAcc::new();
            for name in &entry.request.parameters {
                matchers.match_value(
                    MatcherKind::CacheParam,
                    Scope::Resource,
                    name.as_bytes(),
                    &mut names,
                );
            }
            // The rule's minimum is what makes a handful of short names a
            // shape: below it the judge lets nothing through.
            // One request is one beacon, however many of its names are the
            // rule's.
            let mut counted: BTreeSet<&str> = BTreeSet::new();
            for finding in matchers.judge(&names).edges {
                named = true;
                // The host is named only where that tells nothing about the
                // user: it is the app's own, or the rule itself names it.
                let telling = is_own
                    || seen.iter().any(|(pattern, _)| {
                        matchers
                            .pattern(pattern)
                            .is_some_and(|token| token.rule.id == finding.rule.id)
                    });
                let shape = &entry.request.path_shape;
                let example = if telling { format!("{host}{shape}") } else { shape.clone() };
                let example = text::clean(&example, text::MAX_EXAMPLE_BYTES);
                let token = finding.token.lit.as_str();
                let rule = finding.rule.id.as_str();
                let first = u32::from(counted.insert(rule));
                let beacon = self.beacons.entry(rule).or_insert_with(|| Beacon {
                    token,
                    count: 0,
                    example: example.clone(),
                    load: Load::new(finding.rule),
                });
                beacon.token = beacon.token.min(token);
                if example < beacon.example {
                    beacon.example = example;
                }
                beacon.count = beacon.count.saturating_add(first);
                if first > 0 {
                    beacon.load.add(entry);
                }
            }
        }

        if !is_own {
            let hosts = if named { &mut self.named } else { &mut self.unlisted };
            hosts.insert(host.to_owned());
            return;
        }
        // Who answers for a host of the app's own: a name under another
        // domain, whoever runs it.
        let aliases =
            entry.aliases.iter().map(|alias| (MatcherKind::CacheAlias, alias.as_str(), None));
        let certificate = entry.certificate.iter().map(|(name, organization)| {
            (MatcherKind::CacheCertificate, name.as_str(), organization.as_ref())
        });
        let mut networks = HitAcc::new();
        let mut counted = BTreeSet::new();
        let mut dropped = false;
        for (kind, name, organization) in aliases.chain(certificate) {
            // Another domain of the app's own is not another party.
            let domain = registrable(name);
            if name == host
                || domain == host_domain
                || domain.is_some_and(|domain| own.contains(domain))
                || !text::is_host(name)
            {
                continue;
            }
            let mut network = HitAcc::new();
            matchers.match_value(
                MatcherKind::CacheDelivery,
                Scope::Resource,
                name.as_bytes(),
                &mut network,
            );
            if !network.is_empty() {
                networks.merge(&network);
                continue;
            }
            if kind == MatcherKind::CacheCertificate && !certificate_agrees(entry, name, matchers) {
                continue;
            }
            // The finding is about whoever answers: the domain the other
            // name is under, which is what a company can be known by.
            let behind = registrable(name).unwrap_or(name);
            let key = (behind.to_owned(), kind, host.to_owned());
            if !self.cloaked.contains_key(&key) && self.cloaked.len() >= MAX_CLOAKED {
                dropped = true;
                continue;
            }
            // The name as the cache stored it, and for a certificate the
            // organization it was issued to.
            let seen = match organization {
                Some(organization) => format!("{name} ({organization})"),
                None => name.to_owned(),
            };
            let seen = text::clean(&seen, text::MAX_EXAMPLE_BYTES);
            let first = u32::from(counted.insert(key.clone()));
            let slot = self.cloaked.entry(key).or_insert_with(|| (0, seen.clone()));
            slot.0 = slot.0.saturating_add(first);
            if seen < slot.1 {
                slot.1 = seen;
            }
        }
        count_once(&mut self.delivery, &networks);
        self.cloaked_dropped = self.cloaked_dropped.saturating_add(u64::from(dropped));
    }

    /// The page titles of the requests whose rule says which field holds
    /// one: also an entry without titles, which says there were none.
    fn titles(&mut self, subject: &Subject) -> Vec<PageTitles> {
        self.beacons
            .iter_mut()
            .filter(|(_, beacon)| beacon.load.kinds.contains_key(&DataKind::PageTitle))
            .map(|(rule, beacon)| PageTitles {
                subject: subject.clone(),
                rule: (*rule).to_owned(),
                requests: beacon.load.requests,
                titles: std::mem::take(&mut beacon.load.titles),
                left_out: beacon.load.titles_left_out,
            })
            .collect()
    }

    fn records(
        &self,
        subject: &Subject,
        location: &RelPath,
        matchers: &Matchers<'p>,
        records: &mut Vec<Record>,
    ) {
        let edge =
            |object: ObjectRef, rule: &str, matcher, token: &str, count, example, carried| {
                Record::Edge(EdgeRecord {
                    v: V1,
                    collector: Collector::MacosHttpCache,
                    subject: subject.clone(),
                    edge: EdgeType::Channel,
                    grade: MatcherKind::CacheHost.grade(),
                    object,
                    rule: rule.to_owned(),
                    proof: Proof {
                        matcher,
                        token: token.to_owned(),
                        count,
                        example,
                        location: location.clone(),
                        region: Region::HttpCache,
                        // A cache is data the app wrote, not code it ships.
                        scope: Scope::Resource,
                        max_sdk: None,
                        state: None,
                        carried,
                    },
                })
            };
        let sdk = |rule: &str| ObjectRef { kind: ObjectKind::Sdk, id: rule.to_owned() };
        for hits in [&self.hosts, &self.delivery] {
            for finding in matchers.judge(hits).edges {
                records.push(edge(
                    sdk(&finding.rule.id),
                    &finding.rule.id,
                    finding.matcher,
                    &finding.token.lit,
                    finding.count,
                    finding.example,
                    None,
                ));
            }
        }
        for (rule, beacon) in &self.beacons {
            records.push(edge(
                sdk(rule),
                rule,
                MatcherKind::CacheParam,
                beacon.token,
                beacon.count.max(1),
                Some(beacon.example.clone()),
                beacon.load.carried(),
            ));
        }
        for ((behind, kind, host), (count, seen)) in &self.cloaked {
            records.push(edge(
                ObjectRef { kind: ObjectKind::Host, id: behind.clone() },
                declared::CLOAKED_HOST,
                *kind,
                host,
                *count,
                Some(seen.clone()),
                None,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_app_id_spells_the_app_s_own_domain() {
        assert_eq!(own_domain("com.example.app").as_deref(), Some("example.com"));
        assert_eq!(own_domain("com.Example.Desktop.Helper").as_deref(), Some("example.com"));
        assert_eq!(own_domain("uk.co.example.app").as_deref(), Some("example.co.uk"));
        // Anyone's app can be called so: the host is not its publisher's.
        assert_eq!(own_domain("com.github.someone.notes"), None);
        assert_eq!(own_domain("com.todesktop.230313mzl4w4u92"), None);
        assert_eq!(own_domain("Example"), None);
        assert_eq!(own_domain("com"), None);
        // Read backwards it ends in a label no public suffix is.
        assert_eq!(own_domain("notasuffix.example.app"), None);
    }

    #[test]
    fn only_entry_files_are_entries() {
        assert!(is_entry_name("0123456789abcdef_0"));
        assert!(!is_entry_name("0123456789abcdef_1"));
        assert!(!is_entry_name("0123456789abcdef_s"));
        assert!(!is_entry_name("0123456789abcde_0"));
        assert!(!is_entry_name("0123456789abcdeg_0"));
        assert!(!is_entry_name("index"));
        assert!(!is_entry_name("_0"));
    }
}
