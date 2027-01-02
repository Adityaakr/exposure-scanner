//! What an app set up outside its bundle so that one of its programs is
//! started without the app being opened.
//!
//! Three kinds of file do that on macOS, and each names the program it
//! starts:
//!
//! * a **launchd job file** in `~/Library/LaunchAgents`,
//!   `/Library/LaunchAgents` or `/Library/LaunchDaemons` (Apple, "Creating
//!   Launch Daemons and Agents"): launchd starts the program at login, or
//!   at boot as the system;
//! * a **helper tool** in `/Library/PrivilegedHelperTools`, installed to
//!   run as the system (Apple, "SMJobBless");
//! * a **Native Messaging manifest** in the folder of a browser (Chrome for
//!   Developers, "Native messaging"; MDN, "Native manifests"): the browser
//!   lets the extensions the file lists start the program and exchange
//!   messages with it.
//!
//! None of them says which app put it there, and the scanner does not
//! guess. A file is reported for an app only when it **names** that app:
//! the program it starts is inside the app's bundle, the job lists the
//! app's id under `AssociatedBundleIdentifiers`, or the app's own property
//! list names the helper tool under `SMPrivilegedExecutables`. A file that
//! names no scanned app is passed over and never recorded.
//!
//! A record names no folder a person could have named: a folder of
//! `Library/Application Support` that is no known browser's is told as
//! [`FOLDER`], and a program whose path climbs out of a folder with `..` is
//! not taken for one inside the bundle it seems to start in.
//!
//! For a Native Messaging manifest the report also says what it found of
//! the other side: whether the browser whose folder holds the file has any
//! data on this account, and whether a profile of it holds the extension
//! the file lists. An app may write such a file into the folder of a
//! browser that is not installed, and it then lets an extension that is not
//! installed start a program.
//!
//! Only names are read: the keys listed in [`xs_formats::launchd`] and
//! [`xs_formats::native_messaging`], the names of the entries of the
//! folders above, and whether a folder named after an extension exists in a
//! browser's profile. No preference, history or other content of a browser
//! profile is opened. The edges are access edges graded `requested`: the
//! file asks the system to start something; whether it ever did is not in
//! the file.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use xs_formats::{launchd, native_messaging};
use xs_model::record::{Collector, CoverageReason, CoverageStatus, ItemState, Record, Region};
use xs_model::{MatcherKind, RelPath, access, text};

use crate::access::Asked;
use crate::browser;
use crate::outside::{self, App, Device, Listing, Small};

/// Most files looked at in one folder.
pub const MAX_FILES: usize = 4096;
/// Most folders of `Library/Application Support` looked into for a
/// browser's Native Messaging folder, and most sub-folders of each.
pub const MAX_FOLDERS: usize = 4096;
/// Most profiles of one browser looked into for an extension.
pub const MAX_PROFILES: usize = 256;

const NATIVE_MESSAGING: &str = "NativeMessagingHosts";
const EXTENSIONS: &str = "Extensions";
/// What stands for a folder of `Library/Application Support` that is no
/// known browser's: its name can be one a person chose, such as their own.
const FOLDER: &str = "<folder>";
/// The folders of the computer itself, besides those in `Library/Application
/// Support`, in which a browser looks for manifests that apply to every
/// user (Chrome for Developers, "Native messaging").
const SHARED_BROWSER_FOLDERS: [&str; 2] = ["Library/Google/Chrome", "Library/Microsoft/Edge"];
/// Where Firefox keeps its manifests, and where it keeps its profiles, in
/// `Library/Application Support`.
const MOZILLA: &str = "Mozilla";
const FIREFOX_PROFILES: &str = "Firefox/Profiles";

/// Where a folder is: in the user's home folder or in the computer's.
#[derive(Clone, Copy)]
struct Base<'a> {
    path: &'a Path,
    region: Region,
}

/// Reads what the `apps` set up outside their bundles and returns the
/// records.
pub(crate) fn read(device: &Device<'_>, apps: &[App]) -> Vec<Record> {
    let mut out = Out {
        apps,
        records: Vec::new(),
        edges: BTreeMap::new(),
        gaps: BTreeMap::new(),
        unlisted: BTreeMap::new(),
    };
    let home = device.home.map(|path| Base { path, region: Region::HomeFolder });
    let root = Base { path: device.root, region: Region::SystemFolder };
    for (base, folder, key) in [
        (home, "Library/LaunchAgents", access::item::LAUNCH_AGENTS),
        (Some(root), "Library/LaunchAgents", access::item::LAUNCH_AGENTS),
        (Some(root), "Library/LaunchDaemons", access::item::LAUNCH_DAEMONS),
    ] {
        if let Some(base) = base {
            out.jobs(base, folder, key);
        }
    }
    out.helper_tools(root);
    for base in home.into_iter().chain([root]) {
        for browser in out.browser_folders(base) {
            out.manifests(base, &browser);
        }
    }
    out.tell();
    for ((region, place, inside, reason), folders) in std::mem::take(&mut out.unlisted) {
        out.records.push(outside::unlisted(
            Collector::MacosInstalledItems,
            region,
            reason,
            &place,
            inside.then_some(folders.len() as u64),
        ));
    }
    out.records
}

/// A folder that holds Native Messaging manifests.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct BrowserFolder {
    path: PathBuf,
    /// The place a record names it by.
    place: String,
    /// The place a refusal in it is noted at.
    noted: &'static str,
    /// Whether it is a known browser's, so that `place` is its own name.
    known: bool,
}

/// What one edge says: the app by its index, the key, the region, the
/// place, the example and the state.
type Said = (usize, &'static str, Region, RelPath, Option<String>, Option<ItemState>);

struct Out<'a> {
    apps: &'a [App],
    records: Vec<Record>,
    /// The edges, each with how many items say the same. Two folders that
    /// are told as [`FOLDER`] can: as equal records they would be one.
    edges: BTreeMap<Said, u32>,
    /// What could not be read of an app, counted in the same way.
    gaps: BTreeMap<(usize, Option<RelPath>, CoverageReason), u64>,
    /// The folders outside the apps that could not be looked into, by where
    /// they are, whether they are inside that place or are the folder there
    /// itself, and why. That is so for the scan, not for one app: each is
    /// one record, which counts the folders inside a place.
    unlisted: BTreeMap<(Region, String, bool, CoverageReason), BTreeSet<PathBuf>>,
}

/// The path of `program` inside the bundle at `root`, if it is in it. A
/// path with a `..` is not: it can start in the bundle and lead anywhere,
/// and what it then names is not the app's to be reported.
fn inside(program: &str, root: &Path) -> Option<String> {
    let program = Path::new(program);
    if program.components().any(|part| part == Component::ParentDir) {
        return None;
    }
    let rest = program.strip_prefix(root).ok()?;
    let rest = rest.to_str()?;
    (!rest.is_empty()).then(|| rest.to_owned())
}

impl Out<'_> {
    fn edge(
        &mut self,
        app: usize,
        key: &'static str,
        region: Region,
        location: &RelPath,
        example: Option<&str>,
        state: Option<ItemState>,
    ) {
        let said = (app, key, region, location.clone(), example.map(str::to_owned), state);
        let count = self.edges.entry(said).or_insert(0);
        *count = count.saturating_add(1);
    }

    /// Counts one file at `place` that is there for `app` and was not read.
    /// A name that holds what no record can carry, such as a line break,
    /// cannot be told, and the file is counted as that.
    fn gap(&mut self, app: usize, place: &str, reason: CoverageReason) {
        let key = match outside::place(place) {
            Some(location) => (app, Some(location), reason),
            None => (app, None, CoverageReason::Unreadable),
        };
        let count = self.gaps.entry(key).or_insert(0);
        *count = count.saturating_add(1);
    }

    /// The place of one file that is there for `app`, as a record names it.
    /// One that cannot be told is counted.
    fn location(&mut self, app: usize, place: &str) -> Option<RelPath> {
        let location = outside::place(place);
        if location.is_none() {
            self.gap(app, place, CoverageReason::Unreadable);
        }
        location
    }

    /// Makes the records of what was found and not read of each app.
    fn tell(&mut self) {
        for ((app, key, region, location, example, state), count) in &self.edges {
            let Some(app) = self.apps.get(*app) else { continue };
            let asked = Asked {
                collector: Collector::MacosInstalledItems,
                matcher: MatcherKind::InstalledItem,
                key,
                count: *count,
                purpose: example.as_deref(),
                location,
                region: *region,
                max_sdk: None,
                state: *state,
            };
            self.records.extend(asked.edge(&app.subject));
        }
        for ((app, location, reason), count) in &self.gaps {
            let Some(app) = self.apps.get(*app) else { continue };
            let status = if *reason == CoverageReason::ParseError {
                CoverageStatus::Unrecognized
            } else {
                CoverageStatus::Skipped
            };
            self.records.push(outside::gap(
                Collector::MacosInstalledItems,
                &app.subject,
                status,
                *reason,
                location.clone(),
                *count,
            ));
        }
    }

    /// The folders below `base` that hold a browser's Native Messaging
    /// folder: every folder of `Library/Application Support` and every folder
    /// one level below those, which is where the Chromium family and
    /// Firefox keep theirs, and the two shared ones that are elsewhere.
    ///
    /// The folders of `Library/Application Support` that could not be
    /// looked into are one note with their number, which names none of
    /// them: macOS keeps a few of them from every program, and they are
    /// other programs' folders.
    fn browser_folders(&mut self, base: Base<'_>) -> Vec<BrowserFolder> {
        let mut found = Vec::new();
        let support = outside::APPLICATION_SUPPORT;
        if let Some(folder) = self.folder(base, support) {
            let (names, mut linked) = self.listed(base, &folder, support, true, MAX_FOLDERS);
            let mut candidates = Vec::new();
            for name in names {
                let first = folder.join(&name);
                let (below, links) = self.listed(base, &first, support, true, MAX_FOLDERS);
                candidates
                    .extend(below.iter().map(|sub| (first.join(sub), format!("{name}/{sub}"))));
                linked.extend(links.iter().map(|sub| format!("{name}/{sub}")));
                candidates.push((first, name));
            }
            // Programs keep links of their own here. Only one in the place of
            // a browser's folder hides manifests.
            for name in linked {
                if name == MOZILLA || browser::leads_to_known_folder(&name) {
                    self.unlisted(base, CoverageReason::Link, support, &folder.join(&name));
                }
            }
            for (candidate, name) in candidates {
                let manifests = candidate.join(NATIVE_MESSAGING);
                match outside::real_dir(&manifests) {
                    Ok(true) => {
                        let known = name == MOZILLA || browser::is_known_folder(&name);
                        let shown = if known { name.as_str() } else { FOLDER };
                        found.push(BrowserFolder {
                            path: candidate,
                            place: format!("{support}/{shown}"),
                            noted: support,
                            known,
                        });
                    }
                    Ok(false) if outside::is_link(&manifests) => {
                        self.unlisted(base, CoverageReason::Link, support, &candidate);
                    }
                    Ok(false) => {}
                    Err(reason) => self.unlisted(base, reason, support, &candidate),
                }
            }
        }
        if base.region == Region::SystemFolder {
            for place in SHARED_BROWSER_FOLDERS {
                if let Some(folder) = self.folder(base, place)
                    && self.folder(base, &format!("{place}/{NATIVE_MESSAGING}")).is_some()
                {
                    found.push(BrowserFolder {
                        path: folder,
                        place: place.to_owned(),
                        noted: place,
                        known: true,
                    });
                }
            }
        }
        found.sort();
        found
    }

    /// The folder at `place` below `base`, if it is there. One the system
    /// would not tell of, or that is a link, is noted.
    fn folder(&mut self, base: Base<'_>, place: &str) -> Option<PathBuf> {
        match outside::real_folder(base.path, place) {
            Ok(folder) => folder,
            Err(reason) => {
                self.unlisted(base, reason, place, &base.path.join(place));
                None
            }
        }
    }

    /// The names of the folders (`folders`) or the files of `folder`, at
    /// most `limit` of them, and the names of the links in it. A folder that
    /// could not be listed, or not to its end, is noted at `place`.
    fn listed(
        &mut self,
        base: Base<'_>,
        folder: &Path,
        place: &str,
        folders: bool,
        limit: usize,
    ) -> (Vec<String>, Vec<String>) {
        match outside::list(folder, folders, limit) {
            Listing::Names(names, over, links) => {
                if over > 0 {
                    self.unlisted(base, CoverageReason::OverBudget, place, folder);
                }
                (names, links)
            }
            Listing::Refused(reason) => {
                self.unlisted(base, reason, place, folder);
                (Vec::new(), Vec::new())
            }
            Listing::Absent => (Vec::new(), Vec::new()),
        }
    }

    /// Notes that `folder`, which is outside the apps, was not read, or not
    /// to its end, for the whole scan: the folder at `place` itself, or one
    /// inside it.
    fn unlisted(&mut self, base: Base<'_>, reason: CoverageReason, place: &str, folder: &Path) {
        let inside = folder != base.path.join(place);
        self.unlisted
            .entry((base.region, place.to_owned(), inside, reason))
            .or_default()
            .insert(folder.to_path_buf());
    }

    /// The apps a file that could not be read is named after: those whose
    /// id its name starts with. Nothing else ties an unread file to an app.
    fn unread(&mut self, name: &str, reason: CoverageReason, place: &str) {
        let named: Vec<usize> = (0..self.apps.len())
            .filter(|&index| {
                self.apps.get(index).is_some_and(|app| {
                    name.strip_prefix(app.subject.id.as_str())
                        .is_some_and(|rest| rest.starts_with('.'))
                })
            })
            .collect();
        for index in named {
            self.gap(index, place, reason);
        }
    }

    /// The names of the files of `folder`, at `place`, that end in `ending`.
    /// A link is not followed, and is noted for the apps it is named after.
    fn files(
        &mut self,
        base: Base<'_>,
        folder: &Path,
        noted: &str,
        place: &str,
        ending: &str,
    ) -> Vec<String> {
        let (mut names, links) = self.listed(base, folder, noted, false, MAX_FILES);
        names.retain(|name| name.ends_with(ending));
        for name in links.iter().filter(|name| name.ends_with(ending)) {
            self.unread(name, CoverageReason::Link, &format!("{place}/{name}"));
        }
        names
    }

    /// The job files of one folder.
    fn jobs(&mut self, base: Base<'_>, place: &str, key: &'static str) {
        let Some(folder) = self.folder(base, place) else { return };
        for name in self.files(base, &folder, place, place, ".plist") {
            let place = format!("{place}/{name}");
            let job = match outside::read_small(&folder.join(&name), launchd::MAX_BYTES) {
                Small::Bytes(bytes) => match launchd::parse(&bytes) {
                    Ok(job) => job,
                    Err(_) => {
                        self.unread(&name, CoverageReason::ParseError, &place);
                        continue;
                    }
                },
                Small::OverBudget => {
                    self.unread(&name, CoverageReason::OverBudget, &place);
                    continue;
                }
                Small::Unreadable => {
                    self.unread(&name, CoverageReason::Unreadable, &place);
                    continue;
                }
            };
            for index in 0..self.apps.len() {
                let Some(app) = self.apps.get(index) else { continue };
                let program = job.program.as_deref().and_then(|path| inside(path, &app.root));
                // The app's own property list names the tool, or only the
                // job names the app.
                let helper = job
                    .label
                    .as_deref()
                    .filter(|label| app.helpers.iter().any(|helper| helper == label));
                let named =
                    job.label.as_deref().filter(|_| job.associated.contains(&app.subject.id));
                // The program inside the bundle is the stronger tie, and the
                // one a reader can check.
                let Some(example) = program.as_deref().or(helper).or(named) else { continue };
                let state = (program.is_none() && helper.is_none()).then_some(ItemState::NamesApp);
                let example = text::clean(example, text::MAX_EXAMPLE_BYTES);
                let Some(location) = self.location(index, &place) else { continue };
                self.edge(index, key, base.region, &location, Some(&example), state);
            }
        }
    }

    /// The helper tools installed for every user, by the labels the apps'
    /// own property lists name.
    fn helper_tools(&mut self, root: Base<'_>) {
        let place = "Library/PrivilegedHelperTools";
        let Some(folder) = self.folder(root, place) else { return };
        let (names, links) = self.listed(root, &folder, place, false, MAX_FILES);
        for index in 0..self.apps.len() {
            let Some(app) = self.apps.get(index) else { continue };
            for name in names.iter().filter(|name| app.helpers.contains(name)) {
                let place = format!("{place}/{name}");
                let Some(location) = self.location(index, &place) else { continue };
                let key = access::item::PRIVILEGED_HELPER_TOOLS;
                self.edge(index, key, root.region, &location, None, None);
            }
            for name in links.iter().filter(|name| app.helpers.contains(name)) {
                self.gap(index, &format!("{place}/{name}"), CoverageReason::Link);
            }
        }
    }

    /// The Native Messaging manifests in the folder of one browser.
    fn manifests(&mut self, base: Base<'_>, found: &BrowserFolder) {
        let browser = found.path.as_path();
        let folder = browser.join(NATIVE_MESSAGING);
        let place = format!("{}/{NATIVE_MESSAGING}", found.place);
        for name in self.files(base, &folder, found.noted, &place, ".json") {
            let place = format!("{place}/{name}");
            let limit = native_messaging::MAX_BYTES;
            let host = match outside::read_small(&folder.join(&name), limit) {
                Small::Bytes(bytes) => match native_messaging::parse(&bytes) {
                    Ok(host) => host,
                    Err(_) => {
                        self.unread(&name, CoverageReason::ParseError, &place);
                        continue;
                    }
                },
                Small::OverBudget => {
                    self.unread(&name, CoverageReason::OverBudget, &place);
                    continue;
                }
                Small::Unreadable => {
                    self.unread(&name, CoverageReason::Unreadable, &place);
                    continue;
                }
            };
            let Some(program) = host.path.as_deref() else { continue };
            for index in 0..self.apps.len() {
                let Some(app) = self.apps.get(index) else { continue };
                if inside(program, &app.root).is_none() {
                    continue;
                }
                let Some(location) = self.location(index, &place) else { continue };
                let key = access::item::NATIVE_MESSAGING_HOSTS;
                // What is there of the other side is only said of the
                // user's own folders: a shared one serves every account.
                let own = base.region == Region::HomeFolder;
                let used = own.then(|| is_used(browser, host.firefox));
                if host.extensions.is_empty() {
                    let state = (used == Some(false)).then_some(ItemState::BrowserUnused);
                    self.edge(index, key, base.region, &location, None, state);
                }
                for id in &host.extensions {
                    let state = match used {
                        None => None,
                        Some(false) => Some(ItemState::BrowserUnused),
                        Some(true) => match holds_extension(browser, id, host.firefox) {
                            Ok(true) => Some(ItemState::ExtensionInstalled),
                            Ok(false) => Some(ItemState::ExtensionAbsent),
                            // Whether it is there is not known, and not said.
                            Err(unread) => {
                                // A folder that is not named is one more
                                // of those inside the place.
                                let profiles = if found.known {
                                    profiles_place(&found.place, host.firefox)
                                } else {
                                    found.noted.to_owned()
                                };
                                for (reason, folder) in unread {
                                    self.unlisted(base, reason, &profiles, &folder);
                                }
                                None
                            }
                        },
                    };
                    self.edge(index, key, base.region, &location, Some(id), state);
                }
            }
        }
    }
}

/// Whether the browser whose folder is `browser` has any data on this
/// account: its folder holds something besides the manifests' own folder.
/// Firefox keeps its profiles in a folder of their own beside `Mozilla`.
fn is_used(browser: &Path, firefox: bool) -> bool {
    if firefox && browser.file_name().is_some_and(|name| name == MOZILLA) {
        return browser.parent().is_some_and(|support| {
            !matches!(outside::real_folder(support, FIREFOX_PROFILES), Ok(None))
        });
    }
    match std::fs::read_dir(browser) {
        Ok(entries) => entries.flatten().any(|entry| {
            let name = entry.file_name();
            name != NATIVE_MESSAGING && name != ".DS_Store"
        }),
        // It holds the manifest, so it is there: what else it holds is for
        // the look at its profiles to say.
        Err(_) => true,
    }
}

/// The place of the folder a browser keeps its profiles in, given the place
/// of the folder its manifests are in.
fn profiles_place(browser_place: &str, firefox: bool) -> String {
    match browser_place.rsplit_once('/') {
        Some((support, _)) if firefox => format!("{support}/{FIREFOX_PROFILES}"),
        _ => browser_place.to_owned(),
    }
}

/// Whether a profile of the browser holds the extension `id`: a folder of
/// that name in the `Extensions` folder of a profile of the Chromium
/// family, or an archive or folder of that name in the `extensions` folder
/// of a Firefox profile. Only whether the name exists is looked at.
///
/// # Errors
///
/// Every folder that could not be looked into, each with why, when the
/// extension was not found in those that were: the one the profiles are
/// in, if it could not be listed or not to its end, and each such profile.
/// A link in the place of a profile or of the extension is never followed.
fn holds_extension(
    browser: &Path,
    id: &str,
    firefox: bool,
) -> Result<bool, Vec<(CoverageReason, PathBuf)>> {
    if !outside::is_component(id) {
        return Ok(false);
    }
    let profiles = match (firefox, browser.parent()) {
        (true, Some(support)) => outside::real_folder(support, FIREFOX_PROFILES)
            .map_err(|reason| vec![(reason, support.join(FIREFOX_PROFILES))])?,
        (true, None) => None,
        (false, _) => Some(browser.to_path_buf()),
    };
    let Some(profiles) = profiles else { return Ok(false) };
    let (names, over, links) = match outside::list(&profiles, true, MAX_PROFILES) {
        Listing::Names(names, over, links) => (names, over, links),
        Listing::Refused(reason) => return Err(vec![(reason, profiles)]),
        Listing::Absent => return Ok(false),
    };
    let mut unread = Vec::new();
    if over > 0 {
        unread.push((CoverageReason::OverBudget, profiles.clone()));
    }
    // A running Chromium browser keeps links beside its profiles, such as
    // its lock.
    let profile_links =
        links.iter().filter(|name| firefox || *name == "Default" || name.contains("Profile"));
    unread.extend(profile_links.map(|name| (CoverageReason::Link, profiles.join(name))));
    for profile in names {
        let profile = profiles.join(profile);
        let extensions = profile.join(if firefox { "extensions" } else { EXTENSIONS });
        let (folder, archive) = (extensions.join(id), extensions.join(format!("{id}.xpi")));
        let held = if firefox {
            outside::real_file(&archive).and_then(|file| Ok(file || outside::real_dir(&folder)?))
        } else {
            outside::real_dir(&folder)
        };
        match held {
            Ok(true) => return Ok(true),
            Ok(false) if outside::is_link(&folder) || (firefox && outside::is_link(&archive)) => {
                unread.push((CoverageReason::Link, profile));
            }
            Ok(false) => {}
            Err(reason) => unread.push((reason, profile)),
        }
    }
    if unread.is_empty() { Ok(false) } else { Err(unread) }
}
