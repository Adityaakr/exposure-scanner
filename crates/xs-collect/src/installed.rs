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
use std::path::{Path, PathBuf};

use xs_formats::{launchd, native_messaging};
use xs_model::record::{Collector, CoverageReason, CoverageStatus, ItemState, Record, Region};
use xs_model::{MatcherKind, access, text};

use crate::access::Asked;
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
    let mut out = Out { apps, records: Vec::new(), unlisted: BTreeMap::new() };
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
        for (folder, place, noted) in out.browser_folders(base) {
            out.manifests(base, &folder, &place, noted);
        }
    }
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

struct Out<'a> {
    apps: &'a [App],
    records: Vec<Record>,
    /// The folders outside the apps that could not be looked into, by where
    /// they are, whether they are inside that place or are the folder there
    /// itself, and why. That is so for the scan, not for one app: each is
    /// one record, which counts the folders inside a place.
    unlisted: BTreeMap<(Region, String, bool, CoverageReason), BTreeSet<PathBuf>>,
}

/// The path of `program` inside the bundle at `root`, if it is in it.
fn inside(program: &str, root: &Path) -> Option<String> {
    let rest = Path::new(program).strip_prefix(root).ok()?;
    let rest = rest.to_str()?;
    (!rest.is_empty()).then(|| rest.to_owned())
}

impl Out<'_> {
    fn edge(
        &mut self,
        app: &App,
        key: &str,
        region: Region,
        place: &str,
        example: Option<&str>,
        state: Option<ItemState>,
    ) {
        let Some(location) = outside::place(place) else { return };
        let asked = Asked {
            collector: Collector::MacosInstalledItems,
            matcher: MatcherKind::InstalledItem,
            key,
            count: 1,
            purpose: example,
            location: &location,
            region,
            max_sdk: None,
            state,
        };
        self.records.extend(asked.edge(&app.subject));
    }

    /// The folders below `base` that may hold a browser's Native Messaging
    /// folder, each with its place and the place a refusal in it is noted
    /// at: every folder of `Library/Application Support` and every folder
    /// one level below those, which is where the Chromium family and
    /// Firefox keep theirs, and the two shared ones that are elsewhere.
    ///
    /// The folders of `Library/Application Support` that could not be
    /// looked into are one note with their number, which names none of
    /// them: macOS keeps a few of them from every program, and they are
    /// other programs' folders.
    fn browser_folders(&mut self, base: Base<'_>) -> Vec<(PathBuf, String, &'static str)> {
        let mut found = Vec::new();
        let support = outside::APPLICATION_SUPPORT;
        if let Some(folder) = self.folder(base, support) {
            let names = self.listed(base, &folder, support, true, MAX_FOLDERS);
            let mut candidates = Vec::new();
            for name in names {
                let first = folder.join(&name);
                let below = self.listed(base, &first, support, true, MAX_FOLDERS);
                candidates.extend(
                    below.iter().map(|sub| (first.join(sub), format!("{support}/{name}/{sub}"))),
                );
                candidates.push((first, format!("{support}/{name}")));
            }
            for (candidate, place) in candidates {
                match outside::real_dir(&candidate.join(NATIVE_MESSAGING)) {
                    Ok(true) => found.push((candidate, place, support)),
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
                    found.push((folder, place.to_owned(), place));
                }
            }
        }
        found.sort();
        found
    }

    /// The folder at `place` below `base`, if it is there. One the system
    /// would not tell of is noted.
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
    /// most `limit` of them. A folder that could not be listed, or not to
    /// its end, is noted at `place`.
    fn listed(
        &mut self,
        base: Base<'_>,
        folder: &Path,
        place: &str,
        folders: bool,
        limit: usize,
    ) -> Vec<String> {
        match outside::list(folder, folders, limit) {
            Listing::Names(names, over) => {
                if over > 0 {
                    self.unlisted(base, CoverageReason::OverBudget, place, folder);
                }
                names
            }
            Listing::Refused(reason) => {
                self.unlisted(base, reason, place, folder);
                Vec::new()
            }
            Listing::Absent => Vec::new(),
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

    fn gap(&mut self, app: &App, reason: CoverageReason, place: &str) {
        let status = if reason == CoverageReason::ParseError {
            CoverageStatus::Unrecognized
        } else {
            CoverageStatus::Skipped
        };
        self.records.push(outside::gap(
            Collector::MacosInstalledItems,
            &app.subject,
            status,
            reason,
            outside::place(place),
            1,
        ));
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
            if let Some(app) = self.apps.get(index) {
                self.gap(app, reason, place);
            }
        }
    }

    /// The job files of one folder.
    fn jobs(&mut self, base: Base<'_>, place: &str, key: &str) {
        let Some(folder) = self.folder(base, place) else { return };
        let mut names = self.listed(base, &folder, place, false, MAX_FILES);
        names.retain(|name| name.ends_with(".plist"));
        for name in names {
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
                let label = job.label.as_deref().filter(|label| {
                    job.associated.contains(&app.subject.id)
                        || app.helpers.iter().any(|helper| helper == label)
                });
                // The program inside the bundle is the stronger tie, and the
                // one a reader can check.
                let Some(example) = program.as_deref().or(label) else { continue };
                let example = text::clean(example, text::MAX_EXAMPLE_BYTES);
                self.edge(app, key, base.region, &place, Some(&example), None);
            }
        }
    }

    /// The helper tools installed for every user, by the labels the apps'
    /// own property lists name.
    fn helper_tools(&mut self, root: Base<'_>) {
        let place = "Library/PrivilegedHelperTools";
        let Some(folder) = self.folder(root, place) else { return };
        for name in self.listed(root, &folder, place, false, MAX_FILES) {
            for index in 0..self.apps.len() {
                let Some(app) = self.apps.get(index) else { continue };
                if app.helpers.contains(&name) {
                    let place = format!("{place}/{name}");
                    let key = access::item::PRIVILEGED_HELPER_TOOLS;
                    self.edge(app, key, root.region, &place, None, None);
                }
            }
        }
    }

    /// The Native Messaging manifests in the folder of one browser.
    fn manifests(&mut self, base: Base<'_>, browser: &Path, browser_place: &str, noted: &str) {
        let folder = browser.join(NATIVE_MESSAGING);
        let place = format!("{browser_place}/{NATIVE_MESSAGING}");
        let mut names = self.listed(base, &folder, noted, false, MAX_FILES);
        names.retain(|name| name.ends_with(".json"));
        for name in names {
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
                let key = access::item::NATIVE_MESSAGING_HOSTS;
                // What is there of the other side is only said of the
                // user's own folders: a shared one serves every account.
                let own = base.region == Region::HomeFolder;
                let used = own.then(|| is_used(browser, host.firefox));
                if host.extensions.is_empty() {
                    let state = (used == Some(false)).then_some(ItemState::BrowserUnused);
                    self.edge(app, key, base.region, &place, None, state);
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
                                let profiles = profiles_place(browser_place, host.firefox);
                                for (reason, folder) in unread {
                                    self.unlisted(base, reason, &profiles, &folder);
                                }
                                None
                            }
                        },
                    };
                    self.edge(app, key, base.region, &place, Some(id), state);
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
    let (names, over) = match outside::list(&profiles, true, MAX_PROFILES) {
        Listing::Names(names, over) => (names, over),
        Listing::Refused(reason) => return Err(vec![(reason, profiles)]),
        Listing::Absent => return Ok(false),
    };
    let mut unread = Vec::new();
    if over > 0 {
        unread.push((CoverageReason::OverBudget, profiles.clone()));
    }
    for profile in names {
        let profile = profiles.join(profile);
        let held = if firefox {
            let extensions = profile.join("extensions");
            outside::real_file(&extensions.join(format!("{id}.xpi")))
                .and_then(|file| Ok(file || outside::real_dir(&extensions.join(id))?))
        } else {
            outside::real_dir(&profile.join(EXTENSIONS).join(id))
        };
        match held {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(reason) => unread.push((reason, profile)),
        }
    }
    if unread.is_empty() { Ok(false) } else { Err(unread) }
}
