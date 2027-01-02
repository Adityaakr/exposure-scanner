//! What a scan reads outside the artifacts: two parts, each a collector of
//! its own, and what they share.
//!
//! * [`webcache`](crate::webcache): the HTTP cache a macOS app keeps in the
//!   user's home folder, read only when the scan is asked to.
//! * [`installed`](crate::installed): what an app set up in the user's home
//!   folder and in the computer's shared folders so that one of its programs
//!   is started without the app being opened.
//!
//! Both read files that are not part of any artifact, so neither enters the
//! results cache and neither changes the digest of an app: the same build
//! has the same identity whatever is in the home folder of whoever scans
//! it. Both are as careful as the rest: nothing is changed, a symbolic link
//! is never followed, every read has a byte budget, and a record names a
//! place from the home folder on, never the home folder itself.

use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use xs_formats::{info_plist, launchd};
use xs_model::record::{
    Collector, CoverageReason, CoverageRecord, CoverageStatus, FOLDERS_HOME, FOLDERS_INSIDE,
    FOLDERS_SYSTEM, Platform, Record, Region, Subject, SubjectKind, V1,
};
use xs_model::{RelPath, SubjectDigest, text};

/// Where a scan reads what is outside the artifacts.
#[derive(Debug, Clone, Copy)]
pub struct Device<'a> {
    /// The home folder of the user who runs the scan, if there is one.
    pub home: Option<&'a Path>,
    /// The root of the disk, which holds the folders every user shares:
    /// `/` on a real machine.
    pub root: &'a Path,
}

/// The folder applications keep their data in, from the home folder on.
pub(crate) const APPLICATION_SUPPORT: &str = "Library/Application Support";

/// A scanned macOS app, as far as these collectors need it.
#[derive(Debug, Clone)]
pub(crate) struct App {
    /// The app the records are about.
    pub(crate) subject: Subject,
    /// Where its bundle is on disk. Used to tell whether a program a job
    /// file names is inside it, and never recorded.
    pub(crate) root: PathBuf,
    /// The names the app may keep its data under: the ones it declares
    /// itself, which are its id and what its property list calls it. Not
    /// the name of its executable or of its bundle folder: neither is what
    /// an app names its data folder after, and an app whose executable is
    /// called like another app would be given that app's data.
    pub(crate) names: Vec<String>,
    /// The labels of the helper tools its property list says it may install.
    pub(crate) helpers: Vec<String>,
    /// The web domains its signature names as the app's.
    pub(crate) domains: Vec<String>,
}

impl App {
    /// What these collectors need of the bundle at `root`, whose records
    /// are about `subject`. The property list is read again for it: a few
    /// kilobytes, and a stored result does not hold these names. It holds
    /// the `domains`.
    pub(crate) fn load(root: &Path, subject: Subject, domains: Vec<String>) -> Self {
        let mut names: Vec<String> = vec![subject.id.clone()];
        let mut helpers = Vec::new();
        let contents = root.join("Contents");
        if real_dir(&contents) == Ok(true)
            && let Small::Bytes(bytes) =
                read_small(&contents.join("Info.plist"), info_plist::MAX_BYTES)
        {
            if let Ok(info) = info_plist::parse(&bytes) {
                names.extend(info.name);
                names.extend(info.display_name);
            }
            helpers = launchd::helpers(&bytes).labels;
        }
        names.retain(|name| is_component(name));
        names.sort_unstable();
        names.dedup();
        Self { subject, root: root.to_path_buf(), names, helpers, domains }
    }
}

/// Whether `name` can be one component of a path: not empty, no separator,
/// and neither `.` nor `..`.
pub(crate) fn is_component(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0'])
}

/// What is at `path` itself, a link not followed. `None` when nothing is.
///
/// # Errors
///
/// Why the system would not say: what is there may well be there, so it is
/// not passed off as absent.
fn stat(path: &Path) -> Result<Option<fs::Metadata>, CoverageReason> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error)
            if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) =>
        {
            Ok(None)
        }
        Err(error) => Err(refusal(&error)),
    }
}

/// Whether `path` is a folder itself, and not a link to one.
///
/// # Errors
///
/// Why the system would not say.
pub(crate) fn real_dir(path: &Path) -> Result<bool, CoverageReason> {
    Ok(stat(path)?.is_some_and(|metadata| metadata.is_dir()))
}

/// Whether `path` is a link, whatever it leads to. One the system would not
/// tell of is none: what asks for the folder there says why.
pub(crate) fn is_link(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_symlink())
}

/// Whether `path` is a regular file itself, and not a link to one.
///
/// # Errors
///
/// Why the system would not say.
pub(crate) fn real_file(path: &Path) -> Result<bool, CoverageReason> {
    Ok(stat(path)?.is_some_and(|metadata| metadata.is_file()))
}

/// The folder at `components` below `base`, if every step on the way is a
/// real folder: a symbolic link is never followed, so nothing in a home
/// folder can point the scan somewhere else. `None` when a step is not
/// there or is no folder.
///
/// # Errors
///
/// Why the system would not say what a step is, or that a step is a link.
pub(crate) fn real_folder(
    base: &Path,
    components: &str,
) -> Result<Option<PathBuf>, CoverageReason> {
    let mut path = base.to_path_buf();
    for component in components.split('/') {
        path.push(component);
        match stat(&path)? {
            Some(metadata) if metadata.is_symlink() => return Err(CoverageReason::Link),
            Some(metadata) if metadata.is_dir() => {}
            _ => return Ok(None),
        }
    }
    Ok(Some(path))
}

/// What listing a folder gave.
pub(crate) enum Listing {
    /// The names of its entries of the wanted type, in byte order, how many
    /// more there were than the budget, and the names of the links in it.
    Names(Vec<String>, u64, Vec<String>),
    /// Nothing is there.
    Absent,
    /// The system refused.
    Refused(CoverageReason),
}

/// The names of the entries of `folder` that are real folders (`folders`)
/// or real files, at most `limit` of them. The type is the entry's own: a
/// link is neither. A name that is not text is passed over: no record could
/// carry it.
pub(crate) fn list(folder: &Path, folders: bool, limit: usize) -> Listing {
    let listing = match fs::read_dir(folder) {
        Ok(listing) => listing,
        Err(error)
            if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) =>
        {
            return Listing::Absent;
        }
        Err(error) => return Listing::Refused(refusal(&error)),
    };
    let mut names = Vec::new();
    let mut links = Vec::new();
    for entry in listing {
        let Ok(entry) = entry else { return Listing::Refused(CoverageReason::Unreadable) };
        let kind = entry.file_type();
        if kind.as_ref().is_ok_and(std::fs::FileType::is_symlink) {
            links.push(entry.file_name().to_string_lossy().into_owned());
        }
        let wanted = kind.is_ok_and(|kind| if folders { kind.is_dir() } else { kind.is_file() });
        if wanted && let Ok(name) = entry.file_name().into_string() {
            names.push(name);
        }
    }
    // The order a file system lists in is its own; the cut must not be.
    names.sort_unstable();
    links.sort_unstable();
    let over = names.len().saturating_sub(limit) as u64;
    names.truncate(limit);
    Listing::Names(names, over, links)
}

/// Why a folder or a file could not be read, as a coverage reason.
pub(crate) fn refusal(error: &io::Error) -> CoverageReason {
    if error.kind() == io::ErrorKind::PermissionDenied {
        CoverageReason::NoPrivilege
    } else {
        CoverageReason::Unreadable
    }
}

/// What reading one small file gave.
pub(crate) enum Small {
    Bytes(Vec<u8>),
    /// Larger than the budget.
    OverBudget,
    /// Not there, not a regular file, or the system refused.
    Unreadable,
}

/// Reads the regular file at `path`, at most `limit` bytes of it. A link is
/// not followed.
pub(crate) fn read_small(path: &Path, limit: usize) -> Small {
    let Ok(metadata) = fs::symlink_metadata(path) else { return Small::Unreadable };
    if !metadata.is_file() {
        return Small::Unreadable;
    }
    let limit = limit as u64;
    if metadata.len() > limit {
        return Small::OverBudget;
    }
    let mut bytes = Vec::new();
    // One byte past the limit, so a file that grew since the stat is noticed.
    match File::open(path)
        .and_then(|file| file.take(limit.saturating_add(1)).read_to_end(&mut bytes))
    {
        Ok(_) if bytes.len() as u64 > limit => Small::OverBudget,
        Ok(_) => Small::Bytes(bytes),
        Err(_) => Small::Unreadable,
    }
}

/// A place outside the artifact as a record names it: from the home folder
/// or the root of the disk on. `None` for a name no record can carry.
pub(crate) fn place(path: &str) -> Option<RelPath> {
    RelPath::new(path).ok().filter(|path| text::is_clean(path.as_str(), text::MAX_TOKEN_BYTES * 4))
}

/// What a record about the folders outside the apps is about: those of the
/// user's home folder, or those every user of the computer shares.
pub(crate) fn folders(region: Region) -> Subject {
    let id = if region == Region::HomeFolder { FOLDERS_HOME } else { FOLDERS_SYSTEM };
    Subject {
        kind: SubjectKind::Folders,
        platform: Platform::Macos,
        id: id.to_owned(),
        version: None,
        digest: SubjectDigest::Unread,
    }
}

/// The record that says, once for the scan, that a folder outside the apps
/// was not read, or not to its end: the folder at `place` itself, or
/// `inside` it that many folders, which are counted and not named.
pub(crate) fn unlisted(
    collector: Collector,
    region: Region,
    reason: CoverageReason,
    place: &str,
    inside: Option<u64>,
) -> Record {
    let location = match inside {
        Some(_) => self::place(&format!("{place}{FOLDERS_INSIDE}")),
        None => self::place(place),
    };
    gap(collector, &folders(region), CoverageStatus::Skipped, reason, location, inside.unwrap_or(1))
}

/// The record that says `count` things at `location` were not read for
/// `subject`, and why.
pub(crate) fn gap(
    collector: Collector,
    subject: &Subject,
    status: CoverageStatus,
    reason: CoverageReason,
    location: Option<RelPath>,
    count: u64,
) -> Record {
    Record::Coverage(CoverageRecord {
        v: V1,
        collector,
        subject: subject.clone(),
        status,
        reason,
        location,
        bytes: None,
        count: u32::try_from(count).unwrap_or(u32::MAX).max(1),
    })
}
