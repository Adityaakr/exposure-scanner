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

use xs_formats::{FormatError, info_plist, launchd};
use xs_model::record::{
    Collector, CoverageReason, CoverageRecord, CoverageStatus, Record, Subject, V1,
};
use xs_model::{RelPath, text};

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
}

impl App {
    /// What these collectors need of the bundle at `root`, whose records
    /// are about `subject`. The property list is read again for it: a few
    /// kilobytes, and a stored result does not hold these names.
    ///
    /// With it, the note that the helper tools the list names were not all
    /// read, if they were not: the same one the bundle's own collector
    /// records for the list, since the list is part of the bundle.
    pub(crate) fn load(root: &Path, subject: Subject) -> (Self, Option<Record>) {
        let mut names: Vec<String> = vec![subject.id.clone()];
        let mut helpers = Vec::new();
        let mut unread = None;
        let contents = root.join("Contents");
        if is_real_dir(&contents)
            && let Small::Bytes(bytes) =
                read_small(&contents.join("Info.plist"), info_plist::MAX_BYTES)
        {
            let read = launchd::helpers(&bytes);
            helpers = read.labels;
            if let Ok(info) = info_plist::parse(&bytes) {
                names.extend(info.name);
                names.extend(info.display_name);
                unread = read.stopped.map(|error| {
                    let (status, reason) = stopped(error);
                    let location = place("Contents/Info.plist");
                    gap(Collector::MacosBundle, &subject, status, reason, location, 1)
                });
            }
        }
        names.retain(|name| is_component(name));
        names.sort_unstable();
        names.dedup();
        (Self { subject, root: root.to_path_buf(), names, helpers }, unread)
    }
}

/// How a coverage record says that a parser stopped at `error`.
pub(crate) fn stopped(error: FormatError) -> (CoverageStatus, CoverageReason) {
    match error {
        FormatError::OverBudget(_) => (CoverageStatus::Skipped, CoverageReason::OverBudget),
        FormatError::Malformed => (CoverageStatus::Unrecognized, CoverageReason::ParseError),
    }
}

/// Whether `name` can be one component of a path: not empty, no separator,
/// and neither `.` nor `..`.
pub(crate) fn is_component(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0'])
}

/// Whether `path` is a folder itself, and not a link to one.
pub(crate) fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

/// Whether `path` is a regular file itself, and not a link to one.
pub(crate) fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
}

/// The folder at `components` below `base`, if every step on the way is a
/// real folder: a symbolic link is never followed, so nothing in a home
/// folder can point the scan somewhere else.
pub(crate) fn real_folder(base: &Path, components: &str) -> Option<PathBuf> {
    let mut path = base.to_path_buf();
    for component in components.split('/') {
        path.push(component);
        if !is_real_dir(&path) {
            return None;
        }
    }
    Some(path)
}

/// What listing a folder gave.
pub(crate) enum Listing {
    /// The names of its entries of the wanted type, in byte order, and how
    /// many more there were than the budget.
    Names(Vec<String>, u64),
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
    for entry in listing {
        let Ok(entry) = entry else { return Listing::Refused(CoverageReason::Unreadable) };
        let wanted = entry
            .file_type()
            .is_ok_and(|kind| if folders { kind.is_dir() } else { kind.is_file() });
        if wanted && let Ok(name) = entry.file_name().into_string() {
            names.push(name);
        }
    }
    // The order a file system lists in is its own; the cut must not be.
    names.sort_unstable();
    let over = names.len().saturating_sub(limit) as u64;
    names.truncate(limit);
    Listing::Names(names, over)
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
