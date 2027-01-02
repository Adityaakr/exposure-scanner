//! The Android package collector: APKs, and the app bundles (`.aab`) that
//! developers upload to Google Play.
//!
//! An APK is a zip archive. Four tables inside it say which SDKs the app
//! ships, and each is an independent witness that survives a different
//! obstacle (design report, section 5.1):
//!
//! | Witness | Table | Still there when |
//! |---|---|---|
//! | `manifest_component` | component and `meta-data` names in `AndroidManifest.xml` | the code is fully obfuscated: the build keeps every class the manifest names |
//! | `android_class_prefix` | classes defined in the `class_defs` table of each `classes*.dex` | entry classes keep their names |
//! | `dex_string` | the `string_ids` table of each `classes*.dex` | the code is fully obfuscated: string constants are not renamed |
//! | `apk_file` | the names of the archive's entries | the code is fully obfuscated: files an SDK ships are not renamed |
//!
//! # App bundles
//!
//! An app bundle is a zip archive too, with one folder per module: `base/`,
//! and a folder for each feature or asset module. What an APK keeps at its
//! root a bundle keeps in the module folder, and its manifest and resource
//! table are protocol buffers ([`android_proto`]) rather than binary XML:
//!
//! | APK | App bundle |
//! |---|---|
//! | `AndroidManifest.xml` | `base/manifest/AndroidManifest.xml` |
//! | `resources.arsc` | `base/resources.pb` |
//! | `classes.dex`, `classes2.dex`, ... | `<module>/dex/classes.dex`, ... |
//! | `lib/...`, `assets/...`, `res/...` | `<module>/lib/...`, `<module>/assets/...`, `<module>/res/...` |
//! | any other file, such as `billing.properties` | `<module>/root/billing.properties` |
//!
//! Which of the two a package is comes from its directory, never from the
//! name of its file: a package with `AndroidManifest.xml` at its root is an
//! APK, and one with `base/manifest/AndroidManifest.xml` and none at its
//! root is a bundle. The four witnesses are the same. An `apk_file` token is
//! matched against the name the entry would have in an APK, and its record
//! names the entry of the bundle. The DEX files of every module are read,
//! the manifest of the base module only: that of another module is counted
//! in a coverage record.
//!
//! # One pass, and evidence only from the bytes that were hashed
//!
//! A package's identity is the SHA-256 of its file, so the file is read
//! once from start to end for the hash (design report, section 6.2). A zip
//! archive keeps its table of contents at the end, though, and the entries
//! worth reading are somewhere in the middle. So:
//!
//! 1. The last bytes are read first: the end record, then the central
//!    directory it points at. The directory names the entries to read (the
//!    manifest and the DEX files) and says where each one starts.
//! 2. The one pass over the file feeds the hash and copies out those
//!    entries as they go by. An entry is inflated and parsed as soon as the
//!    pass has gone over it, and its bytes are let go, so one entry is held
//!    in memory at a time, not the code of the whole app.
//! 3. The same pass compares what step 1 read with the bytes it now sees at
//!    those offsets. If they differ, the file changed while it was being
//!    read: the entries that were read and the hash may be of different
//!    versions, so the package has no identity to report under.
//!
//! Every byte evidence is drawn from is therefore a byte the digest covers:
//! equal digests give equal evidence, which is what lets anyone holding the
//! same file reproduce a `contains` record (project spec, "Evidence
//! format").
//!
//! # A package that cannot be read
//!
//! A package that cannot be opened or read to its end, or that changes while
//! it is read, has no hash, so nothing can be said about what it holds. It
//! does not fail the scan, which may cover many other apps: it becomes one
//! `coverage` record that says the package was skipped as `unreadable`,
//! whichever of the two happened. With no hash, the subject of that record
//! has the digest `unread` and is told from other packages by the name of
//! its file, the one thing known about it.
//!
//! # Budgets
//!
//! Every limit is a count, so a hostile package costs a bounded amount of
//! work and memory and gives the same result on every run: the zip reader's
//! own limits on the directory, [`MAX_ENTRY_BYTES`] for one entry,
//! [`MAX_INFLATED_BYTES`] for all entries read from one package,
//! [`MAX_DEX_FILES`] DEX files, and the limits of the manifest and DEX
//! readers. What a budget cuts off becomes an `over_budget` coverage record.
//! Two entries that share bytes of the archive are not both read, so the
//! entries held at one time cannot add up either; only a manifest or
//! resource table that the resource loader reads past its span is held
//! together with the entry after it. Nothing is extracted to
//! disk and nothing is executed.
//!
//! Those budgets bound one package; what bounds the scan is where entries
//! are read into. Each worker thread reads every entry into buffers it
//! keeps, and an entry too large for those into one of a few buffers the
//! whole scan shares, so memory is bounded by the number of threads, not
//! by the number of packages (see the `buffers` module).
//!
//! # Read the way Android reads
//!
//! What Android reads, the collector reads. The "encrypted" flag of an
//! entry is ignored, as Android ignores it, and the manifest and the
//! resource table are read the way Android's resource loader reads them,
//! which takes any method but DEFLATE for stored; a DEX file is read the
//! way the code loader reads it, which refuses a method it does not know
//! ([`zip::Reader`]). Malware marks its manifest encrypted or stores it
//! under an unknown method so that tools stricter than Android see neither
//! the app nor what it asks for.
//!
//! # What is not read
//!
//! Only the DEX files Android itself loads from a package are read: the
//! root entries `classes.dex`, `classes2.dex` and so on. A `.dex` file
//! anywhere else is counted in a coverage record. Native libraries are
//! matched by name only, and split packages are scanned one file at a
//! time. Of the resources, only the one string the app's display name
//! points at is looked up, in the resource table's default configuration
//! ([`android_resources`]): the name the app declares before any
//! translation.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use xs_formats::dex::{self, Dex};
use xs_formats::zip::{self, Entry};
use xs_formats::{
    Budget, FormatError, ReadError, android_manifest, android_proto, android_resources,
};
use xs_match::{Finding, HitAcc, Matchers};
use xs_model::record::{
    ArtifactRecord, Collector, CoverageReason, CoverageRecord, CoverageStatus, EdgeRecord,
    EdgeType, Facts, ObjectKind, ObjectRef, Platform, Proof, Record, Region, Scope, Subject,
    SubjectKind, V1,
};
use xs_model::{MatcherKind, RelPath, Sha256Digest, Sha256Stream, SubjectDigest, text};

use crate::access::Asked;
use crate::read::WINDOW;

mod buffers;

use buffers::{Buffer, EntryBuffers};

/// Most DEX files read from one package. Android loads `classes.dex`,
/// `classes2.dex` and so on; the largest apps ship around a hundred.
pub const MAX_DEX_FILES: usize = 1000;
/// Largest entry the collector reads, stored or inflated: 256 MiB (design
/// report, section 4.8). A DEX file is rarely over 16 MiB.
pub const MAX_ENTRY_BYTES: u64 = 256 << 20;
/// Most bytes the collector reads out of one package, over all its entries:
/// 1 GiB (design report, section 4.8).
pub const MAX_INFLATED_BYTES: u64 = 1 << 30;

const MANIFEST: &str = "AndroidManifest.xml";
/// The compiled resource table, which holds the app's display name.
const RESOURCES: &str = "resources.arsc";
/// The manifest and the resource table of an app bundle.
const BUNDLE_MANIFEST: &str = "base/manifest/AndroidManifest.xml";
const BUNDLE_RESOURCES: &str = "base/resources.pb";
/// The module of an app bundle that every install gets.
const BASE_MODULE: &str = "base";
/// Folders at the top of an app bundle that are no module: the bundle's
/// signature and the build tool's metadata.
const NOT_MODULES: [&str; 2] = ["META-INF", "BUNDLE-METADATA"];

/// How a package lays out what the collector reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// An APK: everything at the root, the manifest in binary XML.
    Apk,
    /// An app bundle: a folder per module, the manifest a protocol buffer.
    Bundle,
}

impl Layout {
    /// The layout of the archive whose entries are `entries`: a bundle when
    /// the bundle's manifest is there and an APK's is not.
    fn of(entries: &[Entry<'_>]) -> Self {
        let has = |name: &str| entries.iter().any(|entry| entry.name == name.as_bytes());
        if !has(MANIFEST) && has(BUNDLE_MANIFEST) { Self::Bundle } else { Self::Apk }
    }

    /// Where the manifest is.
    const fn manifest(self) -> &'static str {
        match self {
            Self::Apk => MANIFEST,
            Self::Bundle => BUNDLE_MANIFEST,
        }
    }
}

/// What the collector reads an entry of a bundle as, from its name: the
/// module it is in, and the rest of its name.
fn module_of(name: &str) -> Option<(&str, &str)> {
    let (module, rest) = name.split_once('/')?;
    (!NOT_MODULES.contains(&module) && !module.is_empty()).then_some((module, rest))
}

/// The name an entry of a bundle would have in an APK, for the `apk_file`
/// tokens: the name inside its module, without `root/`. `None` for what has
/// no such twin: the bundle's own files, and the manifest, the DEX files and
/// the tables of a module, which an APK holds in other forms.
fn apk_twin(name: &str) -> Option<&str> {
    let (_, rest) = module_of(name)?;
    if let Some(root) = rest.strip_prefix("root/") {
        return Some(root);
    }
    let own = rest.starts_with("manifest/")
        || rest.starts_with("dex/")
        || ["resources.pb", "assets.pb", "native.pb"].contains(&rest);
    (!own).then_some(rest)
}

/// The module and the number of a DEX file that Android loads from a
/// bundle: `<module>/dex/classes.dex` and so on.
fn bundle_dex(name: &str) -> Option<(&str, u32)> {
    let (module, rest) = module_of(name)?;
    Some((module, dex_number(rest.strip_prefix("dex/")?)?))
}
/// The app id of a package whose manifest does not give one. A constant,
/// not the file's name: evidence must depend on the bytes of the artifact
/// and on nothing else. The digest still tells two such packages apart.
const UNIDENTIFIED: &str = "unidentified.apk";
/// Everything in a package is the app's own: one archive, one signature.
/// The DEX files do hold the code of libraries next to the app's, but a
/// DEX file cannot be split into the two.
const SCOPE: Scope = Scope::AppCode;

/// Something the collector could not cover, at a known entry.
struct Gap {
    status: CoverageStatus,
    reason: CoverageReason,
    location: RelPath,
    /// The size of an entry over a byte budget: the larger of its stored
    /// and its inflated size, as the directory declares them.
    bytes: Option<u64>,
}

/// What the collector could not cover in one package.
///
/// A gap keeps its place only if it is about an entry the collector reads,
/// and there are at most [`MAX_DEX_FILES`] of those plus the manifest. All
/// other gaps are counted by status and reason, so a hostile archive of
/// sixty thousand entries cannot turn into sixty thousand records.
#[derive(Default)]
struct Gaps {
    located: Vec<Gap>,
    counted: BTreeMap<(CoverageStatus, CoverageReason), u32>,
    /// Why the resource table was not read. It is a gap only when the
    /// manifest points at the app's name in the table.
    table: Option<Gap>,
}

impl Gaps {
    fn count(&mut self, status: CoverageStatus, reason: CoverageReason) {
        let total = self.counted.entry((status, reason)).or_insert(0);
        *total = total.saturating_add(1);
    }

    fn at(&mut self, location: &RelPath, (status, reason): (CoverageStatus, CoverageReason)) {
        self.located.push(Gap { status, reason, location: location.clone(), bytes: None });
    }

    fn over_budget(&mut self, kind: Kind, location: &RelPath, bytes: u64) {
        self.push(
            kind,
            Gap {
                status: CoverageStatus::Skipped,
                reason: CoverageReason::OverBudget,
                location: location.clone(),
                bytes: Some(bytes),
            },
        );
    }

    /// A gap at an entry of `kind`, kept aside if it is the resource table.
    fn push(&mut self, kind: Kind, gap: Gap) {
        if kind.is_table() {
            self.table = Some(gap);
        } else {
            self.located.push(gap);
        }
    }
}

/// How a reader's refusal is reported: input that was read and not
/// understood is `unrecognized`; input that was not read, or not to its
/// end, is `skipped`.
const fn coverage_of(error: ReadError) -> (CoverageStatus, CoverageReason) {
    match error {
        ReadError::Format(FormatError::Malformed) => {
            (CoverageStatus::Unrecognized, CoverageReason::ParseError)
        }
        ReadError::Format(FormatError::OverBudget(
            Budget::Bytes | Budget::Items | Budget::Depth,
        )) => (CoverageStatus::Skipped, CoverageReason::OverBudget),
        ReadError::Unsupported => (CoverageStatus::Skipped, CoverageReason::UnsupportedFormat),
    }
}

/// What the collector reads an entry as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Manifest,
    Dex,
    Resources,
    /// The manifest of a bundle.
    BundleManifest,
    /// The resource table of a bundle.
    BundleResources,
}

impl Kind {
    /// The most bytes an entry of this kind may hold.
    const fn budget(self) -> u64 {
        match self {
            Self::Manifest | Self::BundleManifest => android_manifest::MAX_BYTES as u64,
            Self::Dex => MAX_ENTRY_BYTES,
            Self::Resources => android_resources::MAX_BYTES as u64,
            Self::BundleResources => android_proto::MAX_BYTES as u64,
        }
    }

    const fn is_table(self) -> bool {
        matches!(self, Self::Resources | Self::BundleResources)
    }

    /// Which of Android's readers reads an entry of this kind: the resource
    /// loader for the manifest and the resource table, the code loader for
    /// a DEX file. A bundle is read the way the APKs made from it are.
    const fn reader(self) -> zip::Reader {
        match self {
            Self::Dex => zip::Reader::Code,
            Self::Manifest | Self::BundleManifest | Self::Resources | Self::BundleResources => {
                zip::Reader::Resources
            }
        }
    }
}

/// The number in the name of a DEX file Android loads from a package: 1 for
/// `classes.dex`, N for `classesN.dex` with N from 2 up, written without
/// leading zeros.
fn dex_number(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("classes")?.strip_suffix(".dex")?;
    if digits.is_empty() {
        return Some(1);
    }
    if digits.starts_with('0') || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|number| *number >= 2)
}

/// What reading one entry gave.
enum Content {
    Manifest(android_manifest::Manifest),
    /// The hits in the class table and the string table of a DEX file.
    Dex(HitAcc),
    /// The resource table, kept whole until the manifest says which of its
    /// strings is the app's name: the table may come before the manifest
    /// in the archive.
    Resources(Table),
    /// What the resource table holds of the app's name, looked up as the
    /// table was read because the manifest had already said which string
    /// that is: the table is then not kept. `Ok(None)` also when the
    /// manifest names the app without the table, or does not name it.
    Name(Result<Option<String>, FormatError>),
}

/// What the app's name needs of the resource table, as far as the manifest
/// has said by the time the table is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
    /// The manifest has not been read yet: the table is kept whole.
    Unknown,
    /// The name is in the manifest as text, or not there at all.
    Nothing,
    /// The manifest points at this string resource.
    String(u32),
}

impl Need {
    /// What the manifest among `captures` says, if it has been read.
    fn of(captures: &[Capture<'_>]) -> Self {
        let manifest = captures
            .iter()
            .find(|capture| matches!(capture.kind, Kind::Manifest | Kind::BundleManifest));
        match manifest.map(|capture| &capture.outcome) {
            Some(None) => Self::Unknown,
            // Without a manifest that parsed, the name is not looked up.
            None | Some(Some(Err(_) | Ok(_))) => match manifest.and_then(Capture::parsed) {
                Some(parsed) if parsed.label.is_none() => {
                    parsed.label_ref.map_or(Self::Nothing, Self::String)
                }
                _ => Self::Nothing,
            },
        }
    }
}

/// The resource table, or what it was found to hold of the app's name.
enum Lookup {
    Table(Table),
    /// Looked up as the table was read, for the string the manifest points
    /// at: the one `records` asks for.
    Found(Result<Option<String>, FormatError>),
}

impl Lookup {
    fn string(&self, id: u32) -> Result<Option<String>, FormatError> {
        match self {
            Self::Table(table) => table.string(id),
            Self::Found(found) => found.clone(),
        }
    }
}

/// A resource table, in the form of an APK or of a bundle.
enum Table {
    Binary(Buffer),
    Proto(Buffer),
}

impl Table {
    /// The string resource `id` names, in the default configuration.
    fn string(&self, id: u32) -> Result<Option<String>, FormatError> {
        match self {
            Self::Binary(table) => android_resources::string(table, id),
            Self::Proto(table) => android_proto::string(table, id),
        }
    }
}

/// One entry the pass copies out of the archive as it goes by.
struct Capture<'a> {
    /// The entry, as the reader of its kind reads it.
    entry: Entry<'a>,
    /// How long the entry's data is in the archive, as the directory says.
    /// The resource loader may read more than that (see `plan`).
    span: u32,
    name: RelPath,
    kind: Kind,
    /// Where the entry is copied to and inflated into, from when the pass
    /// reaches the entry until it has been read. `bytes.stored` holds the
    /// archive from the entry's local header on, as far as it has been read.
    buffers: Option<EntryBuffers>,
    /// How many bytes are wanted. Until the fixed part of the local header
    /// has been read this is the length of that part; the header then says
    /// how long its name and extra field are.
    wanted: usize,
    header_read: bool,
    /// What the entry held, once the pass has gone over all of it.
    outcome: Option<Result<Content, ReadError>>,
}

impl<'a> Capture<'a> {
    fn new(entry: Entry<'a>, span: u32, name: RelPath, kind: Kind) -> Self {
        Self {
            entry,
            span,
            name,
            kind,
            buffers: None,
            wanted: zip::LOCAL_HEADER_BYTES,
            header_read: false,
            outcome: None,
        }
    }

    /// The least this entry takes up in the archive, from its local header
    /// to the end of its data as the directory gives it. The header's extra
    /// field, which only the header itself gives the length of, comes on top.
    fn least_extent(&self) -> std::ops::Range<u64> {
        let start = u64::from(self.entry.offset);
        let length = (zip::LOCAL_HEADER_BYTES as u64)
            .saturating_add(self.entry.name.len() as u64)
            .saturating_add(u64::from(self.span));
        start..start.saturating_add(length)
    }

    /// The buffers this entry needs: room for the most its local header and
    /// data can take, and for its content if it is inflated.
    fn buffers(&self) -> EntryBuffers {
        let size = |bytes: u32| usize::try_from(bytes).unwrap_or(usize::MAX);
        let stored = zip::LOCAL_HEADER_BYTES
            .saturating_add(self.entry.name.len())
            .saturating_add(usize::from(u16::MAX))
            .saturating_add(size(self.entry.compressed_bytes));
        let inflated = match self.entry.method {
            zip::Method::Deflated => size(self.entry.bytes),
            zip::Method::Stored | zip::Method::Other(_) => 0,
        };
        buffers::for_entry(stored, inflated)
    }

    /// Takes what `window`, the bytes of the file from `offset` on, holds of
    /// this entry, and reads the entry once all of it is there. Windows
    /// arrive in file order and without gaps.
    fn feed(&mut self, offset: u64, window: &[u8], need: Need, matchers: &Matchers<'_>) {
        while self.outcome.is_none() {
            let copied = self.buffers.as_ref().map_or(0, |buffers| buffers.stored.len());
            let missing = self.wanted.saturating_sub(copied);
            // Where the next missing byte is, relative to the window.
            let next = u64::from(self.entry.offset)
                .saturating_add(copied as u64)
                .checked_sub(offset)
                .and_then(|next| usize::try_from(next).ok());
            let available = next.and_then(|next| window.get(next..)).unwrap_or_default();
            let take = available.get(..missing.min(available.len())).unwrap_or_default();
            if take.is_empty() {
                return;
            }
            // The buffers are taken when the pass reaches the entry, and
            // given back as soon as it has been read.
            if self.buffers.is_none() {
                self.buffers = Some(self.buffers());
            }
            let Some(buffers) = &mut self.buffers else { return };
            buffers.stored.extend_from_slice(take);
            let copied = buffers.stored.len();

            if !self.header_read && copied >= zip::LOCAL_HEADER_BYTES {
                self.header_read = true;
                // A header that is not one ends the capture here: reading
                // the entry then fails, and that is reported.
                if let Ok(data_offset) = zip::data_offset(&buffers.stored) {
                    let data_bytes =
                        usize::try_from(self.entry.compressed_bytes).unwrap_or(usize::MAX);
                    self.wanted = data_offset.saturating_add(data_bytes);
                }
                // The same window may hold the rest of the entry.
                continue;
            }
            if copied < self.wanted {
                return;
            }
            self.read(need, matchers);
        }
    }

    /// The manifest this entry was read as, if it is one that parsed.
    fn parsed(&self) -> Option<&android_manifest::Manifest> {
        match &self.outcome {
            Some(Ok(Content::Manifest(parsed))) => Some(parsed),
            _ => None,
        }
    }

    /// Reads the entry from what was copied of it, and lets the buffers go.
    fn read(&mut self, need: Need, matchers: &Matchers<'_>) {
        self.outcome = Some(match self.buffers.take() {
            Some(mut buffers) => self.content(&mut buffers, need, matchers),
            // The pass never reached the entry: the file ends before it.
            None => Err(ReadError::Format(FormatError::Malformed)),
        });
    }

    /// Inflates the entry and parses it. Evidence comes only from a table
    /// that was read whole: a file that fails part of the way through
    /// yields its error and nothing else.
    fn content(
        &self,
        buffers: &mut EntryBuffers,
        need: Need,
        matchers: &Matchers<'_>,
    ) -> Result<Content, ReadError> {
        let EntryBuffers { stored, inflated } = buffers;
        let data = zip::data(&self.entry, stored)?;
        let budget = usize::try_from(self.kind.budget()).unwrap_or(usize::MAX);
        if matches!(self.kind, Kind::Dex)
            && let Some(decided) = dex_decided_by_header(&self.entry, data, budget)
        {
            return decided;
        }
        let content = zip::content(&self.entry, data, budget, inflated)?;
        // A table read before the manifest is kept until the manifest says
        // which string to look up, while the next entries are read into the
        // entry buffers. One read after it is looked up at once.
        let table = || {
            let mut table = buffers::for_table(content.len());
            table.extend_from_slice(content);
            table
        };
        Ok(match (self.kind, need) {
            (Kind::Manifest, _) => Content::Manifest(android_manifest::parse(content)?),
            (Kind::BundleManifest, _) => Content::Manifest(android_proto::manifest(content)?),
            (Kind::Dex, _) => Content::Dex(dex_hits(content, matchers)?),
            (Kind::Resources, Need::Unknown) => Content::Resources(Table::Binary(table())),
            (Kind::BundleResources, Need::Unknown) => Content::Resources(Table::Proto(table())),
            (Kind::Resources | Kind::BundleResources, Need::Nothing) => Content::Name(Ok(None)),
            (Kind::Resources, Need::String(id)) => {
                Content::Name(android_resources::string(content, id))
            }
            (Kind::BundleResources, Need::String(id)) => {
                Content::Name(android_proto::string(content, id))
            }
        })
    }

    /// The entry's name and what it held. An entry the pass never went over
    /// all of, because the file ends before the entry does, is read from
    /// what there is, which fails.
    fn finish(mut self, matchers: &Matchers<'_>) -> (RelPath, Kind, Result<Content, ReadError>) {
        if self.outcome.is_none() {
            self.read(Need::Unknown, matchers);
        }
        let outcome = self.outcome.unwrap_or(Err(ReadError::Format(FormatError::Malformed)));
        (self.name, self.kind, outcome)
    }
}

/// Bytes read before the pass, to be compared with what the pass sees at
/// the same place.
struct Expected<'a> {
    offset: u64,
    bytes: &'a [u8],
}

impl Expected<'_> {
    /// Whether `window`, the bytes of the file from `offset` on, agrees
    /// with these bytes wherever the two overlap.
    fn agrees_with(&self, offset: u64, window: &[u8]) -> bool {
        // The overlap, as a range of this region and a range of the window.
        let (skip_here, skip_window) = if offset >= self.offset {
            (offset.saturating_sub(self.offset), 0)
        } else {
            (0, self.offset.saturating_sub(offset))
        };
        let (Ok(skip_here), Ok(skip_window)) =
            (usize::try_from(skip_here), usize::try_from(skip_window))
        else {
            return true;
        };
        let here = self.bytes.get(skip_here..).unwrap_or_default();
        let there = window.get(skip_window..).unwrap_or_default();
        let overlap = here.len().min(there.len());
        here.get(..overlap) == there.get(..overlap)
    }
}

/// Why a package could not be read as one file.
#[derive(Debug)]
enum Unread {
    /// The file system refused.
    Refused(io::Error),
    /// The file was not one and the same from the first read of it to the
    /// last: it grew, shrank or was replaced.
    Changed,
}

impl From<io::Error> for Unread {
    fn from(error: io::Error) -> Self {
        Self::Refused(error)
    }
}

impl From<Unread> for io::Error {
    fn from(unread: Unread) -> Self {
        match unread {
            Unread::Refused(error) => error,
            Unread::Changed => Self::other("the package changed while it was being read"),
        }
    }
}

/// Reads exactly `length` bytes at `offset`. A file that ends before that
/// is shorter than the size the plan was made for.
fn read_at(reader: &mut (impl Read + Seek), offset: u64, length: usize) -> Result<Vec<u8>, Unread> {
    reader.seek(SeekFrom::Start(offset))?;
    // Exactly the room asked for: reading to the end would grow the buffer
    // by doubling, and leave the blocks it outgrew behind.
    let mut bytes = Vec::with_capacity(length);
    reader.take(length as u64).read_to_end(&mut bytes)?;
    if bytes.len() == length { Ok(bytes) } else { Err(Unread::Changed) }
}

/// Reads `reader` from its start to its end in windows, at most `limit`
/// bytes, and shows every window to `each` with its offset. Returns the
/// hash and the length of what was read.
fn pass(
    reader: &mut (impl Read + Seek),
    limit: u64,
    buffer: &mut [u8],
    mut each: impl FnMut(u64, &[u8]),
) -> io::Result<(Sha256Digest, u64)> {
    reader.seek(SeekFrom::Start(0))?;
    let mut bounded = reader.take(limit);
    let mut hasher = Sha256Stream::new();
    let mut offset: u64 = 0;
    loop {
        match bounded.read(buffer) {
            Ok(0) => return Ok((hasher.finish(), offset)),
            Ok(count) => {
                let window = buffer.get(..count).unwrap_or_default();
                hasher.update(window);
                each(offset, window);
                offset = offset.saturating_add(count as u64);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// What reading one package produced.
struct Scanned {
    records: Vec<Record>,
    bytes: u64,
}

/// What became of one package.
pub(crate) enum Package {
    /// It was read from start to end: its records and its length.
    Scanned {
        /// Every record about the package.
        records: Vec<Record>,
        /// How many bytes were read and hashed.
        bytes: u64,
    },
    /// It could not be read as one file, so it has no hash. See [`unread`].
    Unread,
}

thread_local! {
    /// One read buffer per worker thread, reused for every package.
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Reads the package at `path` in one pass.
///
/// A problem inside a package becomes a `coverage` record among its records.
/// A package that cannot be opened or read to its end, or that changes while
/// it is read, comes back as [`Package::Unread`]: its digest is its
/// identity, so without one there is nothing to report its content under.
pub(crate) fn read(path: &Path, matchers: &Matchers<'_>) -> Package {
    let scanned = File::open(path).map_err(Unread::from).and_then(|mut file| {
        let file_bytes = file.metadata()?.len();
        scan_with_scratch(&mut file, file_bytes, matchers)
    });
    match scanned {
        Ok(Scanned { records, bytes }) => Package::Scanned { records, bytes },
        Err(Unread::Refused(_) | Unread::Changed) => Package::Unread,
    }
}

/// The name a package that was not read is reported under: the name of its
/// file. Nothing of its content is known, so there is no app id and no hash,
/// and saying which file it was is what lets a reader act on the record.
pub(crate) fn unread_name(path: &Path) -> String {
    let name = path.file_name().map(|name| name.to_string_lossy()).unwrap_or_default();
    let name = text::clean(&name, text::MAX_ID_BYTES);
    if name.is_empty() { String::from(UNIDENTIFIED) } else { name }
}

/// The record that says `count` packages named `name` were skipped because
/// they could not be read as one file. Packages that share a name share the
/// record, which counts them: a record's id is its content, so two records
/// that say the same would be one.
pub(crate) fn unread(name: String, count: u32) -> Record {
    Record::Coverage(CoverageRecord {
        v: V1,
        collector: Collector::AndroidApk,
        subject: Subject {
            kind: SubjectKind::App,
            platform: Platform::Android,
            id: name,
            version: None,
            digest: SubjectDigest::Unread,
        },
        status: CoverageStatus::Skipped,
        reason: CoverageReason::Unreadable,
        location: None,
        bytes: None,
        count,
    })
}

fn scan_with_scratch(
    reader: &mut (impl Read + Seek),
    file_bytes: u64,
    matchers: &Matchers<'_>,
) -> Result<Scanned, Unread> {
    SCRATCH.with_borrow_mut(|buffer| {
        if buffer.len() < WINDOW {
            buffer.resize(WINDOW, 0);
        }
        scan_package(reader, file_bytes, buffer, matchers)
    })
}

/// Scans one package read from `reader`, which holds `file_bytes` bytes,
/// and returns its records: what a scan does for each package file.
///
/// For a caller that holds a package somewhere other than in a file of its
/// own, such as a test or a fuzz target with the bytes in memory.
///
/// # Errors
///
/// Passes on the first error of `reader`, and fails if it does not hold
/// exactly `file_bytes` bytes or gives other bytes on the second read of a
/// place than on the first.
pub fn scan_reader(
    reader: &mut (impl Read + Seek),
    file_bytes: u64,
    matchers: &Matchers<'_>,
) -> io::Result<Vec<Record>> {
    Ok(scan_with_scratch(reader, file_bytes, matchers)?.records)
}

/// Reads one package from `reader`, which holds `file_bytes` bytes, and
/// turns it into records.
fn scan_package(
    reader: &mut (impl Read + Seek),
    file_bytes: u64,
    buffer: &mut [u8],
    matchers: &Matchers<'_>,
) -> Result<Scanned, Unread> {
    // The end of the file first: the end record, then the directory.
    let tail_bytes = usize::try_from(file_bytes).unwrap_or(usize::MAX).min(zip::MAX_TAIL_BYTES);
    let tail_offset = file_bytes.saturating_sub(tail_bytes as u64);
    let tail = read_at(reader, tail_offset, tail_bytes)?;
    let end = zip::locate(&tail, file_bytes);
    let directory = match &end {
        Ok(end) => read_at(reader, end.directory_offset, end.directory_bytes)?,
        Err(_) => Vec::new(),
    };
    let entries = end.and_then(|end| Ok((zip::directory(&directory, &end)?, end)));

    let mut gaps = Gaps::default();
    let mut names = HitAcc::new();
    let mut captures = Vec::new();
    let mut twins = BTreeMap::new();
    let mut expected = vec![Expected { offset: tail_offset, bytes: &tail }];
    match &entries {
        Ok((entries, end)) => {
            expected.push(Expected { offset: end.directory_offset, bytes: &directory });
            (captures, twins) = plan(entries, matchers, &mut names, &mut gaps);
        }
        Err(error) => {
            let (status, reason) = coverage_of(*error);
            gaps.count(status, reason);
        }
    }

    // The one pass: hash everything, copy out and read the wanted entries,
    // and check that the end of the file still is what the plan was made
    // from. One byte more than the file held is allowed, so that growth is
    // noticed.
    // The captures are fed in file order, each taking from every window the
    // bytes it wants. No two entries share a byte (see `plan`), so each has
    // mostly been read, and has given its buffers back, before the next one
    // takes any. Only an entry read by the resource loader can run past its
    // span into the next one; the thread then holds both entries' buffers
    // for a while, which the buffers module allows without waiting.
    let mut in_file_order: Vec<usize> = (0..captures.len()).collect();
    in_file_order.sort_by_key(|&index| captures.get(index).map(|capture| capture.entry.offset));
    let mut unchanged = true;
    let (sha256, bytes) = pass(reader, file_bytes.saturating_add(1), buffer, |offset, window| {
        for &index in &in_file_order {
            // Asked before each entry, so that a table read after the
            // manifest knows what of it the name needs.
            let need = Need::of(&captures);
            if let Some(capture) = captures.get_mut(index) {
                capture.feed(offset, window, need, matchers);
            }
        }
        unchanged &= expected.iter().all(|region| region.agrees_with(offset, window));
    })?;

    if !unchanged || bytes != file_bytes {
        // The directory, the entries and the hash may each be of a
        // different version of the file. There is nothing to report that
        // would be true of any one of them.
        return Err(Unread::Changed);
    }
    let entries = captures.into_iter().map(|capture| capture.finish(matchers)).collect();
    let digest = SubjectDigest::Sha256(sha256);
    let read = Pass { entries, names: &names, twins: &twins };
    Ok(Scanned { records: records(digest, bytes, read, gaps, matchers), bytes })
}

/// Decides what to read from an archive, from its directory alone.
///
/// Matches every entry name against the `apk_file` tokens, and picks the
/// manifest, the resource table and the DEX files Android would load, in
/// the order they are then read: the manifest, the DEX files by module (the
/// base module first) and number, then the table, which holds only a name
/// and so never takes the budget of a DEX file. The byte budgets
/// are applied here, to the sizes the directory declares, so the same
/// archive loses the same entries on every run.
///
/// For a bundle it also returns, for each name an entry would have in an
/// APK, the entry of the bundle that has it: where an `apk_file` hit is.
fn plan<'a>(
    entries: &[Entry<'a>],
    matchers: &Matchers<'_>,
    names: &mut HitAcc,
    gaps: &mut Gaps,
) -> (Vec<Capture<'a>>, BTreeMap<String, RelPath>) {
    let layout = Layout::of(entries);
    let mut manifest = None;
    let mut resources = None;
    let mut twins: BTreeMap<String, RelPath> = BTreeMap::new();
    // The base module or an APK sorts first, then the other modules by name.
    let mut dex_files: Vec<((bool, String, u32), RelPath, Entry<'a>)> = Vec::new();
    for entry in entries {
        if entry.is_directory() {
            continue;
        }
        // A proof points at an entry by its name, so a name a record cannot
        // hold (not UTF-8, absolute, with `..`, `//` or a control character)
        // is only counted, as a name that was read and not understood.
        let name = std::str::from_utf8(entry.name).ok().and_then(|name| {
            let path = RelPath::new(name).ok()?;
            Some((name, path))
        });
        let Some((name, path)) = name else {
            gaps.count(CoverageStatus::Unrecognized, CoverageReason::ParseError);
            continue;
        };
        match layout {
            Layout::Apk => {
                matchers.match_value(MatcherKind::ApkFile, SCOPE, entry.name, names);
                if name == MANIFEST {
                    manifest = Some((Kind::Manifest, path, *entry));
                } else if name == RESOURCES {
                    resources = Some((Kind::Resources, path, *entry));
                } else if let Some(number) = dex_number(name) {
                    dex_files.push(((false, String::new(), number), path, *entry));
                } else if name.ends_with(".dex") {
                    // Code that Android does not load from the package by itself.
                    gaps.count(CoverageStatus::Skipped, CoverageReason::UnsupportedFormat);
                }
            }
            Layout::Bundle => {
                if let Some(twin) = apk_twin(name) {
                    matchers.match_value(MatcherKind::ApkFile, SCOPE, twin.as_bytes(), names);
                    // Of two entries with one twin, the one with the
                    // smaller name is the place of the hit.
                    twins
                        .entry(twin.to_owned())
                        .and_modify(|kept| {
                            if path < *kept {
                                *kept = path.clone();
                            }
                        })
                        .or_insert_with(|| path.clone());
                }
                if name == BUNDLE_MANIFEST {
                    manifest = Some((Kind::BundleManifest, path, *entry));
                } else if name == BUNDLE_RESOURCES {
                    resources = Some((Kind::BundleResources, path, *entry));
                } else if let Some((module, number)) = bundle_dex(name) {
                    let key = (module != BASE_MODULE, module.to_owned(), number);
                    dex_files.push((key, path, *entry));
                } else if module_of(name).is_some_and(|(_, rest)| {
                    rest == "manifest/AndroidManifest.xml" || rest.ends_with(".dex")
                }) {
                    // The manifest of another module, or code that Android
                    // does not load from the bundle by itself.
                    gaps.count(CoverageStatus::Skipped, CoverageReason::UnsupportedFormat);
                }
            }
        }
    }
    dex_files.sort_by(|a, b| a.0.cmp(&b.0));
    for _ in dex_files.iter().skip(MAX_DEX_FILES) {
        gaps.count(CoverageStatus::Skipped, CoverageReason::OverBudget);
    }
    dex_files.truncate(MAX_DEX_FILES);

    let wanted = manifest
        .into_iter()
        .chain(dex_files.into_iter().map(|(_, path, entry)| (Kind::Dex, path, entry)))
        .chain(resources);
    let mut captures = Vec::new();
    let mut total: u64 = 0;
    for (kind, path, listed) in wanted {
        let entry = listed.read_by(kind.reader());
        // Both sizes are held in memory while an entry is inflated, so the
        // larger of the two is what the entry costs, and what is reported.
        let cost = u64::from(entry.bytes).max(u64::from(entry.compressed_bytes));
        if cost > kind.budget() || total.saturating_add(cost) > MAX_INFLATED_BYTES {
            gaps.over_budget(kind, &path, cost);
            continue;
        }
        total = total.saturating_add(cost);
        captures.push(Capture::new(entry, listed.compressed_bytes, path, kind));
    }

    // In a well-formed archive no two entries share a byte. Of two whose
    // spans, as the directory gives them, do, the one that starts later is
    // not read: its bytes belong to the other, and reading both would hold
    // both in memory at once. An entry the resource loader reads for longer
    // than its span, as Android does, still reads only its span here, so
    // the entry after it is read too. Entries that
    // start at the same place keep their reading order, so the first one
    // read is the one that stays.
    let mut order: Vec<usize> = (0..captures.len()).collect();
    order.sort_by_key(|&index| captures.get(index).map(|capture| capture.entry.offset));
    let mut taken_until = 0;
    let mut shared = BTreeSet::new();
    for index in order {
        let Some(extent) = captures.get(index).map(Capture::least_extent) else { continue };
        if extent.start < taken_until {
            shared.insert(index);
        } else {
            taken_until = extent.end;
        }
    }
    let mut index = 0;
    captures.retain(|capture| {
        let keep = !shared.contains(&index);
        if !keep {
            gaps.push(
                capture.kind,
                Gap {
                    status: CoverageStatus::Unrecognized,
                    reason: CoverageReason::ParseError,
                    location: capture.name.clone(),
                    bytes: None,
                },
            );
        }
        index += 1;
        keep
    });

    if manifest_missing(&captures, gaps, layout) {
        // Android does not install a package without a manifest.
        if let Ok(location) = RelPath::new(layout.manifest()) {
            gaps.at(&location, (CoverageStatus::Unrecognized, CoverageReason::ParseError));
        }
    }
    (captures, twins)
}

/// Whether the archive has no manifest at all: none to read, and none set
/// aside as over budget.
fn manifest_missing(captures: &[Capture<'_>], gaps: &Gaps, layout: Layout) -> bool {
    !captures.iter().any(|capture| matches!(capture.kind, Kind::Manifest | Kind::BundleManifest))
        && !gaps.located.iter().any(|gap| gap.location.as_str() == layout.manifest())
}

/// What the pass read of one package.
struct Pass<'a> {
    /// Each entry that was read, with what it was read as and what it held.
    entries: Vec<(RelPath, Kind, Result<Content, ReadError>)>,
    /// The `apk_file` hits in the entry names.
    names: &'a HitAcc,
    /// For a bundle, the entry that has each name an APK would have.
    twins: &'a BTreeMap<String, RelPath>,
}

/// What a deflated DEX entry holds, if its header alone decides it: a file
/// its header has it refused for, or one that defines no class and holds no
/// string. `None` if the rest of the content is needed, as it is for every
/// real DEX file; finding that out costs inflating its first 112 bytes.
///
/// The stream is still inflated to its end, for what [`zip::content`]
/// would decide of it, but into a window of memory, not into a buffer of
/// the size the entry declares. So a stream made to inflate to hundreds of
/// megabytes of nothing costs what any small entry does. The outcome is
/// the one reading the entry whole gives: the stream's error if it has one,
/// or else the header's verdict.
fn dex_decided_by_header(
    entry: &Entry<'_>,
    data: &[u8],
    budget: usize,
) -> Option<Result<Content, ReadError>> {
    let declared = usize::try_from(entry.bytes).ok()?;
    if !matches!(entry.method, zip::Method::Deflated) || declared > budget {
        return None;
    }
    let header = zip::inflate_prefix(data, dex::HEADER_BYTES)?;
    let verdict = match dex::Layout::read(&header, declared) {
        Err(error) => Err(error),
        Ok(layout) if layout.is_empty() => Ok(Content::Dex(HitAcc::new())),
        Ok(_) => return None,
    };
    let (mut kept, mut window) = (Vec::new(), Vec::new());
    Some(zip::inflate_head(data, declared, 0, &mut kept, &mut window).and(verdict))
}

/// The hits of one DEX file: its class table and its string table.
fn dex_hits(bytes: &[u8], matchers: &Matchers<'_>) -> Result<HitAcc, ReadError> {
    let dex = Dex::parse(bytes)?;
    let mut hits = HitAcc::new();
    let mut name = Vec::new();
    for descriptor in dex.class_descriptors() {
        if dex::class_name(descriptor?, &mut name) {
            matchers.match_value(MatcherKind::AndroidClassPrefix, SCOPE, &name, &mut hits);
        }
    }
    for string in dex.strings() {
        matchers.match_value(MatcherKind::DexString, SCOPE, string?, &mut hits);
    }
    Ok(hits)
}

/// Turns what was read of one package into records. Pure.
fn records(
    digest: SubjectDigest,
    bytes: u64,
    read: Pass<'_>,
    mut gaps: Gaps,
    matchers: &Matchers<'_>,
) -> Vec<Record> {
    let Pass { entries, names, twins } = read;
    let mut manifest = None;
    let mut resources = None;
    let mut dex_files: Vec<(RelPath, HitAcc)> = Vec::new();
    for (name, kind, content) in entries {
        match content {
            Ok(Content::Manifest(parsed)) => manifest = Some((name, parsed)),
            Ok(Content::Dex(hits)) => dex_files.push((name, hits)),
            Ok(Content::Resources(table)) => resources = Some((name, Lookup::Table(table))),
            Ok(Content::Name(found)) => resources = Some((name, Lookup::Found(found))),
            Err(error) => {
                let (status, reason) = coverage_of(error);
                gaps.push(kind, Gap { status, reason, location: name, bytes: None });
            }
        }
    }

    // A value the manifest declares but leaves empty is no value.
    let declared = |value: Option<&String>, max_bytes: usize| {
        value.map(|value| text::clean(value, max_bytes)).filter(|value| !value.is_empty())
    };
    let parsed = manifest.as_ref().map(|(_, parsed)| parsed);
    let id = declared(parsed.and_then(|m| m.package.as_ref()), text::MAX_ID_BYTES);
    if let (None, Some((location, _))) = (&id, &manifest) {
        // A manifest that parsed but names no package. One that could not
        // be read already left its own coverage record.
        gaps.at(location, (CoverageStatus::Unrecognized, CoverageReason::ParseError));
    }
    let version = declared(parsed.and_then(|m| m.version_name.as_ref()), text::MAX_VERSION_BYTES);
    // The name: as text in the manifest, or the string it points at. A
    // table that cannot be read for it leaves a gap; one that does not hold
    // the string does not, since the name is then simply not declared. A
    // table the name does not need is no gap, whatever kept it from being
    // read.
    let mut label = parsed.and_then(|m| m.label.clone());
    let table_gap = gaps.table.take();
    if let (None, Some(id)) = (&label, parsed.and_then(|m| m.label_ref)) {
        match &resources {
            Some((location, lookup)) => match lookup.string(id) {
                Ok(found) => label = found,
                Err(error) => gaps.at(location, coverage_of(error.into())),
            },
            None => gaps.located.extend(table_gap),
        }
    }
    drop(resources);
    let subject = Subject {
        kind: SubjectKind::App,
        platform: Platform::Android,
        id: id.unwrap_or_else(|| String::from(UNIDENTIFIED)),
        version,
        digest,
    };

    let mut records = vec![Record::Artifact(ArtifactRecord {
        v: V1,
        collector: Collector::AndroidApk,
        subject: subject.clone(),
        facts: Facts {
            name: label
                .as_ref()
                .map(|label| text::clean_name(label, text::MAX_NAME_BYTES))
                .filter(|label| !label.is_empty()),
            team_id: None,
            sandbox: None,
            files_scanned: 1,
            bytes_scanned: bytes,
            ..Facts::default()
        },
    })];
    let mut edge = |collector, finding: Finding<'_>, location: &RelPath, region| {
        records.push(Record::Edge(EdgeRecord {
            v: V1,
            collector,
            subject: subject.clone(),
            edge: EdgeType::Channel,
            grade: finding.matcher.grade(),
            object: ObjectRef { kind: ObjectKind::Sdk, id: finding.rule.id.clone() },
            rule: finding.rule.id.clone(),
            proof: Proof {
                matcher: finding.matcher,
                token: finding.token.lit.clone(),
                count: finding.count,
                // A name from a table is an identifier and may be shown. A
                // string constant is file content, which a record never
                // copies: it could hold a URL with a path, or anything else.
                example: finding.example.filter(|_| !finding.matcher.is_content()),
                location: location.clone(),
                region,
                scope: SCOPE,
                max_sdk: None,
                state: None,
                carried: None,
            },
        }));
    };

    // The manifest: one table.
    if let Some((location, parsed)) = &manifest {
        let mut hits = HitAcc::new();
        for component in &parsed.components {
            let name = component.name.as_bytes();
            matchers.match_value(MatcherKind::ManifestComponent, SCOPE, name, &mut hits);
        }
        for finding in matchers.judge(&hits).edges {
            edge(Collector::AndroidManifest, finding, location, Region::Components);
        }
    }

    // The entry names: one table. An `apk_file` token is a whole entry
    // name, so the entry that matched is the place of the hit: in a bundle,
    // the entry whose name in an APK the token is.
    for finding in matchers.judge(names).edges {
        let location = match twins.get(&finding.token.lit) {
            Some(entry) => Some(entry.clone()),
            None => RelPath::new(&finding.token.lit).ok(),
        };
        if let Some(location) = location {
            edge(Collector::AndroidApk, finding, &location, Region::ZipEntries);
        }
    }

    // The DEX files. Where the build cuts the code into `classesN.dex` is
    // an accident of a format limit, so the controls that look at a whole
    // haystack (the breadth guard and the distinct-token minimum) judge the
    // files of one package together. Each record still names the file its
    // hit is in, with that file's count.
    let mut whole = HitAcc::new();
    for (_, hits) in &dex_files {
        whole.merge(hits);
    }
    let token_of = |finding: &Finding<'_>| {
        (finding.rule.id.clone(), finding.matcher, finding.token.lit.clone())
    };
    let verdict = matchers.judge(&whole);
    if verdict.is_list_like_in(MatcherKind::DexString) {
        gaps.count(CoverageStatus::Unrecognized, CoverageReason::NamesMany);
    }
    let evidence: BTreeSet<_> = verdict.edges.iter().map(token_of).collect();
    for (location, hits) in &dex_files {
        let verdict = matchers.judge(hits);
        let found =
            verdict.edges.into_iter().chain(verdict.mentions.into_iter().map(|m| m.finding));
        for finding in found.filter(|finding| evidence.contains(&token_of(finding))) {
            let region = match finding.matcher {
                MatcherKind::DexString => Region::StringIds,
                _ => Region::ClassDefs,
            };
            edge(Collector::AndroidDex, finding, location, region);
        }
    }

    // What the app asks for: the permissions of its manifest that reach the
    // user's data or devices, each name once. The others are no finding and
    // no gap: most of what a manifest asks for is plumbing. A name asked for
    // twice is limited only if both ask up to an API level, and then up to
    // the higher one.
    if let Some((location, parsed)) = &manifest {
        let mut asked: BTreeMap<&str, Option<u32>> = BTreeMap::new();
        for permission in &parsed.permissions {
            asked
                .entry(permission.name.as_str())
                .and_modify(|limit| *limit = limit.zip(permission.max_sdk).map(|(a, b)| a.max(b)))
                .or_insert(permission.max_sdk);
        }
        records.extend(asked.into_iter().filter_map(|(key, max_sdk)| {
            Asked {
                collector: Collector::AndroidManifest,
                matcher: MatcherKind::AndroidPermission,
                key,
                count: 1,
                purpose: None,
                location,
                region: Region::Permissions,
                max_sdk,
                state: None,
            }
            .edge(&subject)
        }));
    }

    let coverage = |status, reason, location, bytes, count| {
        Record::Coverage(CoverageRecord {
            v: V1,
            collector: Collector::AndroidApk,
            subject: subject.clone(),
            status,
            reason,
            location,
            bytes,
            count,
        })
    };
    let located = gaps
        .located
        .into_iter()
        .map(|gap| coverage(gap.status, gap.reason, Some(gap.location), gap.bytes, 1));
    let counted = gaps
        .counted
        .into_iter()
        .map(|((status, reason), count)| coverage(status, reason, None, None, count));
    let coverage: Vec<Record> = located.chain(counted).collect();
    records.extend(coverage);
    records
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use xs_formats::testkit::{self, DexBuilder, ZipBuilder};
    use xs_model::Pack;
    use xs_model::matcher::Boundary;
    use xs_model::pack::{Category, Entity, Layer, LoadedLayer, Rule, Token};

    use super::*;

    fn rule(id: &str, entity: &str, tokens: &[(MatcherKind, &str, Boundary)]) -> Rule {
        let mut matchers: BTreeMap<MatcherKind, Vec<Token>> = BTreeMap::new();
        for &(kind, lit, at) in tokens {
            matchers.entry(kind).or_default().push(Token { lit: lit.into(), at, alone: true });
        }
        Rule {
            id: id.into(),
            name: id.into(),
            entity: Some(entity.into()),
            category: "analytics".into(),
            sources: vec![],
            notes: vec![],
            matchers,
            min_distinct: BTreeMap::new(),
            carried: vec![],
        }
    }

    fn pack_of(entities: &[&str], rules: Vec<Rule>) -> Pack {
        let layer = Layer {
            format: V1,
            fixes: xs_model::fix::Fixes::default(),
            layer: "core".into(),
            version: 1,
            license: "CC-BY-4.0".into(),
            categories: vec![Category {
                id: "analytics".into(),
                name: "Analytics".into(),
                headline: true,
            }],
            entities: entities
                .iter()
                .map(|id| Entity {
                    id: (*id).into(),
                    name: (*id).into(),
                    parent: None,
                    website: "https://example.com/".into(),
                    team_ids: Vec::new(),
                    app_ids: Vec::new(),
                    domains: Vec::new(),
                    sources: vec!["https://example.com/".into()],
                })
                .collect(),
            rules,
        };
        Pack::new(vec![LoadedLayer { layer, sha256: Sha256Digest::of(b"") }]).unwrap()
    }

    /// A pack with one SDK that every Android witness can find.
    fn tracker_pack() -> Pack {
        pack_of(
            &["acme"],
            vec![rule(
                "sdk/tracker",
                "acme",
                &[
                    (
                        MatcherKind::ManifestComponent,
                        "com.acme.tracker.UploadService",
                        Boundary::Exact,
                    ),
                    (MatcherKind::AndroidClassPrefix, "com.acme.tracker.", Boundary::Prefix),
                    (MatcherKind::DexString, "collect.acme.example", Boundary::Host),
                    (MatcherKind::ApkFile, "acme-tracker.properties", Boundary::Exact),
                ],
            )],
        )
    }

    fn tracker_manifest() -> Vec<u8> {
        testkit::manifest(
            "com.example.app",
            "1.2.3",
            &[("activity", ".Main"), ("service", "com.acme.tracker.UploadService")],
        )
    }

    fn tracker_dex() -> Vec<u8> {
        DexBuilder::new()
            .class("com.example.app.Main")
            .class("com.acme.tracker.Tracker")
            .class("com.acme.tracker.UploadService")
            .referenced_type("Lcom/acme/tracker/NotDefinedHere;")
            .string("https://collect.acme.example/v1/batch?key=secret")
            .finish()
    }

    /// A package that ships the tracker in every way a rule can see.
    fn tracker_apk() -> Vec<u8> {
        ZipBuilder::new()
            .deflated(MANIFEST, &tracker_manifest())
            .deflated("classes.dex", &tracker_dex())
            .stored("acme-tracker.properties", b"version=1.0\n")
            .stored("res/", b"")
            .deflated("res/layout/main.xml", b"<layout/>")
            .finish()
    }

    /// Scans a package held in memory, read `step` bytes at a time.
    fn scan_with(apk: &[u8], pack: &Pack, step: usize) -> Vec<Record> {
        let matchers = Matchers::build(pack).unwrap();
        let mut buffer = vec![0; step];
        let scanned =
            scan_package(&mut Cursor::new(apk), apk.len() as u64, &mut buffer, &matchers).unwrap();
        assert_eq!(scanned.bytes, apk.len() as u64);
        for record in &scanned.records {
            record.validate().unwrap();
            assert!(record.id().is_ok());
            assert_eq!(record.subject().digest, SubjectDigest::Sha256(Sha256Digest::of(apk)));
        }
        scanned.records
    }

    fn scan(apk: &[u8], pack: &Pack) -> Vec<Record> {
        scan_with(apk, pack, 4096)
    }

    /// `collector matcher token count example where region` of every edge,
    /// sorted.
    fn edges(records: &[Record]) -> Vec<String> {
        let mut edges: Vec<String> = records
            .iter()
            .filter_map(|record| match record {
                Record::Edge(edge) => Some(format!(
                    "{:?} {} {} {} {:?} {} {:?}",
                    edge.collector,
                    edge.proof.matcher,
                    edge.proof.token,
                    edge.proof.count,
                    edge.proof.example,
                    edge.proof.location,
                    edge.proof.region,
                )),
                _ => None,
            })
            .collect();
        edges.sort();
        edges
    }

    /// `status reason where bytes count` of every coverage record, sorted.
    fn coverage(records: &[Record]) -> Vec<String> {
        let mut gaps: Vec<String> = records
            .iter()
            .filter_map(|record| match record {
                Record::Coverage(gap) => Some(format!(
                    "{:?} {:?} {} {:?} {}",
                    gap.status,
                    gap.reason,
                    gap.location.as_ref().map_or("-", RelPath::as_str),
                    gap.bytes,
                    gap.count
                )),
                _ => None,
            })
            .collect();
        gaps.sort();
        gaps
    }

    fn artifact(records: &[Record]) -> &ArtifactRecord {
        let artifacts: Vec<&ArtifactRecord> = records
            .iter()
            .filter_map(|record| match record {
                Record::Artifact(artifact) => Some(artifact),
                _ => None,
            })
            .collect();
        assert_eq!(artifacts.len(), 1, "one artifact record per package");
        artifacts[0]
    }

    #[test]
    fn every_witness_finds_the_sdk_and_says_where() {
        let apk = tracker_apk();
        let records = scan(&apk, &tracker_pack());

        let artifact = artifact(&records);
        assert_eq!(artifact.collector, Collector::AndroidApk);
        assert_eq!(artifact.subject.id, "com.example.app");
        assert_eq!(artifact.subject.version.as_deref(), Some("1.2.3"));
        assert_eq!(artifact.subject.platform, Platform::Android);
        assert_eq!(artifact.facts.files_scanned, 1);
        assert_eq!(artifact.facts.bytes_scanned, apk.len() as u64);

        assert_eq!(
            edges(&records),
            [
                "AndroidApk apk_file acme-tracker.properties 1 Some(\"acme-tracker.properties\") \
                 acme-tracker.properties ZipEntries",
                "AndroidDex android_class_prefix com.acme.tracker. 2 \
                 Some(\"com.acme.tracker.Tracker\") classes.dex ClassDefs",
                // The string is a URL with a path and a key. None of it is
                // copied into the record.
                "AndroidDex dex_string collect.acme.example 1 None classes.dex StringIds",
                "AndroidManifest manifest_component com.acme.tracker.UploadService 1 \
                 Some(\"com.acme.tracker.UploadService\") AndroidManifest.xml Components",
            ]
        );
        assert_eq!(coverage(&records), [] as [&str; 0]);
        assert!(!format!("{records:?}").contains("secret"));
    }

    /// Design report, section 6.4 rule 4: where the windows of the pass fall
    /// cannot change the result.
    #[test]
    fn the_records_do_not_depend_on_how_the_file_is_cut_into_windows() {
        let apk = tracker_apk();
        let pack = tracker_pack();
        let reference = scan_with(&apk, &pack, apk.len() + 1);
        assert_eq!(edges(&reference).len(), 4);
        for step in [1, 2, 7, 29, 30, 31, 64, 1000, apk.len()] {
            assert_eq!(scan_with(&apk, &pack, step), reference, "step {step}");
        }
    }

    #[test]
    fn a_package_without_the_sdk_yields_its_identity_and_nothing_else() {
        let apk = ZipBuilder::new()
            .deflated(
                MANIFEST,
                &testkit::manifest("org.example.clean", "7", &[("activity", ".Main")]),
            )
            .deflated(
                "classes.dex",
                &DexBuilder::new()
                    .class("org.example.clean.Main")
                    // Names that only resemble the tracker's.
                    .class("com.acme.trackers.Other")
                    .class("org.example.com.acme.tracker.Copy")
                    .referenced_type("Lcom/acme/tracker/Tracker;")
                    .string("collect.acme.example.evil.test")
                    .string("xcollect.acme.example")
                    .finish(),
            )
            .stored("assets/acme-tracker.properties", b"not at the root")
            .finish();
        let records = scan(&apk, &tracker_pack());
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(artifact(&records).subject.id, "org.example.clean");
    }

    /// The shipped rule pack, read without its signature, which the
    /// binary's tests check.
    fn shipped_pack() -> Pack {
        let bytes = include_bytes!("../../../rules/dist/core.pack.json");
        let layer: Layer = serde_json::from_slice(bytes).unwrap();
        Pack::new(vec![LoadedLayer { layer, sha256: Sha256Digest::of(bytes) }]).unwrap()
    }

    /// The rules the edges of `records` are about, sorted and deduplicated.
    fn rules_found(records: &[Record]) -> Vec<String> {
        let mut rules: Vec<String> = records
            .iter()
            .filter_map(|record| match record {
                Record::Edge(edge) => Some(edge.rule.clone()),
                _ => None,
            })
            .collect();
        rules.sort();
        rules.dedup();
        rules
    }

    /// Security review M1: Firebase Analytics depends on
    /// `play-services-ads-identifier`, which defines its classes in the
    /// package `com.google.android.gms.ads.identifier`, inside Google's ads
    /// namespace. An app that reads the advertising ID shows no ads, so it
    /// must not be reported as shipping AdMob.
    #[test]
    fn the_advertising_id_library_is_not_the_ads_sdk() {
        let pack = shipped_pack();
        let apk = |extra: &[&str]| {
            let mut dex = DexBuilder::new()
                .class("org.example.measured.Main")
                .class("com.google.android.gms.measurement.AppMeasurement")
                .class("com.google.firebase.analytics.FirebaseAnalytics")
                // What play-services-ads-identifier 18.0.0 defines.
                .class("com.google.android.gms.ads.identifier.AdvertisingIdClient")
                .class("com.google.android.gms.ads.identifier.AdvertisingIdClient$Info")
                .class("com.google.android.gms.ads.identifier.zza")
                .class("com.google.android.gms.internal.ads_identifier.zza");
            for class in extra {
                dex = dex.class(class);
            }
            ZipBuilder::new()
                .deflated(
                    MANIFEST,
                    &testkit::manifest("org.example.measured", "1", &[("activity", ".Main")]),
                )
                .deflated("classes.dex", &dex.finish())
                .finish()
        };

        let records = scan(&apk(&[]), &pack);
        assert_eq!(rules_found(&records), ["sdk/google-analytics"], "{:?}", edges(&records));

        // The ads SDK itself is still found by its classes: each of them,
        // alone, as it is named in play-services-ads-api 25.5.0.
        for class in [
            "com.google.android.gms.ads.AdRequest$Builder",
            "com.google.android.gms.ads.AdView",
            "com.google.android.gms.ads.MobileAds",
            "com.google.android.gms.ads.admanager.AdManagerAdView",
            "com.google.android.gms.internal.ads.zzbza",
        ] {
            let records = scan(&apk(&[class]), &pack);
            assert_eq!(
                rules_found(&records),
                ["sdk/google-analytics", "sdk/google-mobile-ads"],
                "{class}"
            );
        }
    }

    /// Two builds that share an app id and a version are two subjects.
    #[test]
    fn the_file_hash_is_the_identity() {
        let pack = tracker_pack();
        let one = tracker_apk();
        let other = ZipBuilder::new()
            .deflated(MANIFEST, &tracker_manifest())
            .deflated("classes.dex", &tracker_dex())
            .finish();
        let (first, second) = (scan(&one, &pack), scan(&other, &pack));
        assert_eq!(artifact(&first).subject.id, artifact(&second).subject.id);
        assert_ne!(artifact(&first).subject.digest, artifact(&second).subject.digest);
    }

    #[test]
    fn hits_in_several_dex_files_are_reported_per_file() {
        let apk = ZipBuilder::new()
            .deflated(MANIFEST, &testkit::manifest("com.example.app", "1", &[]))
            .stored("classes.dex", &DexBuilder::new().class("com.example.app.Main").finish())
            .deflated("classes2.dex", &DexBuilder::new().class("com.acme.tracker.A").finish())
            .stored_padded(
                "classes3.dex",
                &DexBuilder::new()
                    .class("com.acme.tracker.B")
                    .class("com.acme.tracker.C")
                    .string("collect.acme.example")
                    .finish(),
                3,
            )
            .finish();
        assert_eq!(
            edges(&scan(&apk, &tracker_pack())),
            [
                "AndroidDex android_class_prefix com.acme.tracker. 1 \
                 Some(\"com.acme.tracker.A\") classes2.dex ClassDefs",
                "AndroidDex android_class_prefix com.acme.tracker. 2 \
                 Some(\"com.acme.tracker.B\") classes3.dex ClassDefs",
                "AndroidDex dex_string collect.acme.example 1 None classes3.dex StringIds",
            ]
        );
    }

    /// A rule that asks for two different tokens.
    fn two_token_pack() -> Pack {
        let mut rule = rule(
            "sdk/tracker",
            "acme",
            &[
                (MatcherKind::DexString, "collect.acme.example", Boundary::Host),
                (MatcherKind::DexString, "config.acme.example", Boundary::Host),
            ],
        );
        rule.min_distinct.insert(MatcherKind::DexString, 2);
        pack_of(&["acme"], vec![rule])
    }

    fn apk_with_strings(dex_files: &[&[&str]]) -> Vec<u8> {
        let mut zip =
            ZipBuilder::new().deflated(MANIFEST, &testkit::manifest("com.example.app", "1", &[]));
        for (index, strings) in dex_files.iter().enumerate() {
            let mut dex = DexBuilder::new();
            for string in *strings {
                dex = dex.string(string);
            }
            let name = if index == 0 {
                String::from("classes.dex")
            } else {
                format!("classes{}.dex", index + 1)
            };
            zip = zip.deflated(&name, &dex.finish());
        }
        zip.finish()
    }

    /// Where the build cuts the code into DEX files is an accident, so a
    /// minimum of distinct tokens is counted over the package.
    #[test]
    fn the_distinct_token_minimum_is_counted_over_all_dex_files() {
        let pack = two_token_pack();
        let split = apk_with_strings(&[&["collect.acme.example"], &["config.acme.example"]]);
        assert_eq!(
            edges(&scan(&split, &pack)),
            [
                "AndroidDex dex_string collect.acme.example 1 None classes.dex StringIds",
                "AndroidDex dex_string config.acme.example 1 None classes2.dex StringIds",
            ]
        );
        // One token alone is below the minimum, however often it occurs.
        let alone = apk_with_strings(&[&["collect.acme.example"], &["a collect.acme.example b"]]);
        assert!(edges(&scan(&alone, &pack)).is_empty());
    }

    /// Design report, section 5.2 control 4, for a package: a string table
    /// that names eight companies is a list, however it is spread over DEX
    /// files. Class names say what the code is made of and stay evidence.
    #[test]
    fn the_breadth_guard_looks_at_the_strings_of_the_whole_package() {
        let hosts: Vec<String> = (0..8).map(|n| format!("collect.vendor-{n}.example")).collect();
        let entities: Vec<String> = (0..8).map(|n| format!("vendor-{n}")).collect();
        let mut rules: Vec<Rule> = (0..8)
            .map(|n| {
                rule(
                    &format!("sdk/vendor-{n}"),
                    &entities[n],
                    &[(MatcherKind::DexString, hosts[n].as_str(), Boundary::Host)],
                )
            })
            .collect();
        rules.push(rule(
            "sdk/vendor-code",
            "vendor-0",
            &[(MatcherKind::AndroidClassPrefix, "com.vendor.", Boundary::Prefix)],
        ));
        let entity_ids: Vec<&str> = entities.iter().map(String::as_str).collect();
        let pack = pack_of(&entity_ids, rules);
        let names = |range: std::ops::Range<usize>| -> Vec<&str> {
            hosts[range].iter().map(String::as_str).collect()
        };

        // Seven companies: every string is evidence.
        let seven = apk_with_strings(&[&names(0..4)[..], &names(4..7)[..]]);
        assert_eq!(edges(&scan(&seven, &pack)).len(), 7);

        // Eight, four in each file: none is.
        let (first, second) = (names(0..4), names(4..8));
        let eight = ZipBuilder::new()
            .deflated(MANIFEST, &testkit::manifest("com.example.app", "1", &[]))
            .deflated("classes.dex", &{
                let mut dex = DexBuilder::new().class("com.vendor.Sdk");
                for name in &first {
                    dex = dex.string(name);
                }
                dex.finish()
            })
            .deflated("classes2.dex", &{
                let mut dex = DexBuilder::new();
                for name in &second {
                    dex = dex.string(name);
                }
                dex.finish()
            })
            .finish();
        assert_eq!(
            edges(&scan(&eight, &pack)),
            ["AndroidDex android_class_prefix com.vendor. 1 Some(\"com.vendor.Sdk\") classes.dex \
              ClassDefs"]
        );
        assert!(coverage(&scan(&seven, &pack)).is_empty());
        assert_eq!(coverage(&scan(&eight, &pack)), ["Unrecognized NamesMany - None 1"]);
    }

    /// An app that ships the code of seven companies and names an eighth
    /// only in its strings: the eighth is not named, and a note says that
    /// the strings were set aside.
    #[test]
    fn a_company_named_only_among_many_in_the_strings_leaves_a_note() {
        let entities: Vec<String> = (0..8).map(|n| format!("vendor-{n}")).collect();
        let hosts: Vec<String> = (0..8).map(|n| format!("collect.vendor-{n}.example")).collect();
        let classes: Vec<String> = (0..8).map(|n| format!("com.vendor{n}.")).collect();
        let rules = (0..8)
            .map(|n| {
                rule(
                    &format!("sdk/vendor-{n}"),
                    &entities[n],
                    &[
                        (MatcherKind::DexString, hosts[n].as_str(), Boundary::Host),
                        (MatcherKind::AndroidClassPrefix, classes[n].as_str(), Boundary::Prefix),
                    ],
                )
            })
            .collect();
        let entity_ids: Vec<&str> = entities.iter().map(String::as_str).collect();
        let pack = pack_of(&entity_ids, rules);
        let mut dex = DexBuilder::new();
        for host in &hosts {
            dex = dex.string(host);
        }
        for class in &classes[..7] {
            dex = dex.class(&format!("{class}Sdk"));
        }
        let apk = ZipBuilder::new()
            .deflated(MANIFEST, &testkit::manifest("com.example.app", "1", &[]))
            .deflated("classes.dex", &dex.finish())
            .finish();
        let records = scan(&apk, &pack);
        let found = edges(&records);
        assert_eq!(found.len(), 7, "{found:?}");
        assert!(found.iter().all(|edge| edge.contains("android_class_prefix")), "{found:?}");
        assert_eq!(coverage(&records), ["Unrecognized NamesMany - None 1"]);
    }

    #[test]
    fn the_dex_files_android_loads_are_told_from_the_rest_by_name() {
        for (name, number) in [
            ("classes.dex", Some(1)),
            ("classes2.dex", Some(2)),
            ("classes10.dex", Some(10)),
            ("classes4294967295.dex", Some(u32::MAX)),
            ("classes1.dex", None),
            ("classes0.dex", None),
            ("classes02.dex", None),
            ("classes4294967296.dex", None),
            ("classes-2.dex", None),
            ("classes2.DEX", None),
            ("Classes.dex", None),
            ("assets/classes.dex", None),
            ("classes.dex/x", None),
        ] {
            assert_eq!(dex_number(name), number, "{name}");
        }
    }

    #[test]
    fn dex_files_android_does_not_load_are_counted_not_read() {
        let tracker = tracker_dex();
        let apk = ZipBuilder::new()
            .deflated(MANIFEST, &testkit::manifest("com.example.app", "1", &[]))
            .deflated("classes.dex", &DexBuilder::new().class("com.example.app.Main").finish())
            .deflated("assets/payload.dex", &tracker)
            .deflated("classes1.dex", &tracker)
            .finish();
        let records = scan(&apk, &tracker_pack());
        assert!(edges(&records).is_empty());
        assert_eq!(coverage(&records), ["Skipped UnsupportedFormat - None 2"]);
    }

    #[test]
    fn a_package_without_a_manifest_is_reported_and_still_scanned() {
        let apk = ZipBuilder::new().deflated("classes.dex", &tracker_dex()).finish();
        let records = scan(&apk, &tracker_pack());
        let artifact = artifact(&records);
        assert_eq!(artifact.subject.id, UNIDENTIFIED);
        assert_eq!(artifact.subject.version, None);
        assert_eq!(edges(&records).len(), 2);
        assert_eq!(coverage(&records), ["Unrecognized ParseError AndroidManifest.xml None 1"]);
    }

    #[test]
    fn a_manifest_that_does_not_parse_or_names_no_package_is_reported() {
        let pack = tracker_pack();
        let damaged = ZipBuilder::new().stored(MANIFEST, b"<manifest/>").finish();
        let records = scan(&damaged, &pack);
        assert_eq!(artifact(&records).subject.id, UNIDENTIFIED);
        assert_eq!(coverage(&records), ["Unrecognized ParseError AndroidManifest.xml None 1"]);

        let nameless = testkit::AxmlBuilder::new()
            .start(
                "manifest",
                &[testkit::Attr::int(testkit::ANDROID_VERSION_CODE, "versionCode", 42)],
            )
            .end()
            .finish();
        let records = scan(&ZipBuilder::new().stored(MANIFEST, &nameless).finish(), &pack);
        let artifact = artifact(&records);
        assert_eq!(artifact.subject.id, UNIDENTIFIED);
        // The build number is not a version name and does not stand in.
        assert_eq!(artifact.subject.version, None);
        assert_eq!(coverage(&records), ["Unrecognized ParseError AndroidManifest.xml None 1"]);
    }

    /// A manifest whose application label points at the string resource
    /// `label`.
    fn labelled_manifest(label: u32) -> Vec<u8> {
        testkit::AxmlBuilder::new()
            .start("manifest", &[testkit::Attr::plain("package", "com.example.app")])
            .start(
                "application",
                &[testkit::Attr::reference(testkit::ANDROID_LABEL, "label", label)],
            )
            .end()
            .end()
            .finish()
    }

    #[test]
    fn the_name_a_label_points_at_is_read_from_the_resource_table() {
        const LABEL: u32 = 0x7f0f_0001;
        let table = testkit::ArscBuilder::new()
            .string(LABEL, &[(None, "Example App"), (Some(*b"de"), "Beispiel")])
            .finish();
        let pack = tracker_pack();
        // The table may come before or after the manifest in the archive.
        let after = ZipBuilder::new()
            .deflated(MANIFEST, &labelled_manifest(LABEL))
            .stored(RESOURCES, &table)
            .finish();
        let before = ZipBuilder::new()
            .stored(RESOURCES, &table)
            .deflated(MANIFEST, &labelled_manifest(LABEL))
            .finish();
        for apk in [after, before] {
            let records = scan(&apk, &pack);
            assert_eq!(artifact(&records).facts.name.as_deref(), Some("Example App"));
            assert_eq!(coverage(&records), Vec::<String>::new());
        }

        // Each case below in both orders: a table read after the manifest
        // is looked up as it is read, one read before it is kept whole.
        let both = |manifest: &[u8], table: &[u8]| {
            [
                ZipBuilder::new().deflated(MANIFEST, manifest).stored(RESOURCES, table).finish(),
                ZipBuilder::new().stored(RESOURCES, table).deflated(MANIFEST, manifest).finish(),
            ]
        };

        // A label the table does not hold is no name, and no gap.
        for apk in both(&labelled_manifest(0x7f0f_0009), &table) {
            let records = scan(&apk, &pack);
            assert_eq!(artifact(&records).facts.name, None);
            assert_eq!(coverage(&records), Vec::<String>::new());
        }

        // Without a table there is no name either.
        let apk = ZipBuilder::new().deflated(MANIFEST, &labelled_manifest(LABEL)).finish();
        assert_eq!(artifact(&scan(&apk, &pack)).facts.name, None);

        // A table that cannot be read for the name is a gap, and the rest
        // of the package is still reported.
        for apk in both(&labelled_manifest(LABEL), b"not a resource table") {
            let records = scan(&apk, &pack);
            assert_eq!(artifact(&records).subject.id, "com.example.app");
            assert_eq!(artifact(&records).facts.name, None);
            assert_eq!(coverage(&records), ["Unrecognized ParseError resources.arsc None 1"]);
        }

        // A manifest that names the app in text needs nothing of a table,
        // even one that cannot be read.
        let named = testkit::manifest("com.example.app", "1.0", &[]);
        for apk in both(&named, b"not a resource table") {
            assert_eq!(coverage(&scan(&apk, &pack)), Vec::<String>::new());
        }
    }

    /// A resource table that is over its budget or cannot be inflated is a
    /// gap when the manifest points at the name in it, and none when the
    /// manifest needs nothing from it.
    #[test]
    fn a_table_not_read_is_a_gap_only_when_the_name_needs_it() {
        let pack = tracker_pack();
        const OVER: u32 = android_resources::MAX_BYTES as u32 + 1;
        type AddTable = fn(ZipBuilder) -> ZipBuilder;
        let tables: [(AddTable, String); 2] = [
            (
                |zip| zip.raw(RESOURCES, 0, 0, b"x", OVER),
                format!("Skipped OverBudget resources.arsc Some({OVER}) 1"),
            ),
            (
                |zip| zip.raw(RESOURCES, 8, 0, b"\xff\xff\xff\xff", 16),
                String::from("Unrecognized ParseError resources.arsc None 1"),
            ),
        ];
        for (table, gap) in tables {
            let labelled =
                table(ZipBuilder::new().deflated(MANIFEST, &labelled_manifest(0x7f0f_0001)))
                    .finish();
            let records = scan(&labelled, &pack);
            assert_eq!(artifact(&records).facts.name, None);
            assert_eq!(coverage(&records), [gap.as_str()]);

            let unlabelled = table(ZipBuilder::new().deflated(MANIFEST, &tracker_manifest()))
                .stored("classes.dex", &tracker_dex())
                .finish();
            let records = scan(&unlabelled, &pack);
            assert_eq!(artifact(&records).subject.id, "com.example.app");
            assert_eq!(coverage(&records), Vec::<String>::new(), "{gap}");
        }
    }

    /// The tracker's manifest in the protocol buffer form of a bundle.
    fn tracker_bundle_manifest(label: Option<u32>) -> Vec<u8> {
        let application: Vec<testkit::Attr> = label
            .map(|id| testkit::Attr::reference(testkit::ANDROID_LABEL, "label", id))
            .into_iter()
            .collect();
        testkit::ProtoXml::new()
            .start(
                "manifest",
                &[
                    testkit::Attr::android(testkit::ANDROID_VERSION_NAME, "versionName", "1.2.3"),
                    testkit::Attr::plain("package", "com.example.app"),
                ],
            )
            .start(
                "uses-permission",
                &[testkit::Attr::android(
                    testkit::ANDROID_NAME,
                    "name",
                    "android.permission.CAMERA",
                )],
            )
            .end()
            .start("application", &application)
            .start("activity", &[testkit::Attr::android(testkit::ANDROID_NAME, "name", ".Main")])
            .end()
            .start(
                "service",
                &[testkit::Attr::android(
                    testkit::ANDROID_NAME,
                    "name",
                    "com.acme.tracker.UploadService",
                )],
            )
            .end()
            .end()
            .end()
            .finish()
    }

    /// The tracker package as an app bundle.
    fn tracker_bundle() -> Vec<u8> {
        let table =
            testkit::ProtoResources::new().string(0x7f0f_0001, &[(None, "Example App")]).finish();
        ZipBuilder::new()
            .stored("BundleConfig.pb", b"")
            .deflated(BUNDLE_MANIFEST, &tracker_bundle_manifest(Some(0x7f0f_0001)))
            .stored(BUNDLE_RESOURCES, &table)
            .deflated("base/dex/classes.dex", &tracker_dex())
            .stored("base/root/acme-tracker.properties", b"version=1.0\n")
            .deflated("base/res/layout/main.xml", b"<layout/>")
            .stored("BUNDLE-METADATA/com.android.tools.build.obfuscation/proguard.map", b"")
            .finish()
    }

    /// An app bundle is read from its module folders, with the same
    /// witnesses as the APK it stands for and the records naming the
    /// entries of the bundle.
    #[test]
    fn an_app_bundle_is_read_like_the_apk_it_stands_for() {
        let pack = tracker_pack();
        let bundle = scan(&tracker_bundle(), &pack);
        let artifact = artifact(&bundle);
        assert_eq!(artifact.subject.id, "com.example.app");
        assert_eq!(artifact.subject.version.as_deref(), Some("1.2.3"));
        assert_eq!(artifact.facts.name.as_deref(), Some("Example App"));
        assert_eq!(coverage(&bundle), Vec::<String>::new());
        assert_eq!(
            edges(&bundle),
            [
                "AndroidApk apk_file acme-tracker.properties 1 \
                 Some(\"acme-tracker.properties\") base/root/acme-tracker.properties ZipEntries",
                "AndroidDex android_class_prefix com.acme.tracker. 2 \
                 Some(\"com.acme.tracker.Tracker\") base/dex/classes.dex ClassDefs",
                "AndroidDex dex_string collect.acme.example 1 None base/dex/classes.dex StringIds",
                "AndroidManifest android_permission android.permission.CAMERA 1 None \
                 base/manifest/AndroidManifest.xml Permissions",
                "AndroidManifest manifest_component com.acme.tracker.UploadService 1 \
                 Some(\"com.acme.tracker.UploadService\") base/manifest/AndroidManifest.xml \
                 Components",
            ]
        );

        // The same witnesses as the APK, record for record, but for where
        // each is.
        let apk = scan(&tracker_apk(), &pack);
        let without_place = |records: &[Record]| -> Vec<String> {
            edges(records)
                .into_iter()
                .filter(|edge| !edge.contains("android_permission"))
                .map(|edge| edge.split(' ').take(4).collect::<Vec<_>>().join(" "))
                .collect()
        };
        assert_eq!(without_place(&bundle), without_place(&apk));
    }

    /// The code of every module is read; the manifest of a module other
    /// than the base one is counted, not read.
    #[test]
    fn a_bundle_s_modules_are_read_for_their_code_the_base_one_first() {
        let pack = tracker_pack();
        let feature = DexBuilder::new().string("https://collect.acme.example/").finish();
        let bundle = ZipBuilder::new()
            .deflated("feature/dex/classes.dex", &feature)
            .deflated("feature/manifest/AndroidManifest.xml", &tracker_bundle_manifest(None))
            .deflated("feature/dex/extra.dex", &feature)
            .deflated(BUNDLE_MANIFEST, &tracker_bundle_manifest(None))
            .deflated("base/dex/classes2.dex", &tracker_dex())
            .finish();
        let records = scan(&bundle, &pack);
        let places: Vec<String> = edges(&records)
            .into_iter()
            .filter(|edge| edge.starts_with("AndroidDex dex_string"))
            .collect();
        assert_eq!(
            places,
            [
                "AndroidDex dex_string collect.acme.example 1 None base/dex/classes2.dex StringIds",
                "AndroidDex dex_string collect.acme.example 1 None feature/dex/classes.dex \
                 StringIds",
            ]
        );
        assert_eq!(coverage(&records), ["Skipped UnsupportedFormat - None 2"]);
        assert_eq!(artifact(&records).facts.name, None);
    }

    /// What decides the layout is the directory: a manifest at the root
    /// makes an APK whatever else the archive holds, and a bundle without
    /// its manifest is reported under the bundle's name for it.
    #[test]
    fn the_layout_comes_from_the_directory_and_a_missing_manifest_is_reported() {
        let pack = tracker_pack();
        let both = ZipBuilder::new()
            .deflated(MANIFEST, &tracker_manifest())
            .deflated(BUNDLE_MANIFEST, b"not read")
            .finish();
        let records = scan(&both, &pack);
        assert_eq!(artifact(&records).subject.id, "com.example.app");
        assert_eq!(coverage(&records), Vec::<String>::new());

        let damaged = ZipBuilder::new().deflated(BUNDLE_MANIFEST, b"\x0f").finish();
        let records = scan(&damaged, &pack);
        assert_eq!(artifact(&records).subject.id, UNIDENTIFIED);
        assert_eq!(
            coverage(&records),
            ["Unrecognized ParseError base/manifest/AndroidManifest.xml None 1"]
        );
    }

    #[test]
    fn the_name_of_an_entry_of_a_bundle_in_an_apk() {
        assert_eq!(apk_twin("base/root/billing.properties"), Some("billing.properties"));
        assert_eq!(apk_twin("base/root/META-INF/x.version"), Some("META-INF/x.version"));
        assert_eq!(apk_twin("base/lib/arm64-v8a/libsentry.so"), Some("lib/arm64-v8a/libsentry.so"));
        assert_eq!(apk_twin("feature/assets/a.json"), Some("assets/a.json"));
        for none in [
            "BundleConfig.pb",
            "META-INF/BNDLTOOL.RSA",
            "BUNDLE-METADATA/x/y",
            "base/manifest/AndroidManifest.xml",
            "base/dex/classes.dex",
            "base/resources.pb",
            "base/native.pb",
            "/root/x",
        ] {
            assert_eq!(apk_twin(none), None, "{none}");
        }
        assert_eq!(bundle_dex("base/dex/classes.dex"), Some(("base", 1)));
        assert_eq!(bundle_dex("feature/dex/classes12.dex"), Some(("feature", 12)));
        assert_eq!(bundle_dex("base/dex/other.dex"), None);
        assert_eq!(bundle_dex("base/classes.dex"), None);
    }

    #[test]
    fn hostile_text_in_the_manifest_is_cleaned_before_it_enters_a_record() {
        let manifest = testkit::AxmlBuilder::new()
            .start(
                "manifest",
                &[
                    testkit::Attr::plain("package", "com.example\u{202e}evil\n"),
                    testkit::Attr::android(
                        testkit::ANDROID_VERSION_NAME,
                        "versionName",
                        &"9".repeat(500),
                    ),
                ],
            )
            .start(
                "application",
                &[testkit::Attr::android(testkit::ANDROID_LABEL, "label", "A\u{7}pp")],
            )
            .end()
            .end()
            .finish();
        let records =
            scan(&ZipBuilder::new().deflated(MANIFEST, &manifest).finish(), &tracker_pack());
        let artifact = artifact(&records);
        assert_eq!(artifact.subject.id, "com.example\u{fffd}evil\u{fffd}");
        assert_eq!(
            artifact.subject.version.as_ref().map(String::len),
            Some(text::MAX_VERSION_BYTES)
        );
        assert_eq!(artifact.facts.name.as_deref(), Some("A\u{fffd}pp"));
    }

    #[test]
    fn a_damaged_dex_file_yields_a_coverage_record_and_no_evidence() {
        let pack = tracker_pack();
        let manifest = testkit::manifest("com.example.app", "1", &[]);
        let good = tracker_dex();

        // A class definition that points past the type table. The classes
        // before it were read, and still nothing is drawn from the file.
        let mut dangling = good.clone();
        let class_defs = u32::from_le_bytes(dangling[0x64..0x68].try_into().unwrap()) as usize;
        dangling[class_defs + 64..class_defs + 68].copy_from_slice(&9999u32.to_le_bytes());
        // A file of a version this build cannot read.
        let mut container = good.clone();
        container[4..7].copy_from_slice(b"041");

        for (dex, expected) in [
            (&dangling[..], "Unrecognized ParseError classes2.dex None 1"),
            (&b"not a dex file"[..], "Unrecognized ParseError classes2.dex None 1"),
            (&container[..], "Skipped UnsupportedFormat classes2.dex None 1"),
        ] {
            let apk = ZipBuilder::new()
                .deflated(MANIFEST, &manifest)
                .deflated("classes.dex", &good)
                .deflated("classes2.dex", dex)
                .finish();
            let records = scan(&apk, &pack);
            assert_eq!(coverage(&records), [expected]);
            // The sound file is still evidence.
            let edges = edges(&records);
            assert_eq!(edges.len(), 2, "{edges:?}");
            assert!(edges.iter().all(|edge| edge.contains(" classes.dex ")), "{edges:?}");
        }
    }

    #[test]
    fn entries_the_collector_cannot_inflate_are_reported_by_reason() {
        let pack = tracker_pack();
        let dex = tracker_dex();
        let deflated = miniz_dex(&dex);
        let size = dex.len() as u32;
        for (entry, expected) in [
            // A compression method Android has no reader for either: the
            // code loader refuses it, so ART does not load the file.
            (
                ZipBuilder::new().raw("classes.dex", 93, 0, &deflated, size),
                "Skipped UnsupportedFormat",
            ),
            (ZipBuilder::new().raw("classes.dex", 99, 0, &dex, size), "Skipped UnsupportedFormat"),
            // Marked encrypted, and it is: the stream does not inflate.
            (
                ZipBuilder::new().raw("classes.dex", 8, 1, &deflated[1..], size),
                "Unrecognized ParseError",
            ),
            // A stream that is cut short.
            (
                ZipBuilder::new().raw("classes.dex", 8, 0, &deflated[..deflated.len() / 2], size),
                "Unrecognized ParseError",
            ),
            // A stream that inflates to more than the entry declares.
            (
                ZipBuilder::new().raw("classes.dex", 8, 0, &deflated, size - 1),
                "Unrecognized ParseError",
            ),
            // A stored entry whose two sizes disagree.
            (ZipBuilder::new().raw("classes.dex", 0, 0, &dex, size - 1), "Unrecognized ParseError"),
        ] {
            let apk = entry.deflated(MANIFEST, &tracker_manifest()).finish();
            let records = scan(&apk, &pack);
            assert_eq!(coverage(&records), [format!("{expected} classes.dex None 1")]);
            // The manifest is still read.
            assert_eq!(edges(&records).len(), 1);
        }
    }

    /// The tracker's manifest, asking for the camera too.
    fn tracker_manifest_with_permission() -> Vec<u8> {
        testkit::AxmlBuilder::new()
            .start(
                "manifest",
                &[
                    testkit::Attr::android(testkit::ANDROID_VERSION_NAME, "versionName", "1.2.3"),
                    testkit::Attr::plain("package", "com.example.app"),
                ],
            )
            .start(
                "uses-permission",
                &[testkit::Attr::android(
                    testkit::ANDROID_NAME,
                    "name",
                    "android.permission.CAMERA",
                )],
            )
            .end()
            .start("application", &[])
            .start(
                "service",
                &[testkit::Attr::android(
                    testkit::ANDROID_NAME,
                    "name",
                    "com.acme.tracker.UploadService",
                )],
            )
            .end()
            .end()
            .end()
            .finish()
    }

    /// The tracker package with its manifest and its DEX file written the
    /// way given: `(method, flags, data, declared)`.
    fn tampered_apk(
        manifest: impl FnOnce(&[u8]) -> (u16, u16, Vec<u8>),
        dex: impl FnOnce(&[u8]) -> (u16, u16, Vec<u8>),
    ) -> Vec<u8> {
        let (manifest_bytes, dex_bytes) = (tracker_manifest_with_permission(), tracker_dex());
        let (manifest_method, manifest_flags, manifest_data) = manifest(&manifest_bytes);
        let (dex_method, dex_flags, dex_data) = dex(&dex_bytes);
        ZipBuilder::new()
            .raw(
                MANIFEST,
                manifest_method,
                manifest_flags,
                &manifest_data,
                manifest_bytes.len() as u32,
            )
            .raw("classes.dex", dex_method, dex_flags, &dex_data, dex_bytes.len() as u32)
            .finish()
    }

    /// Security review M3, with the tricks of BadPack, SoumniBot and Konfety:
    /// Android installs a package whose manifest is marked encrypted or
    /// stored under a method no reader knows, and loads a DEX file marked
    /// encrypted. The scan reads all three, so the app's identity, the
    /// permissions it asks for and the SDKs in its code are not hidden.
    #[test]
    fn the_tricks_android_reads_through_hide_nothing_from_the_scan() {
        let pack = tracker_pack();
        let deflated = |bytes: &[u8]| (8, 0, miniz_dex(bytes));
        let marked = |bytes: &[u8]| (8, 1, miniz_dex(bytes));
        let method_99 = |bytes: &[u8]| (99, 0, bytes.to_vec());
        let honest = scan(&tampered_apk(deflated, deflated), &pack);
        assert_eq!(artifact(&honest).subject.id, "com.example.app");
        assert_eq!(coverage(&honest), Vec::<String>::new());
        assert_eq!(edges(&honest).len(), 4, "{:?}", edges(&honest));

        for (case, apk) in [
            ("manifest stored under method 99", tampered_apk(method_99, deflated)),
            ("manifest marked encrypted", tampered_apk(marked, deflated)),
            ("DEX file marked encrypted", tampered_apk(deflated, marked)),
            ("both marked encrypted", tampered_apk(marked, marked)),
        ] {
            let records = scan(&apk, &pack);
            let artifact = artifact(&records);
            assert_eq!(artifact.subject.id, "com.example.app", "{case}");
            assert_eq!(artifact.subject.version.as_deref(), Some("1.2.3"), "{case}");
            assert_eq!(coverage(&records), Vec::<String>::new(), "{case}");
            assert_eq!(
                edges(&records)
                    .iter()
                    .map(|edge| edge.split(' ').take(3).collect::<Vec<_>>().join(" "))
                    .collect::<Vec<_>>(),
                [
                    "AndroidDex android_class_prefix com.acme.tracker.",
                    "AndroidDex dex_string collect.acme.example",
                    "AndroidManifest android_permission android.permission.CAMERA",
                    "AndroidManifest manifest_component com.acme.tracker.UploadService",
                ],
                "{case}"
            );
        }

        // A DEX file under a method the code loader does not know is not
        // loaded by Android either, and stays a gap.
        let records = scan(&tampered_apk(deflated, method_99), &pack);
        assert_eq!(artifact(&records).subject.id, "com.example.app");
        assert_eq!(coverage(&records), ["Skipped UnsupportedFormat classes.dex None 1"]);
    }

    /// SoumniBot stores its manifest under an unknown method and declares it
    /// longer than its bytes; Android reads the declared length, which runs
    /// into the next entry, and parses the manifest from it. The entry after
    /// the manifest is still its own entry, and its code is still read.
    #[test]
    fn a_manifest_declared_longer_than_it_is_hides_no_code_after_it() {
        let pack = tracker_pack();
        let (manifest, dex) = (tracker_manifest_with_permission(), tracker_dex());
        let apk = ZipBuilder::new()
            .raw(MANIFEST, 99, 0, &manifest, manifest.len() as u32 + 100)
            .raw("classes.dex", 8, 0, &miniz_dex(&dex), dex.len() as u32)
            .finish();
        let records = scan(&apk, &pack);
        assert_eq!(artifact(&records).subject.id, "com.example.app");
        assert_eq!(coverage(&records), Vec::<String>::new());
        assert_eq!(
            edges(&records)
                .iter()
                .map(|edge| edge.split(' ').take(3).collect::<Vec<_>>().join(" "))
                .collect::<Vec<_>>(),
            [
                "AndroidDex android_class_prefix com.acme.tracker.",
                "AndroidDex dex_string collect.acme.example",
                "AndroidManifest android_permission android.permission.CAMERA",
                "AndroidManifest manifest_component com.acme.tracker.UploadService",
            ]
        );
    }

    /// The resource table is read through the same loader as the manifest,
    /// so the app's name survives an unknown method too.
    #[test]
    fn a_resource_table_under_an_unknown_method_still_names_the_app() {
        let table =
            testkit::ArscBuilder::new().string(0x7f0f_0001, &[(None, "Example App")]).finish();
        let manifest = testkit::AxmlBuilder::new()
            .start(
                "manifest",
                &[
                    testkit::Attr::android(testkit::ANDROID_VERSION_NAME, "versionName", "1.2.3"),
                    testkit::Attr::plain("package", "com.example.app"),
                ],
            )
            .start(
                "application",
                &[testkit::Attr::reference(testkit::ANDROID_LABEL, "label", 0x7f0f_0001)],
            )
            .end()
            .end()
            .finish();
        for method in [0, 12, 99] {
            let apk = ZipBuilder::new()
                .deflated(MANIFEST, &manifest)
                .raw(RESOURCES, method, 0, &table, table.len() as u32)
                .finish();
            let records = scan(&apk, &tracker_pack());
            assert_eq!(artifact(&records).facts.name.as_deref(), Some("Example App"), "{method}");
            assert_eq!(coverage(&records), Vec::<String>::new(), "{method}");
        }
    }

    /// The bytes of `content` as a raw DEFLATE stream, through a zip entry.
    fn miniz_dex(content: &[u8]) -> Vec<u8> {
        let archive = ZipBuilder::new().deflated("x", content).finish();
        let end = zip::locate(&archive, archive.len() as u64).unwrap();
        let start = end.directory_offset as usize;
        let entries = zip::directory(&archive[start..start + end.directory_bytes], &end).unwrap();
        zip::data(&entries[0], &archive).unwrap().to_vec()
    }

    /// The inflate budget (design report, section 4.8). The sizes are what
    /// the directory declares, so nothing is read or inflated to find out.
    #[test]
    fn entries_over_a_byte_budget_are_set_aside_with_their_declared_size() {
        let pack = tracker_pack();
        let small = tracker_dex();
        let entry_budget = MAX_ENTRY_BYTES as u32;
        let manifest_budget = android_manifest::MAX_BYTES as u32;

        // One entry over the per-entry budget, by its inflated size and by
        // its stored size.
        let apk = ZipBuilder::new()
            .raw(MANIFEST, 8, 0, b"", manifest_budget + 1)
            .deflated("classes.dex", &small)
            .raw("classes2.dex", 8, 0, b"tiny", entry_budget + 1)
            .raw("classes3.dex", 8, 0, b"tiny", entry_budget)
            .finish();
        let records = scan(&apk, &pack);
        assert_eq!(
            coverage(&records),
            [
                format!("Skipped OverBudget AndroidManifest.xml Some({}) 1", manifest_budget + 1),
                format!("Skipped OverBudget classes2.dex Some({}) 1", entry_budget + 1),
                // Within budget as declared, so it was read, and it is not
                // what it declares.
                String::from("Unrecognized ParseError classes3.dex None 1"),
            ]
        );
        assert_eq!(edges(&records).len(), 2, "the sound DEX file is still evidence");

        // The package budget is on the sum, in reading order: with the
        // manifest, three entries of 256 MiB fit in 1 GiB and the fourth
        // does not. A small file after it still fits, and is read.
        let mut zip = ZipBuilder::new().deflated(MANIFEST, &tracker_manifest());
        for name in ["classes.dex", "classes2.dex", "classes3.dex", "classes4.dex"] {
            zip = zip.raw(name, 8, 0, b"tiny", entry_budget);
        }
        let records = scan(&zip.deflated("classes5.dex", &small).finish(), &pack);
        assert_eq!(
            coverage(&records),
            [
                format!("Skipped OverBudget classes4.dex Some({entry_budget}) 1"),
                String::from("Unrecognized ParseError classes.dex None 1"),
                String::from("Unrecognized ParseError classes2.dex None 1"),
                String::from("Unrecognized ParseError classes3.dex None 1"),
            ]
        );
        assert_eq!(edges(&records).len(), 3, "the manifest and the last DEX file");
    }

    /// A DEX entry whose header decides what it holds is inflated into a
    /// window rather than whole. Whatever the header says, and whether or
    /// not the stream is sound, the records are those of reading the same
    /// bytes whole: here, stored, which is always read whole.
    #[test]
    fn a_dex_file_its_header_decides_gives_what_reading_it_whole_gives() {
        const LARGE: usize = 1 << 20;
        let pack = tracker_pack();
        let padded = |mut dex: Vec<u8>| {
            dex.resize(LARGE, 0);
            dex
        };
        let empty = padded(DexBuilder::new().finish());
        let mut version_41 = empty.clone();
        version_41[4..7].copy_from_slice(b"041");
        let mut swapped = empty.clone();
        swapped[0x28..0x2c].copy_from_slice(&0x7856_3412u32.to_le_bytes());
        let mut strings_outside = empty.clone();
        strings_outside[0x38..0x40].copy_from_slice(&[1, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f]);
        let cases: [(&str, Vec<u8>); 6] = [
            ("zeros", vec![0; LARGE]),
            ("an empty file", empty),
            ("version 041", version_41),
            ("byte-swapped", swapped),
            ("a table outside the file", strings_outside),
            ("classes and strings", padded(tracker_dex())),
        ];
        for (case, dex) in &cases {
            let whole = ZipBuilder::new()
                .deflated(MANIFEST, &tracker_manifest())
                .stored("classes.dex", dex)
                .finish();
            let windowed = ZipBuilder::new()
                .deflated(MANIFEST, &tracker_manifest())
                .deflated("classes.dex", dex)
                .finish();
            let (whole, windowed) = (scan(&whole, &pack), scan(&windowed, &pack));
            assert_eq!(coverage(&windowed), coverage(&whole), "{case}");
            assert_eq!(edges(&windowed), edges(&whole), "{case}");
        }
        // The stream decides first: one that inflates to more or to less
        // than it declares is refused, whatever its header says.
        let stream = miniz_dex(&cases[1].1);
        for declared in [LARGE - 1, LARGE + 1] {
            let apk = ZipBuilder::new()
                .deflated(MANIFEST, &tracker_manifest())
                .raw("classes.dex", 8, 0, &stream, declared as u32)
                .finish();
            assert_eq!(
                coverage(&scan(&apk, &pack)),
                ["Unrecognized ParseError classes.dex None 1"],
                "declared {declared}"
            );
        }
    }

    /// Sets where the directory says the local header of `name` is.
    fn move_entry(apk: &mut [u8], name: &str, offset: u32) {
        let end = zip::locate(apk, apk.len() as u64).unwrap();
        let mut at = end.directory_offset as usize;
        for _ in 0..end.entries {
            let length = |field: usize| {
                usize::from(u16::from_le_bytes([apk[at + field], apk[at + field + 1]]))
            };
            let (name_bytes, skip) = (length(28), length(30) + length(32));
            if &apk[at + 46..at + 46 + name_bytes] == name.as_bytes() {
                apk[at + 42..at + 46].copy_from_slice(&offset.to_le_bytes());
                return;
            }
            at += 46 + name_bytes + skip;
        }
        panic!("no entry named {name}");
    }

    fn offset_of(apk: &[u8], name: &str) -> u32 {
        let end = zip::locate(apk, apk.len() as u64).unwrap();
        let start = end.directory_offset as usize;
        let entries = zip::directory(&apk[start..start + end.directory_bytes], &end).unwrap();
        entries.iter().find(|entry| entry.name == name.as_bytes()).unwrap().offset
    }

    /// In a well-formed archive entries do not share bytes. Reading two
    /// that do would hold both in memory at once, so the one that starts
    /// later is refused, which also keeps a hostile directory from pointing
    /// a thousand entries at the same megabytes.
    #[test]
    fn of_two_entries_that_share_bytes_only_the_first_is_read() {
        let pack = tracker_pack();
        let apk = ZipBuilder::new()
            .deflated(MANIFEST, &tracker_manifest())
            .stored("classes.dex", &tracker_dex())
            .stored("classes2.dex", &tracker_dex())
            .stored("classes3.dex", &tracker_dex())
            .finish();
        let sound = scan(&apk, &pack);
        assert_eq!(coverage(&sound), [] as [&str; 0]);
        assert_eq!(edges(&sound).len(), 7);

        // The second DEX file is said to start inside the first, and the
        // third exactly where the first does.
        let first = offset_of(&apk, "classes.dex");
        let mut sharing = apk.clone();
        move_entry(&mut sharing, "classes2.dex", first + 40);
        move_entry(&mut sharing, "classes3.dex", first);
        let records = scan(&sharing, &pack);
        assert_eq!(
            coverage(&records),
            [
                "Unrecognized ParseError classes2.dex None 1",
                "Unrecognized ParseError classes3.dex None 1",
            ]
        );
        let edges = edges(&records);
        assert_eq!(edges.len(), 3, "{edges:?}");
        assert!(edges.iter().all(|edge| !edge.contains("classes2") && !edge.contains("classes3")));

        // Which of two is first is decided by where they start, not by
        // their names: here the manifest is said to start inside a DEX file.
        let mut sharing = apk.clone();
        move_entry(&mut sharing, MANIFEST, first + 40);
        let records = scan(&sharing, &pack);
        assert_eq!(coverage(&records), ["Unrecognized ParseError AndroidManifest.xml None 1"]);
        assert_eq!(artifact(&records).subject.id, UNIDENTIFIED);
        assert_eq!(edges_of(&records, "classes").len(), 6);
    }

    fn edges_of(records: &[Record], file_prefix: &str) -> Vec<String> {
        edges(records)
            .into_iter()
            .filter(|edge| edge.contains(&format!(" {file_prefix}")))
            .collect()
    }

    /// An entry is read as soon as the pass has gone over it. One whose
    /// data would run past the end of the file never is whole, and is read
    /// from what there is, which fails.
    #[test]
    fn an_entry_that_runs_past_the_end_of_the_file_is_reported() {
        let apk = ZipBuilder::new()
            .deflated(MANIFEST, &tracker_manifest())
            .stored("classes.dex", &tracker_dex())
            .finish();
        // The directory gives the entry four megabytes more than the
        // archive has for it, stored and inflated alike.
        let mut cut = apk.clone();
        let end = zip::locate(&apk, apk.len() as u64).unwrap();
        let sizes = end.directory_offset as usize + 46 + MANIFEST.len() + 20;
        let long = (tracker_dex().len() as u32 + 4_000_000).to_le_bytes();
        cut[sizes..sizes + 4].copy_from_slice(&long);
        cut[sizes + 4..sizes + 8].copy_from_slice(&long);
        let records = scan(&cut, &tracker_pack());
        assert_eq!(coverage(&records), ["Unrecognized ParseError classes.dex None 1"]);
        assert_eq!(edges(&records).len(), 1, "the manifest was read");
    }

    #[test]
    fn dex_files_past_the_count_budget_are_counted() {
        let dex = DexBuilder::new().finish();
        let mut zip = ZipBuilder::new().deflated(MANIFEST, &tracker_manifest());
        for number in 1..=MAX_DEX_FILES + 3 {
            let name = if number == 1 {
                String::from("classes.dex")
            } else {
                format!("classes{number}.dex")
            };
            zip = zip.stored(&name, &dex);
        }
        let records = scan(&zip.finish(), &tracker_pack());
        assert_eq!(coverage(&records), ["Skipped OverBudget - None 3"]);
    }

    #[test]
    fn entry_names_a_record_cannot_hold_are_counted() {
        let apk = ZipBuilder::new()
            .deflated(MANIFEST, &tracker_manifest())
            .stored("../../etc/passwd", b"x")
            .stored("/absolute", b"x")
            .stored("a//b", b"x")
            .stored("bell\u{7}", b"x")
            .stored("fine/name.txt", b"x")
            .finish();
        let records = scan(&apk, &tracker_pack());
        assert_eq!(coverage(&records), ["Unrecognized ParseError - None 4"]);
    }

    #[test]
    fn what_is_not_a_package_yields_a_coverage_record_under_its_own_hash() {
        let pack = tracker_pack();
        for (bytes, expected) in [
            (&b""[..], "Unrecognized ParseError - None 1"),
            (
                &b"just some text in a file named like a package"[..],
                "Unrecognized ParseError - None 1",
            ),
        ] {
            let records = scan(bytes, &pack);
            assert_eq!(records.len(), 2);
            assert_eq!(artifact(&records).subject.id, UNIDENTIFIED);
            assert_eq!(coverage(&records), [expected]);
        }

        // An archive with the 64-bit extension.
        let mut zip64 = tracker_apk();
        let at = zip64.len() - zip::END_RECORD_BYTES + 10;
        zip64[at..at + 2].copy_from_slice(&[0xff, 0xff]);
        let records = scan(&zip64, &pack);
        assert_eq!(coverage(&records), ["Skipped UnsupportedFormat - None 1"]);
        assert!(edges(&records).is_empty());

        // An archive with the same entry twice, which Android refuses.
        let twice = ZipBuilder::new()
            .deflated("classes.dex", &tracker_dex())
            .deflated("classes.dex", &DexBuilder::new().finish())
            .finish();
        let records = scan(&twice, &pack);
        assert_eq!(coverage(&records), ["Unrecognized ParseError - None 1"]);
        assert!(edges(&records).is_empty());
    }

    /// A reader over a file that is replaced, in place, after a number of
    /// reads.
    struct Changing<'a> {
        before: &'a [u8],
        after: &'a [u8],
        position: usize,
        reads_left: usize,
    }

    impl Read for Changing<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let file = if self.reads_left > 0 { self.before } else { self.after };
            self.reads_left = self.reads_left.saturating_sub(1);
            let rest = file.get(self.position..).unwrap_or_default();
            let count = rest.len().min(buffer.len());
            buffer[..count].copy_from_slice(&rest[..count]);
            self.position += count;
            Ok(count)
        }
    }

    impl Seek for Changing<'_> {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            let SeekFrom::Start(offset) = to else { return Err(io::ErrorKind::Unsupported.into()) };
            self.position = offset as usize;
            Ok(offset)
        }
    }

    /// Evidence comes only from bytes the digest covers. If the end of the
    /// file is not what the plan was made from, the package changed under
    /// the scanner, and it is not read. There is no moment at which a
    /// replacement gives a mix of the two files.
    #[test]
    fn a_package_that_changes_while_it_is_read_is_not_read() {
        let pack = tracker_pack();
        let matchers = Matchers::build(&pack).unwrap();
        let before = tracker_apk();
        // The same length, another directory: the tracker's file is renamed
        // and its DEX file is given another name, so a plan made from this
        // directory reads other entries.
        let after: Vec<u8> = {
            let mut bytes = before.clone();
            let at = bytes.windows(4).rposition(|window| window == b"acme").unwrap();
            bytes[at..at + 4].copy_from_slice(b"ACME");
            let at = bytes.windows(11).rposition(|window| window == b"classes.dex").unwrap();
            bytes[at..at + 11].copy_from_slice(b"classes.bin");
            bytes
        };
        assert_eq!(before.len(), after.len());

        let run = |reads_left: usize| {
            let mut reader = Changing { before: &before, after: &after, position: 0, reads_left };
            let mut buffer = vec![0; 64];
            scan_package(&mut reader, before.len() as u64, &mut buffer, &matchers)
                .map(|scanned| scanned.records)
        };

        // Never replaced, and replaced before the first read.
        let stable = run(usize::MAX).unwrap();
        assert_eq!(edges(&stable).len(), 4);
        let replaced = run(0).unwrap();
        assert_eq!(edges(&replaced).len(), 1, "only the manifest's edge is left");
        let digest_after = SubjectDigest::Sha256(Sha256Digest::of(&after));
        assert_eq!(artifact(&replaced).subject.digest, digest_after);

        // Replaced after any number of reads: the result is one file or the
        // other, whole, or the package is not read.
        let mut noticed = 0;
        for reads_left in 1..200 {
            match run(reads_left) {
                Ok(records) => assert!(
                    records == stable || records == replaced,
                    "a mix of two files after {reads_left} reads"
                ),
                Err(unread) => {
                    noticed += 1;
                    assert!(matches!(unread, Unread::Changed), "{unread:?}");
                }
            }
        }
        assert!(noticed > 10, "the replacement was noticed {noticed} times");

        // A file that grew, or shrank, is noticed too.
        let mut grown = before.clone();
        grown.extend_from_slice(b"more");
        let shrunk = &before[..before.len() - 1];
        for now in [&grown[..], shrunk, b"short"] {
            let mut buffer = vec![0; 64];
            let outcome =
                scan_package(&mut Cursor::new(now), before.len() as u64, &mut buffer, &matchers);
            assert!(matches!(outcome, Err(Unread::Changed)), "{} bytes", now.len());
        }
        // A caller with a reader of its own is told in words.
        let error = scan_reader(&mut Cursor::new(&grown), before.len() as u64, &matchers);
        assert_eq!(error.unwrap_err().to_string(), "the package changed while it was being read");
    }

    #[test]
    fn a_read_error_leaves_the_package_unread() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }
        }
        impl Seek for Failing {
            fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
                Ok(0)
            }
        }
        let pack = tracker_pack();
        let matchers = Matchers::build(&pack).unwrap();
        let mut buffer = vec![0; 64];
        let unread = scan_package(&mut Failing, 100, &mut buffer, &matchers).err().unwrap();
        assert!(matches!(unread, Unread::Refused(_)), "{unread:?}");
        assert_eq!(io::Error::from(unread).kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn a_region_agrees_with_a_window_wherever_they_overlap() {
        let region = Expected { offset: 10, bytes: b"0123456789" };
        // No overlap at all.
        assert!(region.agrees_with(0, b"abcdefghij"));
        assert!(region.agrees_with(20, b"abc"));
        // The window starts before, inside, and covers the region.
        assert!(region.agrees_with(8, b"xx0123"));
        assert!(!region.agrees_with(8, b"xx0193"));
        assert!(region.agrees_with(15, b"56789 and more"));
        assert!(!region.agrees_with(15, b"56780"));
        assert!(region.agrees_with(0, b"..........0123456789.........."));
        assert!(!region.agrees_with(0, b"..........012345678X.........."));
        assert!(region.agrees_with(19, b"9"));
        assert!(!region.agrees_with(19, b"8"));
    }

    /// Reading a file on disk, and what is made of one that cannot be read.
    #[test]
    fn a_package_on_disk_is_read_and_one_that_is_not_there_is_unread() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("tracker.apk"), tracker_apk()).unwrap();

        let pack = tracker_pack();
        let matchers = Matchers::build(&pack).unwrap();
        let Package::Scanned { records, bytes } = read(&dir.path().join("tracker.apk"), &matchers)
        else {
            panic!("a readable package was not read");
        };
        assert_eq!(bytes, tracker_apk().len() as u64);
        assert_eq!(edges(&records).len(), 4);

        let gone = dir.path().join("gone.apk");
        assert!(matches!(read(&gone, &matchers), Package::Unread));
        // A folder opens and then refuses to be read.
        assert!(matches!(read(dir.path(), &matchers), Package::Unread));
    }

    /// The one record about a package that was not read: no hash, the name
    /// of its file, and nothing about its content.
    #[test]
    fn an_unread_package_is_reported_by_the_name_of_its_file() {
        assert_eq!(
            unread_name(Path::new("/home/someone/Downloads/Some App 1.2.apk")),
            "Some App 1.2.apk"
        );
        // A name is hostile text like any other, and may be no text at all.
        assert_eq!(unread_name(Path::new("/tmp/a\u{1b}[2Jb.apk")), "a\u{fffd}[2Jb.apk");
        assert_eq!(unread_name(Path::new("/")), UNIDENTIFIED);
        let long = format!("/tmp/{}.apk", "n".repeat(300));
        assert!(unread_name(Path::new(&long)).len() <= text::MAX_ID_BYTES);

        let record = unread(String::from("locked.apk"), 2);
        record.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&record).unwrap(),
            serde_json::json!({
                "v": 1, "kind": "coverage", "collector": "android.apk",
                "subject": {
                    "kind": "app", "platform": "android", "id": "locked.apk", "digest": "unread"
                },
                "status": "skipped", "reason": "unreadable", "count": 2
            })
        );
    }
}
