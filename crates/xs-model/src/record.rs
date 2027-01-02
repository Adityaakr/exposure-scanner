//! The evidence record, version 1.
//!
//! Every collector emits this one format and every claim points at one or
//! more records, which keeps collectors, rules and reports independent of
//! each other. Six rules govern it (project spec, "Evidence format"):
//!
//! 1. The subject is an artifact, not an app name; its identity includes a
//!    digest of the file or bundle.
//! 2. There are two edge types: `channel` (app to SDK or domain) and `access`
//!    (app to permission or data category).
//! 3. The record id is the hash of the record's canonical JSON and is not
//!    stored inside it.
//! 4. Proof is a pointer a person can re-check by hand: a path, a name or a
//!    count. Never file contents.
//! 5. Minimal by construction: hosts only, no paths outside the artifact, no
//!    hardware ids.
//! 6. Derivation is pure.
//!
//! A channel edge points at an SDK, which a rule of the pack names, or at a
//! host the app's own files declare, such as its update feed. Only the host
//! is kept of a declared address, never the address itself. An access edge
//! points at a permission: one an app asks for, from the fixed list in
//! [`access`], or one a browser extension's manifest asks
//! for, from the fixed list in [`permission`].
//!
//! Besides edges there are two more kinds. An `artifact` record carries facts
//! about the subject itself. A `coverage` record says what was skipped or not
//! recognized, so that "nothing found" is never confused with "not looked at".

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::access;
use crate::canon::{self, CanonError};
use crate::carried::Carried;
use crate::digest::{DigestParseError, Sha256Digest, SubjectDigest};
use crate::matcher::MatcherKind;
use crate::path::RelPath;
use crate::permission::{self, ManifestKey, Permission};
use crate::serde_str::impl_serde_str;
use crate::text;

/// The id of a record: the SHA-256 of its canonical JSON, written
/// `sha256:<hex>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordId(Sha256Digest);

impl RecordId {
    /// The underlying digest.
    #[must_use]
    pub const fn digest(&self) -> &Sha256Digest {
        &self.0
    }
}

impl fmt::Display for RecordId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.0)
    }
}

impl FromStr for RecordId {
    type Err = DigestParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const EXPECTED: &str = "\"sha256:\" followed by 64 lowercase hex characters";
        text.strip_prefix("sha256:")
            .and_then(Sha256Digest::from_hex)
            .map(Self)
            .ok_or(DigestParseError::new(EXPECTED))
    }
}

impl_serde_str!(RecordId, "a record id such as \"sha256:…\"");

/// The record format version. Serializes as the number `1` and refuses to
/// read anything else, so a record from a future format is an error rather
/// than a silently misread one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct V1;

impl Serialize for V1 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(1)
    }
}

impl<'de> Deserialize<'de> for V1 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u64::deserialize(deserializer)? {
            1 => Ok(Self),
            other => Err(serde::de::Error::custom(format_args!(
                "unsupported format version {other}; this build reads version 1"
            ))),
        }
    }
}

/// One piece of evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Record {
    /// A link from a subject to an SDK, with the proof that supports it.
    Edge(EdgeRecord),
    /// Facts about the subject itself.
    Artifact(ArtifactRecord),
    /// Something that was skipped or not recognized.
    Coverage(CoverageRecord),
}

impl Record {
    /// The id of this record: the SHA-256 of its canonical JSON.
    ///
    /// # Errors
    ///
    /// Fails only if a count exceeds the canonical integer range.
    pub fn id(&self) -> Result<RecordId, CanonError> {
        Ok(RecordId(Sha256Digest::of(&canon::to_vec(self)?)))
    }

    /// The artifact this record is about.
    #[must_use]
    pub const fn subject(&self) -> &Subject {
        match self {
            Self::Edge(record) => &record.subject,
            Self::Artifact(record) => &record.subject,
            Self::Coverage(record) => &record.subject,
        }
    }

    /// Checks the invariants the type system does not express.
    ///
    /// Every record passes through here on its way into an
    /// [`EvidenceSet`](crate::EvidenceSet), whether a collector built it or it
    /// was read back from a report file.
    ///
    /// # Errors
    ///
    /// Returns the first violated invariant.
    pub fn validate(&self) -> Result<(), RecordError> {
        self.subject().validate()?;
        // What was not read is evidence of nothing, and was not looked at
        // and found wanting either.
        let read = self.subject().digest != SubjectDigest::Unread;
        // A browser is where extensions are looked for, not something that
        // is read and hashed itself.
        if read && self.subject().kind == SubjectKind::Browser {
            return Err(RecordError::BrowserSubject);
        }
        if read && self.subject().kind == SubjectKind::Folders {
            return Err(RecordError::FoldersSubject);
        }
        match self {
            Self::Coverage(record) if read || record.status == CoverageStatus::Skipped => {
                record.validate()
            }
            Self::Edge(record) if read => record.validate(),
            Self::Artifact(record) if read => record.validate(),
            Self::Edge(_) | Self::Artifact(_) | Self::Coverage(_) => {
                Err(RecordError::UnreadSubject)
            }
        }
    }
}

/// Why a record is not well formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// A text field is empty, over its length budget or holds a control
    /// character. The payload names the field.
    BadText(&'static str),
    /// The grade does not belong to the ladder of the edge type.
    GradeOffLadder,
    /// An edge to an SDK must be produced by the rule of that SDK, and an
    /// edge to a host by one of the built-in [`declared`] rules. An edge to
    /// a permission must be produced by the built-in rule of the place the
    /// app asks in, on a key that asks for that very permission.
    ObjectRuleMismatch,
    /// An access edge points at a permission and rests on a declaration of
    /// access. A channel edge points at an SDK or a host and rests on any
    /// other kind of witness. Nothing else is a link of either type.
    ObjectOffEdge,
    /// A proof read from an app's HTTP cache names the cache as its region,
    /// and no other proof does.
    RegionOffMatcher,
    /// Only the proof of a Native Messaging manifest says whether the
    /// browser and the extension are there.
    BadState,
    /// Only the proof of a vendor's request in an app's HTTP cache says what
    /// the requests carried, and its counts are of no more requests than
    /// were found.
    BadCarried,
    /// A count of zero says nothing was seen, which is not evidence.
    ZeroCount,
    /// A highest API level is only part of an Android permission, and is at
    /// least 1.
    BadMaxSdk,
    /// The record draws on the content of an artifact that was not read.
    /// About such a subject there can only be a `coverage` record that says
    /// it was skipped.
    UnreadSubject,
    /// The subject is a browser and carries a digest. A browser is not an
    /// artifact: the only record about one is a `coverage` record that says
    /// its extensions were not read.
    BrowserSubject,
    /// The subject is the folders outside the artifacts and carries a
    /// digest. They are not an artifact: the only record about them is a
    /// `coverage` record that says a folder there was not read.
    FoldersSubject,
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadText(field) => {
                write!(f, "field `{field}` is empty, too long or holds a control character")
            }
            Self::GradeOffLadder => f.write_str("grade does not belong to the edge type's ladder"),
            Self::ObjectRuleMismatch => f.write_str(
                "an edge to an SDK must name that SDK's rule as its rule, an edge to a host one \
                 of the built-in declaration rules, and an edge to a permission the built-in \
                 rule and a key that ask for that permission",
            ),
            Self::ObjectOffEdge => f.write_str(
                "an access edge points at a permission and rests on a declaration of access, and \
                 a channel edge points at an SDK or a host and rests on any other witness",
            ),
            Self::RegionOffMatcher => f.write_str(
                "a proof read outside the artifact names a region outside it, a proof read \
                 from an app's HTTP cache the region `http_cache`, and no other proof does",
            ),
            Self::BadState => {
                f.write_str("only the proof of a Native Messaging manifest has a state")
            }
            Self::BadCarried => f.write_str(
                "only the proof of a request in an app's HTTP cache says what was carried, and \
                 its counts must add up",
            ),
            Self::ZeroCount => f.write_str("count must be at least 1"),
            Self::BadMaxSdk => f.write_str(
                "a highest API level belongs to an Android permission only and is at least 1",
            ),
            Self::UnreadSubject => f.write_str(
                "the subject was not read, so the only record about it is a coverage record \
                 that says it was skipped",
            ),
            Self::BrowserSubject => f.write_str(
                "a browser is not an artifact, so the only record about it is a coverage \
                 record that says its extensions were skipped",
            ),
            Self::FoldersSubject => f.write_str(
                "the folders outside the artifacts are not an artifact, so the only record \
                 about them is a coverage record that says a folder there was skipped",
            ),
        }
    }
}

impl core::error::Error for RecordError {}

fn check_text(field: &'static str, value: &str, max_bytes: usize) -> Result<(), RecordError> {
    if value.is_empty() || !text::is_clean(value, max_bytes) {
        return Err(RecordError::BadText(field));
    }
    Ok(())
}

/// The artifact a record is about.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    /// What sort of thing the subject is.
    pub kind: SubjectKind,
    /// The platform the artifact is built for.
    pub platform: Platform,
    /// The app id the artifact declares, such as `com.x8bit.bitwarden`.
    pub id: String,
    /// The version the artifact declares, if it declares one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The digest that tells two builds of one app id apart.
    pub digest: SubjectDigest,
}

impl Subject {
    fn validate(&self) -> Result<(), RecordError> {
        check_text("subject.id", &self.id, text::MAX_ID_BYTES)?;
        if let Some(version) = &self.version {
            check_text("subject.version", version, text::MAX_VERSION_BYTES)?;
        }
        if self.kind == SubjectKind::Browser
            && Browser::from_id(&self.id).is_none_or(|browser| browser.platform() != self.platform)
        {
            return Err(RecordError::BadText("subject.id"));
        }
        if self.kind == SubjectKind::Folders
            && (self.platform != Platform::Macos
                || ![FOLDERS_GIVEN, FOLDERS_HOME, FOLDERS_SYSTEM].contains(&self.id.as_str()))
        {
            return Err(RecordError::BadText("subject.id"));
        }
        Ok(())
    }
}

/// What sort of thing a subject is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    /// An installable application.
    App,
    /// A browser extension: a folder in a browser's profile, or one archive.
    Extension,
    /// A browser, as the place its extensions are installed in. It is not an
    /// artifact and has no digest: it is the subject of the `coverage`
    /// record that says the extensions of a browser could not be read, and
    /// of no other record. Its id is a [`Browser`] id.
    Browser,
    /// The folders outside the artifacts that a scan of macOS apps looks
    /// into for all of them: those of the user's home folder, with the id
    /// [`FOLDERS_HOME`], or those every user of the computer shares, with
    /// the id [`FOLDERS_SYSTEM`]. Or the folders a scan was given to search,
    /// with the id [`FOLDERS_GIVEN`]. They are not an artifact and have no
    /// digest: they are the subject of the `coverage` record that says a
    /// folder there could not be read, which is so for the scan and not for
    /// one app, and of no other record.
    Folders,
}

/// The id of the [`SubjectKind::Folders`] subject for the user's home
/// folder.
pub const FOLDERS_HOME: &str = "home";
/// The id of the [`SubjectKind::Folders`] subject for the folders every
/// user of the computer shares.
pub const FOLDERS_SYSTEM: &str = "system";
/// The id of the [`SubjectKind::Folders`] subject for the folders a scan
/// was given to search. A record about them names none: a path the user gave
/// is in no record. The platform of the subject is always [`Platform::Macos`]
/// and says nothing of what the folders hold.
pub const FOLDERS_GIVEN: &str = "given";
/// What the `where` of a `coverage` record about a [`SubjectKind::Folders`]
/// subject ends in when the record is about folders inside the place it
/// names, which it counts and does not name. Without it the record is
/// about the one folder at that place itself.
pub const FOLDERS_INSIDE: &str = "/*";

/// The platform an artifact is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    /// An Android package.
    Android,
    /// A macOS application bundle.
    Macos,
    /// A browser built on Chromium, such as Chrome, Edge or Brave. They
    /// load the same extensions.
    Chromium,
    /// Firefox.
    Firefox,
}

impl Platform {
    /// The name used in records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Android => "android",
            Self::Macos => "macos",
            Self::Chromium => "chromium",
            Self::Firefox => "firefox",
        }
    }
}

/// A browser whose profiles the scanner knows where to find.
///
/// Which browser an extension was found in is a fact about this device, not
/// about the extension: the same extension installed in two browsers is one
/// subject with two `artifact` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Browser {
    /// Arc.
    Arc,
    /// Brave.
    Brave,
    /// Google Chrome.
    Chrome,
    /// Chromium.
    Chromium,
    /// Dia.
    Dia,
    /// Microsoft Edge.
    Edge,
    /// Firefox.
    Firefox,
    /// Vivaldi.
    Vivaldi,
}

impl Browser {
    /// Every browser, in declaration order.
    pub const ALL: [Self; 8] = [
        Self::Arc,
        Self::Brave,
        Self::Chrome,
        Self::Chromium,
        Self::Dia,
        Self::Edge,
        Self::Firefox,
        Self::Vivaldi,
    ];

    /// The id used in records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Arc => "arc",
            Self::Brave => "brave",
            Self::Chrome => "chrome",
            Self::Chromium => "chromium",
            Self::Dia => "dia",
            Self::Edge => "edge",
            Self::Firefox => "firefox",
            Self::Vivaldi => "vivaldi",
        }
    }

    /// The browser with this id.
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|browser| browser.as_str() == id)
    }

    /// The name a reader knows the browser by.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Arc => "Arc",
            Self::Brave => "Brave",
            Self::Chrome => "Google Chrome",
            Self::Chromium => "Chromium",
            Self::Dia => "Dia",
            Self::Edge => "Microsoft Edge",
            Self::Firefox => "Firefox",
            Self::Vivaldi => "Vivaldi",
        }
    }

    /// The platform the browser's extensions are built for.
    #[must_use]
    pub const fn platform(self) -> Platform {
        match self {
            Self::Firefox => Platform::Firefox,
            Self::Arc
            | Self::Brave
            | Self::Chrome
            | Self::Chromium
            | Self::Dia
            | Self::Edge
            | Self::Vivaldi => Platform::Chromium,
        }
    }
}

/// The collector that produced a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Collector {
    /// An Android package as a whole: its identity, the names of its
    /// entries, and what could not be read of it.
    #[serde(rename = "android.apk")]
    AndroidApk,
    /// Class and string tables of an Android DEX file.
    #[serde(rename = "android.dex")]
    AndroidDex,
    /// The compiled manifest of an Android package.
    #[serde(rename = "android.manifest")]
    AndroidManifest,
    /// A macOS application bundle.
    #[serde(rename = "macos.bundle")]
    MacosBundle,
    /// The code of an Electron app: its asar archives and loose scripts.
    #[serde(rename = "electron.app")]
    ElectronApp,
    /// The manifest of a browser extension.
    #[serde(rename = "browser.extension")]
    BrowserExtension,
    /// The HTTP cache a macOS app keeps in its own data folder: which hosts
    /// it fetched from and who answered. Read only when the scan is asked
    /// to.
    #[serde(rename = "macos.http_cache")]
    MacosHttpCache,
    /// What a macOS app has set up outside its bundle so that it is started
    /// without being opened: launch agents and daemons, and Native Messaging
    /// manifests in the folders of browsers.
    #[serde(rename = "macos.installed_items")]
    MacosInstalledItems,
    /// The search for artifacts in the folders a scan covers, before any
    /// artifact is read. It only says which of those folders it could not
    /// look into.
    #[serde(rename = "discovery")]
    Discovery,
}

/// The two kinds of link a subject can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeType {
    /// The app gives an SDK or a domain a channel to the user's data.
    Channel,
    /// The app can reach a permission or a data category.
    Access,
}

impl EdgeType {
    /// The name used in records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Channel => "channel",
            Self::Access => "access",
        }
    }
}

/// How strong the evidence for an edge is.
///
/// Each edge type has its own ladder, and the variants are declared in
/// ascending order within each, so `Ord` compares rungs of one ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    /// Channel: the app's own files name the endpoint.
    Declares,
    /// Channel: the app ships the SDK's code. Proves presence, not use.
    Contains,
    /// Channel: the OS or a capture recorded a connection.
    Contacts,
    /// Channel: the receiver lists the sender, or a payload was inspected.
    Confirmed,
    /// Access: the app asks for the permission.
    Requested,
    /// Access: the user allowed it.
    Granted,
    /// Access: the OS logged an access.
    Used,
}

impl Grade {
    /// The edge type whose ladder this grade is a rung of.
    #[must_use]
    pub const fn ladder(self) -> EdgeType {
        match self {
            Self::Declares | Self::Contains | Self::Contacts | Self::Confirmed => EdgeType::Channel,
            Self::Requested | Self::Granted | Self::Used => EdgeType::Access,
        }
    }
}

/// A link from a subject to an object, with its proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeRecord {
    /// Format version.
    pub v: V1,
    /// The collector that produced the record.
    pub collector: Collector,
    /// The artifact the edge starts at.
    pub subject: Subject,
    /// Which kind of link this is.
    pub edge: EdgeType,
    /// How strong the evidence is.
    pub grade: Grade,
    /// What the edge points at.
    pub object: ObjectRef,
    /// The id of the rule whose token matched.
    pub rule: String,
    /// The pointer a person can re-check by hand.
    pub proof: Proof,
}

impl EdgeRecord {
    fn validate(&self) -> Result<(), RecordError> {
        if self.grade.ladder() != self.edge {
            return Err(RecordError::GradeOffLadder);
        }
        check_text("object.id", &self.object.id, text::MAX_ID_BYTES)?;
        check_text("rule", &self.rule, text::MAX_ID_BYTES)?;
        let to_permission = self.object.kind == ObjectKind::Permission;
        if to_permission != (self.edge == EdgeType::Access)
            || to_permission != self.proof.matcher.is_access()
        {
            return Err(RecordError::ObjectOffEdge);
        }
        match self.object.kind {
            ObjectKind::Sdk if self.object.id != self.rule => {
                return Err(RecordError::ObjectRuleMismatch);
            }
            ObjectKind::Sdk => {}
            ObjectKind::Host if !text::is_host(&self.object.id) => {
                return Err(RecordError::BadText("object.id"));
            }
            ObjectKind::Host if declared::category(&self.rule).is_none() => {
                return Err(RecordError::ObjectRuleMismatch);
            }
            // A host somebody else answers for rests on the name of that
            // somebody, read from the app's cache, and on nothing else.
            ObjectKind::Host => {
                let observed = matches!(
                    self.proof.matcher,
                    MatcherKind::CacheAlias | MatcherKind::CacheCertificate
                );
                if observed != (self.rule == declared::CLOAKED_HOST) {
                    return Err(RecordError::ObjectRuleMismatch);
                }
                if observed && !text::is_host(&self.proof.token) {
                    return Err(RecordError::BadText("proof.token"));
                }
            }
            // A browser extension's permission is one of its own fixed list,
            // under the built-in rule. The proof names the manifest key it
            // was read from, which is what tells a held permission from an
            // optional one.
            ObjectKind::Permission if self.proof.matcher == MatcherKind::ExtensionManifest => {
                if Permission::from_id(&self.object.id).is_none() {
                    return Err(RecordError::BadText("object.id"));
                }
                if self.rule != permission::RULE {
                    return Err(RecordError::ObjectRuleMismatch);
                }
                if ManifestKey::from_name(&self.proof.token).is_none() {
                    return Err(RecordError::BadText("proof.token"));
                }
            }
            // The key is what the claim rests on, so it must be one that
            // asks for this permission, read from the place the rule names.
            ObjectKind::Permission => {
                let asked = access::declared(self.proof.matcher, &self.proof.token);
                if access::rule_of(self.proof.matcher) != Some(self.rule.as_str())
                    || asked.map(|permission| permission.id) != Some(self.object.id.as_str())
                {
                    return Err(RecordError::ObjectRuleMismatch);
                }
            }
        }
        // What was read from an app's cache says so, and only that does.
        if self.proof.matcher.is_cache() != (self.proof.region == Region::HttpCache) {
            return Err(RecordError::RegionOffMatcher);
        }
        // A cache hit of a kind rules have tokens for is the work of a rule.
        if self.proof.matcher.is_cache()
            && !self.proof.matcher.boundaries().is_empty()
            && self.object.kind != ObjectKind::Sdk
        {
            return Err(RecordError::ObjectRuleMismatch);
        }
        check_text("proof.token", &self.proof.token, text::MAX_TOKEN_BYTES)?;
        if let Some(example) = &self.proof.example {
            check_text("proof.example", example, text::MAX_EXAMPLE_BYTES)?;
        }
        if self.proof.count == 0 {
            return Err(RecordError::ZeroCount);
        }
        if let Some(level) = self.proof.max_sdk
            && (level == 0 || self.proof.matcher != MatcherKind::AndroidPermission)
        {
            return Err(RecordError::BadMaxSdk);
        }
        let manifest = self.proof.token == access::item::NATIVE_MESSAGING_HOSTS;
        if let Some(state) = self.proof.state
            && (self.proof.matcher != MatcherKind::InstalledItem
                || manifest == (state == ItemState::NamesApp)
                || self.proof.token == access::item::PRIVILEGED_HELPER_TOOLS)
        {
            return Err(RecordError::BadState);
        }
        if let Some(carried) = &self.proof.carried
            && (self.proof.matcher != MatcherKind::CacheParam
                || !carried.is_consistent(self.proof.count))
        {
            return Err(RecordError::BadCarried);
        }
        // A place outside the artifact is named only by the two collectors
        // that read one, and they name no other.
        let outside =
            matches!(self.collector, Collector::MacosHttpCache | Collector::MacosInstalledItems);
        if outside != self.proof.region.is_outside_artifact() {
            return Err(RecordError::RegionOffMatcher);
        }
        Ok(())
    }
}

/// What an edge points at.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectRef {
    /// What sort of thing the object is.
    pub kind: ObjectKind,
    /// Its id: a rule id such as `sdk/firebase-crashlytics` for an SDK, the
    /// host name such as `updates.example.com` for a host, the id of an
    /// [`access::Permission`] such as `camera` or of a [`Permission`] such
    /// as `extension/all-sites` for a permission.
    pub id: String,
}

/// What sort of thing an edge points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    /// A software development kit named by a rule.
    Sdk,
    /// A host the app's own files declare. Records hold the host only, never
    /// the address it was taken from.
    Host,
    /// Something the app asks to reach, such as the camera or the contacts,
    /// one of the fixed list in [`access`], or something a
    /// browser extension's manifest asks the browser for, one of the fixed
    /// list in [`permission`]. Only an access edge points at one.
    Permission,
}

impl ObjectKind {
    /// The name used in records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sdk => "sdk",
            Self::Host => "host",
            Self::Permission => "permission",
        }
    }
}

/// The built-in rules behind edges to hosts.
///
/// A host the app itself declares is not named by any rule of the pack: the
/// collector reads it from a fixed key of a property list. The edge names
/// one of these ids as its rule instead, which says what kind of declaration
/// it is. They cannot collide with a pack rule, whose id starts with `sdk/`.
pub mod declared {
    /// The update feed an app's property list names.
    pub const UPDATE_FEED: &str = "declared/update-feed";
    /// A tracking domain a privacy manifest lists.
    pub const TRACKING_DOMAIN: &str = "declared/tracking-domain";
    /// A host under the app's own domain that somebody else answers for:
    /// the app's own HTTP cache stored a DNS alias under another domain for
    /// it, or a certificate issued for a name under another domain. The
    /// host is not declared by the app; it is observed in its cache, and
    /// the edge names this rule all the same, because no rule of the pack
    /// names a host of the app's own.
    pub const CLOAKED_HOST: &str = "observed/cloaked-host";

    /// The category id of the claims a built-in rule supports, or `None` if
    /// `rule` is not a built-in rule. A rule pack must define these
    /// categories for such claims to be derived.
    #[must_use]
    pub fn category(rule: &str) -> Option<&'static str> {
        match rule {
            UPDATE_FEED => Some("update_feed"),
            TRACKING_DOMAIN => Some("tracking_domain"),
            CLOAKED_HOST => Some("cloaked_host"),
            _ => None,
        }
    }
}

/// Where and how a rule token was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    /// The kind of witness.
    pub matcher: MatcherKind,
    /// The rule token that matched. For a host the app declares, the key of
    /// the property list that holds the declaration, such as `SUFeedURL`.
    /// For a permission the app asks for, the platform's key that asks:
    /// `NSCameraUsageDescription`, `com.apple.security.device.camera` or
    /// `android.permission.CAMERA`. For a permission a browser extension asks
    /// for, the [`ManifestKey`] it is listed under, such as
    /// `host_permissions`.
    pub token: String,
    /// How many times it matched in this place. For an entitlement that
    /// holds a list, the number of entries; the entries themselves are not
    /// kept, since they can be paths outside the artifact.
    pub count: u32,
    /// The smallest matching value in byte order, capped at 160 bytes. Never
    /// "the first one seen", which would depend on thread timing.
    ///
    /// For a usage description, the purpose the app states under the key,
    /// with runs of white space made one space and cut to the same 160
    /// bytes: the sentence macOS shows the user when it asks. Absent when
    /// the app states none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example: Option<String>,
    /// The file or folder inside the artifact where the hit is.
    #[serde(rename = "where")]
    pub location: RelPath,
    /// The table or section inside that file.
    pub region: Region,
    /// What kind of code the file is. Confidence depends on it.
    pub scope: Scope,
    /// For an Android permission, the `android:maxSdkVersion` the manifest
    /// gives it: the highest API level on which the app asks for it. Absent
    /// when the app asks on every level, and for every other witness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sdk: Option<u32>,
    /// For a Native Messaging manifest in the folder of a browser, whether
    /// that browser is used on this account and whether the extension the
    /// proof names is installed in it. Absent for every other witness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<ItemState>,
    /// For the requests of a vendor's shape in an app's HTTP cache, which
    /// kinds of data they carried and on which days, as counts and never as
    /// values. Absent when the rule does not explain the fields of its
    /// vendor's request, and for every other witness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carried: Option<Carried>,
}

/// What was found of the other side of an item outside the app: for a Native
/// Messaging manifest, what the folder it sits in says about the browser, and
/// about the extension one proof names; for a job file, that only the file
/// itself ties it to the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemState {
    /// The browser's folder holds nothing but the manifest's own folder:
    /// the browser has not been used on this account.
    BrowserUnused,
    /// The browser is used on this account, and no profile of it holds the
    /// extension.
    ExtensionAbsent,
    /// A profile of the browser holds the extension.
    ExtensionInstalled,
    /// Of a job file: it lists the app's id as one it belongs to, and starts
    /// no program inside the app. Any program can write such a file about
    /// any app.
    NamesApp,
}

/// The table or section a hit was found in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Region {
    /// The `class_defs` table of a DEX file: classes the file defines.
    ClassDefs,
    /// The names of the entries of a directory.
    DirEntries,
    /// The file table in the header of an asar archive.
    AsarHeader,
    /// The content of the files a folder or an archive holds. The count is
    /// the number of files the token was found in, and the example is the
    /// path of one of them inside that folder or archive.
    Files,
    /// The scripts of a browser extension. The count is the number of files
    /// the token was found in, and the place is the first of them by path.
    Scripts,
    /// The `__objc_classname` section of a Mach-O file: the names of the
    /// Objective-C classes, categories and protocols it defines.
    ObjcClassname,
    /// The load commands of a Mach-O file, which name the libraries it links.
    LoadCommands,
    /// The bytes of a Mach-O file outside its executable-code sections.
    NonCode,
    /// A section of a Mach-O file that holds script text, such as
    /// `__BUN,__bun`.
    EmbeddedScript,
    /// The values a property list holds under one key.
    PropertyList,
    /// The components and `meta-data` entries an Android manifest declares.
    Components,
    /// The `string_ids` table of a DEX file: its string constants.
    StringIds,
    /// The names of the entries of a zip archive.
    ZipEntries,
    /// The entitlements in the code signature of a Mach-O file.
    Entitlements,
    /// The `uses-permission` elements an Android manifest declares.
    Permissions,
    /// The entries a JSON manifest lists under one key. The count is the
    /// number of distinct entries that ask for the object of the edge.
    ManifestKey,
    /// The entries of the HTTP cache an app keeps in its own data folder.
    /// The count is the number of cached responses. The place is named from
    /// the user's home folder on, without the folder's own name.
    HttpCache,
    /// A file in the user's home folder, outside the artifact, named from
    /// the home folder on: `Library/LaunchAgents/com.example.agent.plist`.
    HomeFolder,
    /// A file in the folders of the computer that all its users share,
    /// outside the artifact, named from the root of the disk on:
    /// `Library/LaunchDaemons/com.example.helper.plist`.
    SystemFolder,
}

impl Region {
    /// Whether the place of a hit in this region is outside the artifact:
    /// in the user's home folder or in the computer's shared folders. Such
    /// a place is still relative, and never holds the name of the home
    /// folder, so it is the same for every user.
    #[must_use]
    pub const fn is_outside_artifact(self) -> bool {
        matches!(self, Self::HttpCache | Self::HomeFolder | Self::SystemFolder)
    }
}

/// What kind of code a file holds (design report, section 5.2 control 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Code the app's own developer wrote or bundled as theirs.
    AppCode,
    /// A third-party library shipped alongside the app.
    Dependency,
    /// A language runtime or embedded browser engine.
    Runtime,
    /// Data files, documentation and other non-code resources.
    Resource,
}

/// Facts about the subject itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRecord {
    /// Format version.
    pub v: V1,
    /// The collector that produced the record.
    pub collector: Collector,
    /// The artifact the facts are about.
    pub subject: Subject,
    /// The facts.
    pub facts: Facts,
}

impl ArtifactRecord {
    fn validate(&self) -> Result<(), RecordError> {
        if let Some(name) = &self.facts.name {
            check_text("facts.name", name, text::MAX_NAME_BYTES)?;
        }
        if let Some(team_id) = &self.facts.team_id {
            check_text("facts.team_id", team_id, text::MAX_TEAM_ID_BYTES)?;
        }
        if let Some(publisher) = &self.facts.publisher {
            check_text("facts.publisher", publisher, text::MAX_NAME_BYTES)?;
        }
        if self.facts.homepage.as_deref().is_some_and(|host| !text::is_host(host)) {
            return Err(RecordError::BadText("facts.homepage"));
        }
        if !self.facts.domains.iter().all(|domain| text::is_host(domain)) {
            return Err(RecordError::BadText("facts.domains"));
        }
        Ok(())
    }
}

/// What a collector learned about an artifact.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    /// The display name the artifact declares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The Apple Team ID the code signature of the main executable names.
    /// It is what the signature claims: the scanner reads it and does not
    /// verify the signature, so it is a fact about the file and never part
    /// of the subject's identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    /// Whether the code signature of a macOS bundle's main executable asks
    /// for the App Sandbox. `false` means the app runs outside it: then no
    /// entitlement limits which files of the user's account it can read or
    /// whether it can use the network, so the absence of such a permission
    /// among its access edges says nothing. Absent when the main executable
    /// or its signature could not be read, when the images of a universal
    /// file disagree, and for an artifact that is not a macOS bundle. Like
    /// the Team ID, it is what the signature says, unverified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<bool>,
    /// Who the artifact says made it: the `author` of a browser extension's
    /// manifest. It is what the file claims, like the display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// The host of the home page the artifact declares. The host only, never
    /// the address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// The web domains the code signature of the main executable names as the
    /// app's (`com.apple.developer.associated-domains`), each cut down to what
    /// its owner registered, in order. macOS acts on such a name only if the
    /// website names the app too, which a scan does not check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// The browser a browser extension was found installed in, when the scan
    /// looked through the browsers' own profile folders. Absent for an
    /// extension that was given by path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<Browser>,
    /// How many files the collector read.
    pub files_scanned: u64,
    /// How many bytes the collector read.
    pub bytes_scanned: u64,
}

/// Something that was skipped or not recognized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageRecord {
    /// Format version.
    pub v: V1,
    /// The collector that produced the record.
    pub collector: Collector,
    /// The artifact that was not fully covered.
    pub subject: Subject,
    /// Whether input was skipped or read but not understood.
    pub status: CoverageStatus,
    /// Why.
    pub reason: CoverageReason,
    /// The place inside the artifact, when there is a single one.
    #[serde(rename = "where", default, skip_serializing_if = "Option::is_none")]
    pub location: Option<RelPath>,
    /// The size in bytes of the input that was not covered, when the size is
    /// the reason: a file the collector reads, but over the per-file byte
    /// budget. A size past the largest integer canonical JSON holds
    /// (2^53 - 1) is stored as that integer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// How many items this record stands for.
    pub count: u32,
}

impl CoverageRecord {
    /// The place whose folders this record counts, when it is about folders
    /// inside a place outside the artifacts and not about the folder at its
    /// `where` itself ([`FOLDERS_INSIDE`]).
    #[must_use]
    pub fn folders_inside(&self) -> Option<&str> {
        if self.subject.kind != SubjectKind::Folders {
            return None;
        }
        self.location.as_ref()?.as_str().strip_suffix(FOLDERS_INSIDE)
    }

    const fn validate(&self) -> Result<(), RecordError> {
        if self.count == 0 {
            return Err(RecordError::ZeroCount);
        }
        Ok(())
    }
}

/// Whether input was skipped or read but not understood.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    /// The collector did not read the input.
    Skipped,
    /// The collector read the input and could not interpret it.
    Unrecognized,
}

/// Why something was not covered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageReason {
    /// The collector lacks the privilege the input needs.
    NoPrivilege,
    /// The binary is encrypted, so its bytes are ciphertext.
    EncryptedBinary,
    /// A deterministic budget (bytes, items or depth) was exceeded.
    OverBudget,
    /// The input is damaged or not what its name says.
    ParseError,
    /// Older versions of the same browser extension are still on disk next
    /// to the one reported, left for the browser to remove later; they were
    /// not scanned. The count is how many.
    SupersededVersion,
    /// A name differs only in letter case from one the artifact's layout
    /// fixes, such as `contents` for `Contents`. The collector takes names
    /// as they are stored, so what sits there was not looked at as that part
    /// of the layout.
    UnexpectedCase,
    /// An import format contained a record of an unknown shape, or an app's
    /// own declarations hold an entry this build has no meaning for, such
    /// as a usage description for a kind of access it does not know.
    UnrecognizedRecord,
    /// The input could not be read as one file: the file system refused the
    /// read, or the file changed while it was being read, so that what was
    /// read of it belongs to no one version of it.
    Unreadable,
    /// The format is known but this build has no reader for it.
    UnsupportedFormat,
    /// A file the artifact's own declarations name is not in it as a file:
    /// nothing is there, or a link, which is never followed. An app's
    /// `Info.plist` names its main executable, for one. From the collector
    /// of HTTP caches: no cache of the app was found where one is looked for.
    Missing,
    /// JavaScript that V8 has already compiled (a code cache, `.jsc`). It
    /// is searched as bytes for the text it stores as plain characters, and
    /// its compiled code is not decoded: an SDK whose names are stored
    /// another way, or put together while the code runs, would not be
    /// found. The count is how many files.
    CompiledScript,
    /// A folder outside the artifact goes by a name that scanned apps with
    /// different ids share, so what it holds could not be said to be one
    /// app's, and it was not read for any of them.
    SharedName,
    /// Code that belongs to the subject was not read at all: the app itself,
    /// since the bundle looks like a launcher that fetches the app and starts
    /// it from outside the bundle.
    CodeNotRead,
    /// A script that lists the hosts of many parties, such as the catalogue
    /// of a page auditor or a filter list. A list is no sign that the app
    /// ships the code of the companies in it, so what was found only there
    /// was set aside: a company, and code that can inspect the device alike.
    /// The count is how many files.
    HostList,
    /// The text in compiled code names many companies. A list does that, and
    /// so does an app that ships the code of many, so nothing was reported
    /// from that text alone: no company, and no code that can inspect the
    /// device.
    NamesMany,
    /// A file or a folder outside the artifact is a link. A link there is
    /// never followed, so that nothing can point the scan somewhere else.
    Link,
    /// From the collector of HTTP caches: answers from hosts that no rule
    /// names for a cache and that are not under a domain of the app's own. They are
    /// counted and no record names them: an app that shows web pages caches
    /// what its user looked at. The count is how many hosts.
    UnlistedHost,
}

#[cfg(test)]
pub(crate) mod tests {
    use alloc::string::ToString;
    use alloc::vec::Vec;

    use serde_json::json;

    use super::*;

    /// The Bitwarden record from the spike (design report, appendix A),
    /// migrated to format version 1 (section 4.3).
    pub(crate) const BITWARDEN_JSON: &str = r#"{
      "v": 1,
      "kind": "edge",
      "collector": "android.dex",
      "subject": {
        "kind": "app", "platform": "android",
        "id": "com.x8bit.bitwarden", "version": "2026.9.1",
        "digest": "sha256:8aa0e5bf089ace014976eb8cae42a857ceb0604a7d2f00870419a3f03c588293"
      },
      "edge": "channel",
      "grade": "contains",
      "object": {"kind": "sdk", "id": "sdk/firebase-crashlytics"},
      "rule": "sdk/firebase-crashlytics",
      "proof": {
        "matcher": "android_class_prefix",
        "token": "com.google.firebase.crashlytics.",
        "count": 2,
        "example": "com.google.firebase.crashlytics.CrashlyticsRegistrar",
        "where": "classes2.dex",
        "region": "class_defs",
        "scope": "app_code"
      }
    }"#;

    /// The canonical JSON of that record, written out by hand so that the
    /// test does not depend on the writer it is checking.
    const BITWARDEN_CANONICAL: &str = concat!(
        r#"{"collector":"android.dex","edge":"channel","grade":"contains","kind":"edge","#,
        r#""object":{"id":"sdk/firebase-crashlytics","kind":"sdk"},"#,
        r#""proof":{"count":2,"example":"com.google.firebase.crashlytics.CrashlyticsRegistrar","#,
        r#""matcher":"android_class_prefix","region":"class_defs","scope":"app_code","#,
        r#""token":"com.google.firebase.crashlytics.","where":"classes2.dex"},"#,
        r#""rule":"sdk/firebase-crashlytics","#,
        r#""subject":{"digest":"sha256:8aa0e5bf089ace014976eb8cae42a857ceb0604a7d2f00870419a3f03c588293","#,
        r#""id":"com.x8bit.bitwarden","kind":"app","platform":"android","version":"2026.9.1"},"#,
        r#""v":1}"#
    );

    /// SHA-256 of `BITWARDEN_CANONICAL`, computed outside this code base with
    /// `printf '%s' '<canonical json>' | shasum -a 256`.
    const BITWARDEN_ID: &str =
        "sha256:6aaab06fe1e8cc0d0b77e75f9b5b97f25fa3d8434ffee9ead8cd1bac63c0badb";

    pub(crate) fn bitwarden() -> Record {
        serde_json::from_str(BITWARDEN_JSON).unwrap()
    }

    #[test]
    fn the_spike_record_round_trips_to_a_fixed_id() {
        let record = bitwarden();
        record.validate().unwrap();

        let canonical = canon::to_string(&record).unwrap();
        assert_eq!(canonical, BITWARDEN_CANONICAL);
        assert_eq!(record.id().unwrap().to_string(), BITWARDEN_ID);

        let reparsed: Record = serde_json::from_str(&canonical).unwrap();
        assert_eq!(reparsed, record);
        assert_eq!(reparsed.id().unwrap(), record.id().unwrap());
    }

    #[test]
    fn the_id_is_not_stored_in_the_record() {
        let canonical = canon::to_string(&bitwarden()).unwrap();
        assert!(!canonical.contains(&BITWARDEN_ID["sha256:".len()..]));
    }

    fn edit(pointer: &str, value: serde_json::Value) -> Result<Record, serde_json::Error> {
        let mut tree: serde_json::Value = serde_json::from_str(BITWARDEN_JSON).unwrap();
        *tree.pointer_mut(pointer).unwrap() = value;
        serde_json::from_value(tree)
    }

    #[test]
    fn any_change_to_the_record_changes_the_id() {
        let base = bitwarden().id().unwrap();
        let edits = [
            ("/proof/count", json!(3)),
            ("/proof/where", json!("classes3.dex")),
            ("/subject/version", json!("2026.9.2")),
            (
                "/subject/digest",
                json!("sha256:8aa0e5bf089ace014976eb8cae42a857ceb0604a7d2f00870419a3f03c588294"),
            ),
            ("/proof/scope", json!("dependency")),
        ];
        let mut seen = Vec::from([base]);
        for (pointer, value) in edits {
            let id = edit(pointer, value).unwrap().id().unwrap();
            assert!(!seen.contains(&id), "{pointer}");
            seen.push(id);
        }
    }

    #[test]
    fn refuses_unknown_versions_fields_and_values() {
        assert!(edit("/v", json!(2)).is_err());
        assert!(edit("/kind", json!("rumour")).is_err());
        assert!(edit("/grade", json!("spying")).is_err());
        assert!(edit("/proof/where", json!("/Users/someone/classes.dex")).is_err());
        assert!(edit("/subject/digest", json!("8aa0e5bf")).is_err());

        let mut tree: serde_json::Value = serde_json::from_str(BITWARDEN_JSON).unwrap();
        tree["confidence"] = json!("high");
        assert!(serde_json::from_value::<Record>(tree).is_err(), "v1 has no confidence field");
    }

    #[test]
    fn validation_catches_what_the_types_cannot() {
        let check = |pointer, value| edit(pointer, value).unwrap().validate();
        assert_eq!(check("/grade", json!("granted")), Err(RecordError::GradeOffLadder));
        assert_eq!(check("/rule", json!("sdk/other")), Err(RecordError::ObjectRuleMismatch));
        assert_eq!(check("/proof/count", json!(0)), Err(RecordError::ZeroCount));
        assert_eq!(
            check("/proof/example", json!("x".repeat(161))),
            Err(RecordError::BadText("proof.example"))
        );
        assert_eq!(
            check("/subject/id", json!("a\u{1b}[2J")),
            Err(RecordError::BadText("subject.id"))
        );
        assert_eq!(check("/subject/id", json!("")), Err(RecordError::BadText("subject.id")));
    }

    /// An edge to a host the app declares: the object is the host alone and
    /// the rule is a built-in one.
    #[test]
    fn a_declared_host_is_an_edge_with_a_built_in_rule() {
        let feed = json!({
            "v": 1, "kind": "edge", "collector": "macos.bundle",
            "subject": {
                "kind": "app", "platform": "macos", "id": "com.example.app",
                "digest": "bd1:8aa0e5bf089ace014976eb8cae42a857ceb0604a7d2f00870419a3f03c588293"
            },
            "edge": "channel", "grade": "declares",
            "object": {"kind": "host", "id": "updates.example.com"},
            "rule": "declared/update-feed",
            "proof": {
                "matcher": "update_feed", "token": "SUFeedURL", "count": 1,
                "where": "Contents/Info.plist", "region": "property_list", "scope": "app_code"
            }
        });
        let record: Record = serde_json::from_value(feed.clone()).unwrap();
        record.validate().unwrap();
        assert_eq!(serde_json::to_value(&record).unwrap(), feed);

        let with = |pointer: &str, value: serde_json::Value| {
            let mut tree = feed.clone();
            *tree.pointer_mut(pointer).unwrap() = value;
            serde_json::from_value::<Record>(tree).unwrap().validate()
        };
        // Hosts only: no address, no port, no other spelling of the name.
        for not_a_host in [
            "https://updates.example.com/feed.xml",
            "updates.example.com:443",
            "Updates.Example.com",
            "updates.example.com.",
        ] {
            assert_eq!(
                with("/object/id", json!(not_a_host)),
                Err(RecordError::BadText("object.id"))
            );
        }
        // No pack rule names a host, and no built-in rule names an SDK.
        assert_eq!(with("/rule", json!("sdk/sparkle")), Err(RecordError::ObjectRuleMismatch));
        assert_eq!(with("/rule", json!("declared/other")), Err(RecordError::ObjectRuleMismatch));
        assert_eq!(with("/rule", json!("declared/tracking-domain")), Ok(()));
        assert_eq!(declared::category(declared::UPDATE_FEED), Some("update_feed"));
        assert_eq!(declared::category(declared::TRACKING_DOMAIN), Some("tracking_domain"));
        assert_eq!(declared::category("sdk/sparkle"), None);
    }

    /// A made-up app, as the subject of a record about it.
    fn notes() -> serde_json::Value {
        json!({
            "kind": "app", "platform": "macos", "id": "com.example.notes",
            "digest": "bd1:8aa0e5bf089ace014976eb8cae42a857ceb0604a7d2f00870419a3f03c588293"
        })
    }

    /// The result of validating `record` with the value at `pointer`
    /// replaced.
    fn changed(
        record: &serde_json::Value,
        pointer: &str,
        value: serde_json::Value,
    ) -> Result<(), RecordError> {
        let mut tree = record.clone();
        *tree.pointer_mut(pointer).unwrap() = value;
        serde_json::from_value::<Record>(tree).unwrap().validate()
    }

    /// What an app's HTTP cache shows of a rule's service: an edge at
    /// `contacts` from the collector that reads caches, in the region that
    /// says so.
    #[test]
    fn a_host_in_an_app_s_cache_is_a_rule_s_edge_and_says_where_it_was_read() {
        let answer = json!({
            "v": 1, "kind": "edge", "collector": "macos.http_cache", "subject": notes(),
            "edge": "channel", "grade": "contacts",
            "object": {"kind": "sdk", "id": "sdk/riskcheck"},
            "rule": "sdk/riskcheck",
            "proof": {
                "matcher": "cache_host", "token": "riskcheck.example.net", "count": 3,
                "example": "b-0.riskcheck.example.net",
                "where": "Library/Application Support/Notes/Cache/Cache_Data",
                "region": "http_cache", "scope": "resource"
            }
        });
        let record: Record = serde_json::from_value(answer.clone()).unwrap();
        record.validate().unwrap();
        assert_eq!(serde_json::to_value(&record).unwrap(), answer);

        // The region and the collector go together with what was read.
        for (pointer, value) in [
            ("/proof/region", json!("files")),
            ("/proof/matcher", json!("content_literal")),
            ("/collector", json!("macos.bundle")),
        ] {
            assert_eq!(
                changed(&answer, pointer, value),
                Err(RecordError::RegionOffMatcher),
                "{pointer}"
            );
        }
        // The shape of a request and a delivery network are a rule's too.
        assert_eq!(changed(&answer, "/proof/matcher", json!("cache_param")), Ok(()));
        assert_eq!(changed(&answer, "/proof/matcher", json!("cache_delivery")), Ok(()));
        // No rule names a host as its object.
        assert_eq!(
            changed(&answer, "/object", json!({"kind": "host", "id": "riskcheck.example.net"})),
            Err(RecordError::ObjectRuleMismatch)
        );
    }

    /// What requests carried is said of requests: only with the witness that
    /// recognises them, and only in counts that can be.
    #[test]
    fn what_requests_carried_goes_with_their_shape_and_adds_up() {
        let request = json!({
            "v": 1, "kind": "edge", "collector": "macos.http_cache", "subject": notes(),
            "edge": "channel", "grade": "contacts",
            "object": {"kind": "sdk", "id": "sdk/riskcheck"}, "rule": "sdk/riskcheck",
            "proof": {
                "matcher": "cache_param", "token": "fa", "count": 3,
                "example": "s-cdn.example.com/images/<n>.gif",
                "where": "Library/Application Support/Notes/Cache/Cache_Data",
                "region": "http_cache", "scope": "resource",
                "carried": {
                    "requests": 3, "first": "2026-12-28", "last": "2026-12-30", "undated": 0,
                    "kinds": [
                        {"kind": "account_id", "filled": 3, "empty": 0},
                        {"kind": "page_title", "filled": 0, "empty": 3}
                    ],
                    "unexplained": 2
                }
            }
        });
        let record: Record = serde_json::from_value(request.clone()).unwrap();
        record.validate().unwrap();
        assert_eq!(serde_json::to_value(&record).unwrap(), request);
        for (pointer, value) in [
            ("/proof/count", json!(2)),
            ("/proof/matcher", json!("cache_host")),
            ("/proof/carried/first", json!("2026-12-31")),
            ("/proof/carried/kinds/1/filled", json!(1)),
        ] {
            assert_eq!(
                changed(&request, pointer, value),
                Err(RecordError::BadCarried),
                "{pointer}"
            );
        }
        // Nothing but counts and days fits in it.
        let mut with_a_value = request;
        with_a_value["proof"]["carried"]["kinds"][0]["value"] = json!("4711");
        assert!(serde_json::from_value::<Record>(with_a_value).is_err());
    }

    /// Another party behind a host of the app's own: the object is the
    /// domain that answers, the token is the app's host, and the proof is
    /// the other name or the certificate the cache stored.
    #[test]
    fn a_domain_that_answers_for_an_app_s_host_names_that_host() {
        let behind = json!({
            "v": 1, "kind": "edge", "collector": "macos.http_cache", "subject": notes(),
            "edge": "channel", "grade": "contacts",
            "object": {"kind": "host", "id": "example.net"},
            "rule": "observed/cloaked-host",
            "proof": {
                "matcher": "cache_certificate", "token": "s-cdn.example.com", "count": 3,
                "example": "b-0.riskcheck.example.net (Riskcheck, Inc.)",
                "where": "Library/Application Support/Notes/Cache/Cache_Data",
                "region": "http_cache", "scope": "resource"
            }
        });
        let record: Record = serde_json::from_value(behind.clone()).unwrap();
        record.validate().unwrap();
        assert_eq!(serde_json::to_value(&record).unwrap(), behind);
        assert_eq!(declared::category(declared::CLOAKED_HOST), Some("cloaked_host"));
        assert_eq!(changed(&behind, "/proof/matcher", json!("cache_alias")), Ok(()));

        // Only what the cache stored of the answer says so, and it says
        // nothing else.
        assert_eq!(
            changed(&behind, "/rule", json!("declared/update-feed")),
            Err(RecordError::ObjectRuleMismatch)
        );
        assert_eq!(
            changed(&behind, "/proof/matcher", json!("cache_host")),
            Err(RecordError::ObjectRuleMismatch)
        );
        // The app's own host is a host: no address, no path.
        for not_a_host in ["https://s-cdn.example.com/images/1.gif", "s-cdn.example.com/images"] {
            assert_eq!(
                changed(&behind, "/proof/token", json!(not_a_host)),
                Err(RecordError::BadText("proof.token"))
            );
        }
    }

    /// What an app set up outside its bundle: an access edge from the
    /// collector that reads those folders, and only a Native Messaging
    /// manifest says whether the browser and the extension are there.
    #[test]
    fn what_an_app_set_up_outside_its_bundle_says_where_and_in_what_state() {
        let bridge = json!({
            "v": 1, "kind": "edge", "collector": "macos.installed_items", "subject": notes(),
            "edge": "access", "grade": "requested",
            "object": {"kind": "permission", "id": "browser-bridge"},
            "rule": access::rule::INSTALLED_ITEM,
            "proof": {
                "matcher": "installed_item", "token": "NativeMessagingHosts", "count": 1,
                "example": "abcdefghijklmnopabcdefghijklmnop",
                "where": "Library/Application Support/Google/Chrome/NativeMessagingHosts/com.example.notes.json",
                "region": "home_folder", "scope": "app_code",
                "state": "extension_installed"
            }
        });
        let record: Record = serde_json::from_value(bridge.clone()).unwrap();
        record.validate().unwrap();
        assert_eq!(serde_json::to_value(&record).unwrap(), bridge);
        for state in ["extension_absent", "browser_unused"] {
            assert_eq!(changed(&bridge, "/proof/state", json!(state)), Ok(()));
        }

        // A job file has no browser to be in a state.
        let mut agent = bridge.clone();
        agent["object"]["id"] = json!("launch-agent");
        agent["proof"]["token"] = json!("LaunchAgents");
        assert_eq!(
            serde_json::from_value::<Record>(agent.clone()).unwrap().validate(),
            Err(RecordError::BadState)
        );
        agent["proof"].as_object_mut().unwrap().remove("state");
        assert_eq!(serde_json::from_value::<Record>(agent.clone()).unwrap().validate(), Ok(()));
        // The key is one that stands for this permission.
        assert_eq!(
            changed(&agent, "/object/id", json!("launch-daemon")),
            Err(RecordError::ObjectRuleMismatch)
        );
        // A folder outside the app is named by the collector that reads
        // them, and by no other.
        assert_eq!(
            changed(&agent, "/collector", json!("macos.bundle")),
            Err(RecordError::RegionOffMatcher)
        );
        assert_eq!(
            changed(&agent, "/proof/region", json!("property_list")),
            Err(RecordError::RegionOffMatcher)
        );
        assert_eq!(changed(&agent, "/proof/region", json!("system_folder")), Ok(()));
    }

    /// An edge to a permission the app asks for: the object is one of the
    /// fixed list, the rule is the built-in one of the place the app asks
    /// in, and the token is a key that asks for that permission.
    #[test]
    fn a_requested_permission_is_an_access_edge_with_a_built_in_rule() {
        let camera = json!({
            "v": 1, "kind": "edge", "collector": "macos.bundle",
            "subject": {
                "kind": "app", "platform": "macos", "id": "com.example.app",
                "digest": "bd1:8aa0e5bf089ace014976eb8cae42a857ceb0604a7d2f00870419a3f03c588293"
            },
            "edge": "access", "grade": "requested",
            "object": {"kind": "permission", "id": "camera"},
            "rule": "access/usage-description",
            "proof": {
                "matcher": "usage_description", "token": "NSCameraUsageDescription", "count": 1,
                "example": "Example uses the camera for video calls.",
                "where": "Contents/Info.plist", "region": "property_list", "scope": "app_code"
            }
        });
        let record: Record = serde_json::from_value(camera.clone()).unwrap();
        record.validate().unwrap();
        assert_eq!(serde_json::to_value(&record).unwrap(), camera);

        let with = |edits: &[(&str, serde_json::Value)]| {
            let mut tree = camera.clone();
            for (pointer, value) in edits {
                *tree.pointer_mut(pointer).unwrap() = value.clone();
            }
            serde_json::from_value::<Record>(tree).unwrap().validate()
        };
        // The same permission, asked for in the two other places.
        assert_eq!(
            with(&[
                ("/rule", json!("access/entitlement")),
                ("/proof/matcher", json!("entitlement")),
                ("/proof/token", json!("com.apple.security.device.camera")),
                ("/proof/region", json!("entitlements")),
            ]),
            Ok(())
        );
        assert_eq!(
            with(&[
                ("/rule", json!("access/android-permission")),
                ("/proof/matcher", json!("android_permission")),
                ("/proof/token", json!("android.permission.CAMERA")),
                ("/proof/region", json!("permissions")),
            ]),
            Ok(())
        );
        // A highest API level is part of an Android permission only.
        let limited = |matcher: &str, token: &str, rule: &str, level: u32| {
            let mut tree = camera.clone();
            tree["rule"] = json!(rule);
            tree["proof"]["matcher"] = json!(matcher);
            tree["proof"]["token"] = json!(token);
            tree["proof"]["max_sdk"] = json!(level);
            serde_json::from_value::<Record>(tree).unwrap().validate()
        };
        let android =
            ("android_permission", "android.permission.CAMERA", "access/android-permission");
        assert_eq!(limited(android.0, android.1, android.2, 28), Ok(()));
        assert_eq!(limited(android.0, android.1, android.2, 0), Err(RecordError::BadMaxSdk));
        assert_eq!(
            limited(
                "usage_description",
                "NSCameraUsageDescription",
                "access/usage-description",
                28
            ),
            Err(RecordError::BadMaxSdk)
        );
        // The key must ask for the permission the edge points at, and the
        // rule must be the one of the place the key was read from.
        let mismatch = Err(RecordError::ObjectRuleMismatch);
        assert_eq!(with(&[("/object/id", json!("microphone"))]), mismatch);
        assert_eq!(with(&[("/object/id", json!("everything"))]), mismatch);
        assert_eq!(with(&[("/proof/token", json!("NSNoSuchUsageDescription"))]), mismatch);
        assert_eq!(with(&[("/rule", json!("access/entitlement"))]), mismatch);
        assert_eq!(with(&[("/rule", json!("sdk/sentry"))]), mismatch);
        // The key of one place under the kind of another.
        assert_eq!(with(&[("/proof/matcher", json!("entitlement"))]), mismatch);
        // "May access" is the lowest rung of the access ladder, and a
        // permission is the object of no other kind of edge.
        assert_eq!(with(&[("/grade", json!("contains"))]), Err(RecordError::GradeOffLadder));
        let off_edge = Err(RecordError::ObjectOffEdge);
        assert_eq!(with(&[("/edge", json!("channel")), ("/grade", json!("declares"))]), off_edge);
        // A framework folder is no declaration of access.
        assert_eq!(with(&[("/proof/matcher", json!("apple_framework"))]), off_edge);
    }

    /// An SDK and a host are what a channel leads to. Neither is something
    /// an app is given access to.
    #[test]
    fn an_access_edge_points_at_nothing_but_a_permission() {
        let mut tree: serde_json::Value = serde_json::from_str(BITWARDEN_JSON).unwrap();
        tree["edge"] = json!("access");
        tree["grade"] = json!("requested");
        let record: Record = serde_json::from_value(tree).unwrap();
        assert_eq!(record.validate(), Err(RecordError::ObjectOffEdge));

        // Nor does a declaration of access show that an SDK is shipped.
        let mut tree: serde_json::Value = serde_json::from_str(BITWARDEN_JSON).unwrap();
        tree["proof"]["matcher"] = json!("android_permission");
        let record: Record = serde_json::from_value(tree).unwrap();
        assert_eq!(record.validate(), Err(RecordError::ObjectOffEdge));
    }

    /// A browser extension's manifest asks for a permission: an access edge
    /// at `requested`, to one of the fixed list, under a built-in rule, with
    /// the manifest key as the token.
    fn permission_edge() -> serde_json::Value {
        json!({
            "v": 1, "kind": "edge", "collector": "browser.extension",
            "subject": {
                "kind": "extension", "platform": "chromium",
                "id": "nkbihfbeogaeaoehlefnkodbefgpgknn", "version": "13.56.0.0",
                "digest": "bd1:8aa0e5bf089ace014976eb8cae42a857ceb0604a7d2f00870419a3f03c588293"
            },
            "edge": "access", "grade": "requested",
            "object": {"kind": "permission", "id": "extension/all-sites"},
            "rule": "declared/extension-permission",
            "proof": {
                "matcher": "extension_manifest", "token": "host_permissions", "count": 2,
                "example": "*://*/*", "where": "manifest.json", "region": "manifest_key",
                "scope": "app_code"
            }
        })
    }

    #[test]
    fn a_permission_is_an_access_edge_under_the_built_in_rule() {
        let tree = permission_edge();
        let record: Record = serde_json::from_value(tree.clone()).unwrap();
        record.validate().unwrap();
        assert_eq!(serde_json::to_value(&record).unwrap(), tree);

        let with = |pointer: &str, value: serde_json::Value| {
            let mut tree = permission_edge();
            *tree.pointer_mut(pointer).unwrap() = value;
            serde_json::from_value::<Record>(tree).unwrap().validate()
        };
        assert_eq!(with("/proof/token", json!("optional_permissions")), Ok(()));
        // A permission is reached, not a channel to anyone.
        let mut channel = permission_edge();
        channel["edge"] = json!("channel");
        channel["grade"] = json!("declares");
        assert_eq!(
            serde_json::from_value::<Record>(channel).unwrap().validate(),
            Err(RecordError::ObjectOffEdge)
        );
        assert_eq!(with("/grade", json!("contains")), Err(RecordError::GradeOffLadder));
        // Only the fixed list, only the built-in rule, only a manifest key.
        assert_eq!(
            with("/object/id", json!("extension/everything")),
            Err(RecordError::BadText("object.id"))
        );
        assert_eq!(with("/object/id", json!("tabs")), Err(RecordError::BadText("object.id")));
        assert_eq!(with("/rule", json!("sdk/sentry")), Err(RecordError::ObjectRuleMismatch));
        assert_eq!(
            with("/rule", json!("declared/update-feed")),
            Err(RecordError::ObjectRuleMismatch)
        );
        assert_eq!(with("/proof/token", json!("tabs")), Err(RecordError::BadText("proof.token")));
        // An extension's manifest is no witness of an SDK or a host.
        let mut sdk = permission_edge();
        sdk["object"]["kind"] = json!("sdk");
        assert_eq!(
            serde_json::from_value::<Record>(sdk).unwrap().validate(),
            Err(RecordError::ObjectOffEdge)
        );
    }

    #[test]
    fn an_extension_s_facts_hold_a_host_and_no_address() {
        let artifact = |facts: serde_json::Value| {
            serde_json::from_value::<Record>(json!({
                "v": 1, "kind": "artifact", "collector": "browser.extension",
                "subject": permission_edge()["subject"], "facts": facts
            }))
        };
        let facts = json!({
            "name": "MetaMask", "publisher": "https://metamask.io", "homepage": "metamask.io",
            "browser": "dia", "files_scanned": 2, "bytes_scanned": 4096
        });
        let record = artifact(facts.clone()).unwrap();
        record.validate().unwrap();
        assert_eq!(serde_json::to_value(&record).unwrap()["facts"], facts);

        let mut address = facts.clone();
        address["homepage"] = json!("https://metamask.io/download");
        assert_eq!(
            artifact(address).unwrap().validate(),
            Err(RecordError::BadText("facts.homepage"))
        );
        let mut control = facts.clone();
        control["publisher"] = json!("Evil\u{202e}Corp");
        let mut domains = facts.clone();
        domains["domains"] = json!(["example.com", "https://example.com/"]);
        assert_eq!(
            artifact(domains).unwrap().validate(),
            Err(RecordError::BadText("facts.domains"))
        );
        assert_eq!(
            artifact(control).unwrap().validate(),
            Err(RecordError::BadText("facts.publisher"))
        );
        let mut unknown = facts;
        unknown["browser"] = json!("netscape");
        assert!(artifact(unknown).is_err());
    }

    /// A browser is where extensions are looked for. It has no digest, and
    /// the only thing a record can say of it is that its extensions were
    /// skipped.
    #[test]
    fn a_browser_is_only_ever_the_subject_of_a_skip() {
        let skipped = |id: &str, platform: &str, digest: &str, status: &str| {
            serde_json::from_value::<Record>(json!({
                "v": 1, "kind": "coverage", "collector": "browser.extension",
                "subject": {"kind": "browser", "platform": platform, "id": id, "digest": digest},
                "status": status, "reason": "no_privilege", "count": 1
            }))
            .unwrap()
            .validate()
        };
        assert_eq!(skipped("chrome", "chromium", "unread", "skipped"), Ok(()));
        assert_eq!(skipped("firefox", "firefox", "unread", "skipped"), Ok(()));
        assert_eq!(
            skipped("chrome", "chromium", "unread", "unrecognized"),
            Err(RecordError::UnreadSubject)
        );
        let digest = "bd1:8aa0e5bf089ace014976eb8cae42a857ceb0604a7d2f00870419a3f03c588293";
        assert_eq!(
            skipped("chrome", "chromium", digest, "skipped"),
            Err(RecordError::BrowserSubject)
        );
        // The id names a browser this build knows, on its own platform.
        assert_eq!(
            skipped("chrome", "firefox", "unread", "skipped"),
            Err(RecordError::BadText("subject.id"))
        );
        assert_eq!(
            skipped("/Users/someone/Chrome", "chromium", "unread", "skipped"),
            Err(RecordError::BadText("subject.id"))
        );
        for browser in Browser::ALL {
            assert_eq!(Browser::from_id(browser.as_str()), Some(browser));
            assert_eq!(serde_json::to_value(browser).unwrap(), json!(browser.as_str()));
        }
    }

    /// The folders outside the artifacts are no artifact either: one of
    /// two, on macOS, and only ever said to have been skipped.
    #[test]
    fn the_folders_outside_the_artifacts_are_only_ever_the_subject_of_a_skip() {
        let skipped = |id: &str, platform: &str, digest: &str, status: &str| {
            serde_json::from_value::<Record>(json!({
                "v": 1, "kind": "coverage", "collector": "macos.installed_items",
                "subject": {"kind": "folders", "platform": platform, "id": id, "digest": digest},
                "status": status, "reason": "no_privilege",
                "where": "Library/Application Support", "count": 3
            }))
            .unwrap()
            .validate()
        };
        assert_eq!(skipped("home", "macos", "unread", "skipped"), Ok(()));
        assert_eq!(skipped("system", "macos", "unread", "skipped"), Ok(()));
        assert_eq!(
            skipped("home", "macos", "unread", "unrecognized"),
            Err(RecordError::UnreadSubject)
        );
        let digest = "bd1:8aa0e5bf089ace014976eb8cae42a857ceb0604a7d2f00870419a3f03c588293";
        assert_eq!(skipped("home", "macos", digest, "skipped"), Err(RecordError::FoldersSubject));
        assert_eq!(
            skipped("/Users/someone", "macos", "unread", "skipped"),
            Err(RecordError::BadText("subject.id"))
        );
        assert_eq!(
            skipped("home", "android", "unread", "skipped"),
            Err(RecordError::BadText("subject.id"))
        );
    }

    #[test]
    fn grades_order_within_their_ladder() {
        assert!(Grade::Declares < Grade::Contains);
        assert!(Grade::Contains < Grade::Contacts);
        assert!(Grade::Contacts < Grade::Confirmed);
        assert!(Grade::Requested < Grade::Granted);
        assert!(Grade::Granted < Grade::Used);
        assert_eq!(Grade::Confirmed.ladder(), EdgeType::Channel);
        assert_eq!(Grade::Used.ladder(), EdgeType::Access);
    }

    #[test]
    fn artifact_and_coverage_records_round_trip() {
        let artifact = json!({
            "v": 1, "kind": "artifact", "collector": "macos.bundle",
            "subject": {
                "kind": "app", "platform": "macos", "id": "com.example.app",
                "digest": "bd1:8aa0e5bf089ace014976eb8cae42a857ceb0604a7d2f00870419a3f03c588293"
            },
            "facts": {
                "name": "Example", "team_id": "ABCDE12345", "sandbox": false,
                "files_scanned": 41, "bytes_scanned": 68_219_904
            }
        });
        let coverage = json!({
            "v": 1, "kind": "coverage", "collector": "macos.bundle",
            "subject": artifact["subject"],
            "status": "skipped", "reason": "encrypted_binary",
            "where": "Wrapper/X.app/X", "count": 1
        });
        let oversized = json!({
            "v": 1, "kind": "coverage", "collector": "macos.bundle",
            "subject": artifact["subject"],
            "status": "skipped", "reason": "over_budget",
            "where": "Contents/MacOS/Huge", "bytes": 2_147_483_649_u64, "count": 1
        });
        let miscased = json!({
            "v": 1, "kind": "coverage", "collector": "macos.bundle",
            "subject": artifact["subject"],
            "status": "skipped", "reason": "unexpected_case",
            "where": "Contents/frameworks", "count": 1
        });
        for tree in [artifact, coverage, oversized, miscased] {
            let record: Record = serde_json::from_value(tree.clone()).unwrap();
            record.validate().unwrap();
            assert_eq!(serde_json::to_value(&record).unwrap(), tree);
        }
    }

    /// An artifact that could not be read has no hash, and nothing can be
    /// said about its content: not that it holds something, not what it is,
    /// and not that it was looked at and not understood.
    #[test]
    fn an_unread_subject_carries_only_records_that_say_it_was_skipped() {
        let subject = json!({
            "kind": "app", "platform": "android", "id": "locked.apk", "digest": "unread"
        });
        let skipped = |reason: &str, count: u32| {
            json!({
                "v": 1, "kind": "coverage", "collector": "android.apk", "subject": subject,
                "status": "skipped", "reason": reason, "count": count
            })
        };
        for tree in [skipped("unreadable", 1), skipped("unreadable", 2)] {
            let record: Record = serde_json::from_value(tree.clone()).unwrap();
            record.validate().unwrap();
            assert_eq!(serde_json::to_value(&record).unwrap(), tree);
        }
        // The reasons are a fixed list, and a package that changed while it
        // was read has no reason of its own in it.
        assert!(serde_json::from_value::<Record>(skipped("changed", 1)).is_err());

        let refused =
            |tree: serde_json::Value| serde_json::from_value::<Record>(tree).unwrap().validate();
        let mut unrecognized = skipped("parse_error", 1);
        unrecognized["status"] = json!("unrecognized");
        assert_eq!(refused(unrecognized), Err(RecordError::UnreadSubject));
        let artifact = json!({
            "v": 1, "kind": "artifact", "collector": "android.apk", "subject": subject,
            "facts": {"files_scanned": 0, "bytes_scanned": 0}
        });
        assert_eq!(refused(artifact), Err(RecordError::UnreadSubject));
        let mut edge: serde_json::Value = serde_json::from_str(BITWARDEN_JSON).unwrap();
        edge["subject"]["digest"] = json!("unread");
        assert_eq!(refused(edge), Err(RecordError::UnreadSubject));
    }
}
