//! The vocabulary of the HTML report.
//!
//! Every word the report uses for a grade, a kind of evidence or a reason is
//! in this file, so the wording rule can be checked in one place (project
//! spec, "What can be observed, and what cannot"): the report states graded
//! facts, in the words *declares*, *ships*, *may access*, *contacted* and
//! *confirmed*, and never says more than its evidence supports. It never
//! says what an app or a company intends.

use alloc::format;
use alloc::string::String;

use xs_model::matcher::MatcherKind;
use xs_model::record::{
    CoverageReason, CoverageStatus, FOLDERS_GIVEN, FOLDERS_HOME, Grade, ItemState, Platform,
    Region, Scope,
};
use xs_model::{Claim, Confidence, access};

/// The channel ladder, lowest rung first.
pub(crate) const CHANNEL_LADDER: [Grade; 4] =
    [Grade::Declares, Grade::Contains, Grade::Contacts, Grade::Confirmed];
/// The access ladder, lowest rung first.
pub(crate) const ACCESS_LADDER: [Grade; 3] = [Grade::Requested, Grade::Granted, Grade::Used];

/// The name of a grade, as records and the JSON report spell it.
pub(crate) const fn grade_name(grade: Grade) -> &'static str {
    match grade {
        Grade::Declares => "declares",
        Grade::Contains => "contains",
        Grade::Contacts => "contacts",
        Grade::Confirmed => "confirmed",
        Grade::Requested => "requested",
        Grade::Granted => "granted",
        Grade::Used => "used",
    }
}

/// The class that colours the badge of a grade.
pub(crate) const fn grade_class(grade: Grade) -> &'static str {
    match grade {
        Grade::Declares => "grade g-declares",
        Grade::Contains => "grade g-contains",
        Grade::Contacts => "grade g-contacts",
        Grade::Confirmed => "grade g-confirmed",
        Grade::Requested => "grade g-requested",
        Grade::Granted => "grade g-granted",
        Grade::Used => "grade g-used",
    }
}

/// The graded fact in one or two plain words.
pub(crate) const fn grade_verb(grade: Grade) -> &'static str {
    match grade {
        Grade::Declares => "declares",
        Grade::Contains => "ships",
        Grade::Contacts => "contacted",
        Grade::Confirmed => "confirmed",
        Grade::Requested => "may access",
        Grade::Granted => "may access, allowed",
        Grade::Used => "accessed",
    }
}

/// What a grade shows, and what it does not.
pub(crate) const fn grade_meaning(grade: Grade) -> &'static str {
    match grade {
        Grade::Declares => {
            "The app's own files name this endpoint, for example as the address of its update \
             feed or as a domain in its privacy manifest. A declaration is not an observed \
             connection."
        }
        Grade::Contains => {
            "The app ships this code. That shows the code is present, not that it runs or \
             sends anything."
        }
        Grade::Contacts => {
            "A connection was recorded: the HTTP cache the app keeps on this device holds an \
             answer from there, so the app fetched from it at some time. That shows a \
             connection was made, and by itself not what was sent. If the app shows web pages, a \
             page may have asked for it."
        }
        Grade::Confirmed => {
            "The receiver's own records list the app as a sender, or a payload was inspected."
        }
        Grade::Requested => "The app asks for this permission.",
        Grade::Granted => "The permission was allowed on this device.",
        Grade::Used => "The operating system logged an access.",
    }
}

/// What the grade of `claim` shows. What is set up so that an app is
/// started on its own is graded like a permission it asks for, and is said
/// in its own words: nothing was asked of anyone, and a file does not say
/// who wrote it.
pub(crate) fn grade_meaning_of(claim: &Claim) -> &'static str {
    if claim.grade == Grade::Requested && claim.category == access::CATEGORY_BACKGROUND {
        return "A file that starts one of the app's programs, or that names the app, is in \
                place, or the app ships one. That shows it is set up: not who put the file \
                there, and not that the program is running now.";
    }
    grade_meaning(claim.grade)
}

/// The graded fact about a thing found in `apps` of the `scanned` apps:
/// `ships in 10 of 16 apps`.
pub(crate) fn found_words(grade: Grade, apps: u64, scanned: u64) -> String {
    let of = format!("{apps} of {}", plural(scanned, "app", "apps"));
    match grade {
        Grade::Declares => format!("declared by {of}"),
        Grade::Contains => format!("ships in {of}"),
        Grade::Contacts => format!("contacted by {of}"),
        Grade::Confirmed => format!("confirmed for {of}"),
        Grade::Requested => format!("{of} may access it"),
        Grade::Granted => format!("{of} may access it, and it was allowed on this device"),
        Grade::Used => format!("accessed by {of}"),
    }
}

pub(crate) const fn confidence_name(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::Low => "low",
        Confidence::Medium => "medium",
        Confidence::High => "high",
    }
}

/// Why a finding has the confidence it has.
pub(crate) const fn confidence_meaning(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::High => "a name read from a structured table, or the app's own declaration",
        Confidence::Medium => {
            "text found in the app's own code or in a binary's data, the shape of a request in \
             the app's cache, or a file outside the app that only names it"
        }
        Confidence::Low => "text found inside a bundled library or a resource",
    }
}

pub(crate) const fn platform_name(platform: Platform) -> &'static str {
    match platform {
        Platform::Android => "Android",
        Platform::Macos => "macOS",
        Platform::Chromium => "Chromium-family browser",
        Platform::Firefox => "Firefox",
    }
}

/// What kind of evidence a matcher gives, in plain words.
pub(crate) const fn matcher_words(matcher: MatcherKind) -> &'static str {
    match matcher {
        MatcherKind::ManifestComponent => "A component registered in the app's manifest",
        MatcherKind::AndroidClassPrefix => "Classes defined in the app's code",
        MatcherKind::ApkFile => "A file name inside the package",
        MatcherKind::DexString => "A text constant in the app's code",
        MatcherKind::NpmPackage => "An npm package listed in the app's archive",
        MatcherKind::ContentLiteral => "Text in a script",
        MatcherKind::AppleFramework => "A framework folder",
        MatcherKind::MachoDylib => "A library the binary links",
        MatcherKind::MachoObjcClass => "An Objective-C class name in a binary",
        MatcherKind::MachoToken => "Text in a binary's data",
        MatcherKind::PrivacyManifest => "A tracking domain the privacy manifest declares",
        MatcherKind::UpdateFeed => "The update feed the app's property list declares",
        MatcherKind::UsageDescription => "A usage description in the app's property list",
        MatcherKind::Entitlement => "An entitlement in the app's code signature",
        MatcherKind::AndroidPermission => "A permission the app's manifest asks for",
        MatcherKind::ExtensionManifest => "A permission the extension's manifest asks for",
        MatcherKind::CacheHost => "A host the app's own HTTP cache holds an answer from",
        MatcherKind::CacheParam => {
            "The names of the query parameters of a request in the app's own HTTP cache"
        }
        MatcherKind::CacheDelivery => {
            "The name the app's own HTTP cache stored as the one that answers for a host"
        }
        MatcherKind::CacheAlias => {
            "A host under the app's own domain whose other name (its DNS alias), as the app's \
             own HTTP cache stored it, is under this domain"
        }
        MatcherKind::CacheCertificate => {
            "A host under the app's own domain that answered with a certificate for a name \
             under this domain, as the app's own HTTP cache stored it"
        }
        MatcherKind::InstalledItem => {
            "Something set up so that a program of the app is started without the app being \
             opened"
        }
    }
}

/// The table or section a hit is in, in plain words.
pub(crate) const fn region_words(region: Region) -> &'static str {
    match region {
        Region::ClassDefs => "the table of classes the file defines",
        Region::DirEntries => "the names of the entries of the folder",
        Region::AsarHeader => "the file table of the archive",
        Region::Files => "the contents of its files",
        Region::ObjcClassname => "the section of Objective-C class names",
        Region::LoadCommands => "the load commands, which name linked libraries",
        Region::NonCode => "the bytes outside executable code",
        Region::EmbeddedScript => "a section that holds script text",
        Region::PropertyList => "the value under that key",
        Region::Components => "the components the manifest declares",
        Region::StringIds => "the table of text constants",
        Region::ZipEntries => "the names of the archive's entries",
        Region::Entitlements => "the entitlements in the code signature",
        Region::Permissions => "the permissions the manifest asks for",
        Region::ManifestKey => "the entries the manifest lists under that key",
        Region::HttpCache => {
            "the entries of the HTTP cache the app keeps in your home folder (hosts, the names \
             of query parameters, whether each was filled, the day of the request, DNS aliases \
             and certificate names; no page or cookie was read, and no parameter value is kept)"
        }
        Region::HomeFolder => "a file in your home folder, outside the app",
        Region::SystemFolder => "a file in the computer's shared folders, outside the app",
    }
}

/// What kind of code a file holds, in plain words.
pub(crate) const fn scope_words(scope: Scope) -> &'static str {
    match scope {
        Scope::AppCode => "the app's own code",
        Scope::Dependency => "a library shipped with the app",
        Scope::Runtime => "a language runtime or browser engine",
        Scope::Resource => "a data or documentation file",
    }
}

/// How often a marker was found. In the contents of files the count is of
/// files; anywhere else it is of matches.
pub(crate) fn count_words(region: Region, count: u32) -> String {
    match region {
        Region::Files => plural(count.into(), "file", "files"),
        Region::HttpCache => plural(count.into(), "cached answer", "cached answers"),
        _ => plural(count.into(), "match", "matches"),
    }
}

/// What the scan found on this Mac of the other side of an item outside the
/// app: for a Native Messaging manifest the browser whose folder holds it, and
/// the extension it lets start the app's program; for a job file, that only
/// the file says whose it is.
pub(crate) const fn state_words(state: ItemState) -> &'static str {
    match state {
        ItemState::BrowserUnused => {
            "The folder of this browser holds this file and no profile, so nothing shows that \
             the browser is used here."
        }
        ItemState::ExtensionAbsent => {
            "The extension is not installed in any profile of this browser, so nothing can \
             use this yet."
        }
        ItemState::ExtensionInstalled => {
            "The extension is installed in a profile of this browser, so it can start the \
             app's program and exchange messages with it."
        }
        ItemState::NamesApp => {
            "The file names this app and starts no program inside it. Any program can write \
             such a file, so it may not be the app's own."
        }
    }
}

/// What the marker of a piece of evidence is, as the label beside it.
pub(crate) const fn marker_label(matcher: MatcherKind) -> &'static str {
    match matcher {
        MatcherKind::CacheAlias | MatcherKind::CacheCertificate => "The app's own host",
        MatcherKind::InstalledItem => "Where",
        _ => "Marker",
    }
}

/// What the example of a piece of evidence is, as the label beside it.
pub(crate) const fn example_label(matcher: MatcherKind) -> &'static str {
    match matcher {
        MatcherKind::CacheAlias => "Answered under",
        MatcherKind::CacheCertificate => "Certificate for",
        MatcherKind::CacheHost | MatcherKind::CacheDelivery => "Name",
        MatcherKind::CacheParam => "Request",
        MatcherKind::InstalledItem => "Names",
        _ => "Example",
    }
}

/// What is said of an app whose HTTP cache was looked for and not found.
pub(crate) const NO_CACHE_FOUND: &str = "No HTTP cache of this app was found where the scan looks \
     for one, so this report does not show who the app contacted. An app that is not built on \
     Chromium keeps its cache elsewhere.";

/// What is said of a browser extension, whose scripts are never read.
pub(crate) const SCRIPTS_NOT_READ: &str = "The extension's scripts were not read, so this report \
     does not show which companies' code it ships.";

/// What is said of something outside the app whose name no record can carry.
pub(crate) const NO_NAME_TO_TELL: &str = "Its name holds characters a report does not carry, \
     such as a line break, so it is counted here and is not among the findings.";

/// Why something was not covered, in plain words.
pub(crate) const fn reason_words(reason: CoverageReason) -> &'static str {
    match reason {
        CoverageReason::NoPrivilege => "The scanner lacks the permission this needs.",
        CoverageReason::EncryptedBinary => {
            "The binary is encrypted. Its bytes are ciphertext, so they were not searched."
        }
        CoverageReason::OverBudget => "It is over one of the scanner's limits of size or count.",
        CoverageReason::ParseError => "It is damaged, or is not the format its name says.",
        CoverageReason::SupersededVersion => {
            "Older versions of the extension, left for the browser to remove, were not scanned."
        }
        CoverageReason::UnexpectedCase => {
            "Its name differs only in letter case from the one an app's layout fixes, so it \
             was not read as that part of the app."
        }
        CoverageReason::UnrecognizedRecord => {
            "It holds a record of a shape this version does not know."
        }
        CoverageReason::Unreadable => "The file system refused the read.",
        CoverageReason::UnsupportedFormat => "This version has no reader for the format.",
        CoverageReason::Missing => {
            "The app's own files name it, and it is not there as a file. A link in its place \
             is never followed."
        }
        CoverageReason::CompiledScript => {
            "Compiled JavaScript (a V8 code cache, .jsc). It was searched as bytes for the text \
             it stores as plain characters, the way a script is. Its compiled code was not \
             decoded, so an SDK whose names are stored another way would not be found, and \
             what the code does was not read."
        }
        CoverageReason::SharedName => {
            "More than one scanned app goes by the name of this folder, so what it holds \
             could not be said to be one app's. It was not read."
        }
        CoverageReason::CodeNotRead => {
            "The bundle looks like a launcher: it has settings for one and a program that \
             updates or sets up the app, and none of the app's own code. What it fetches and \
             keeps outside the bundle was not read, so this report does not cover it."
        }
        CoverageReason::HostList => {
            "It lists the hosts of many companies, as a page auditor, a content policy or a \
             block list does. A list does not show that the app ships their code, so what was \
             found only there was set aside and is not in this report: no company, and no code \
             that can inspect the device."
        }
        CoverageReason::NamesMany => {
            "The text in its compiled code names many companies. A list of companies does \
             that, and so does an app that ships the code of many, and the text does not tell \
             which it is. So nothing was reported from that text alone: no company, and no code \
             that can inspect the device."
        }
        CoverageReason::UnlistedHost => {
            "The cache also holds answers from hosts that no rule names for a cache and that are \
             not under a domain of the app's own. They were counted and are not listed: an app that shows web \
             pages keeps answers from the sites its user looked at."
        }
        CoverageReason::Link => {
            "It is a link to somewhere else. A link outside an app is never followed, so what \
             it leads to was not read."
        }
    }
}

/// What the folders outside the apps are called, by the id of their
/// subject: the user's own, those every user of the computer shares, or
/// those the scan was given.
pub(crate) fn folders_words(id: &str) -> &'static str {
    match id {
        FOLDERS_HOME => "Your home folder",
        FOLDERS_GIVEN => "The folders that were given",
        _ => "This computer's shared folders",
    }
}

pub(crate) const fn status_words(status: CoverageStatus) -> &'static str {
    match status {
        CoverageStatus::Skipped => "Not read",
        CoverageStatus::Unrecognized => "Read, not understood",
    }
}

/// `count` with the right form of a noun: `1 app`, `3 apps`.
pub(crate) fn plural(count: u64, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// A size for a reader: `676 bytes`, `4.9 kB`, `68.2 MB`. Decimal units, cut
/// and not rounded, by whole-number arithmetic. The exact number is in the
/// record.
pub(crate) fn size_words(bytes: u64) -> String {
    const UNITS: [(u64, &str); 3] = [(1_000_000_000, "GB"), (1_000_000, "MB"), (1_000, "kB")];
    for (unit, name) in UNITS {
        if bytes >= unit {
            let tenths = bytes / (unit / 10);
            return format!("{}.{} {name}", tenths / 10, tenths % 10);
        }
    }
    plural(bytes, "byte", "bytes")
}

/// `["a"]` as `a`, `["a", "b"]` as `a and b`, `["a", "b", "c"]` as
/// `a, b and c`.
pub(crate) fn list_words(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [only] => String::from(*only),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// The first twelve characters of a hex digest, for link text. The whole
/// digest is one click away.
pub(crate) fn short(hex: &str) -> &str {
    hex.get(..12).unwrap_or(hex)
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn grade_names_are_the_serialized_names() {
        for grade in CHANNEL_LADDER.into_iter().chain(ACCESS_LADDER) {
            let json = serde_json::to_string(&grade).unwrap();
            assert_eq!(json, format!("\"{}\"", grade_name(grade)));
        }
        assert!(CHANNEL_LADDER.is_sorted() && ACCESS_LADDER.is_sorted());
    }

    #[test]
    fn confidence_names_are_the_serialized_names() {
        for confidence in [Confidence::Low, Confidence::Medium, Confidence::High] {
            let json = serde_json::to_string(&confidence).unwrap();
            assert_eq!(json, format!("\"{}\"", confidence_name(confidence)));
        }
    }

    /// The wording rule: graded facts, in the spec's own words.
    #[test]
    fn the_graded_facts_are_the_spec_s_words() {
        assert_eq!(grade_verb(Grade::Contains), "ships");
        assert_eq!(grade_verb(Grade::Requested), "may access");
        assert_eq!(grade_verb(Grade::Contacts), "contacted");
        assert_eq!(grade_verb(Grade::Confirmed), "confirmed");
    }

    /// What the summary says of a thing found in some of the apps: the same
    /// graded facts, with the count. The words are the project spec's
    /// (declares, ships, may access, contacted, confirmed).
    #[test]
    fn a_thing_found_is_stated_as_a_graded_fact_with_its_count() {
        assert_eq!(found_words(Grade::Declares, 1, 16), "declared by 1 of 16 apps");
        assert_eq!(found_words(Grade::Contains, 10, 16), "ships in 10 of 16 apps");
        assert_eq!(found_words(Grade::Contacts, 2, 3), "contacted by 2 of 3 apps");
        assert_eq!(found_words(Grade::Confirmed, 1, 1), "confirmed for 1 of 1 app");
        assert_eq!(found_words(Grade::Requested, 3, 16), "3 of 16 apps may access it");
        assert_eq!(
            found_words(Grade::Granted, 1, 2),
            "1 of 2 apps may access it, and it was allowed on this device"
        );
        assert_eq!(found_words(Grade::Used, 1, 2), "accessed by 1 of 2 apps");
    }

    /// No word in the vocabulary says what an app or company intends.
    #[test]
    fn nothing_in_the_vocabulary_accuses() {
        let mut words: Vec<String> = Vec::new();
        for grade in CHANNEL_LADDER.into_iter().chain(ACCESS_LADDER) {
            words.push(found_words(grade, 2, 3));
            words.push(grade_verb(grade).to_string());
            words.push(grade_meaning(grade).to_string());
        }
        for matcher in MatcherKind::ALL {
            words.push(matcher_words(matcher).to_string());
        }
        for confidence in [Confidence::Low, Confidence::Medium, Confidence::High] {
            words.push(confidence_meaning(confidence).to_string());
        }
        for text in words {
            let lowercase = text.to_lowercase();
            for banned in ["spy", "spies", "steal", "leak", "surveil", "snoop", "track you"] {
                assert!(!lowercase.contains(banned), "`{banned}` in: {text}");
            }
        }
    }

    #[test]
    fn counts_take_the_right_form_of_the_noun() {
        assert_eq!(plural(0, "app", "apps"), "0 apps");
        assert_eq!(plural(1, "app", "apps"), "1 app");
        assert_eq!(plural(2, "company", "companies"), "2 companies");
        assert_eq!(count_words(Region::Files, 1), "1 file");
        assert_eq!(count_words(Region::ClassDefs, 2), "2 matches");
        assert_eq!(count_words(Region::HttpCache, 29), "29 cached answers");
    }

    #[test]
    fn sizes_are_cut_to_one_decimal() {
        assert_eq!(size_words(0), "0 bytes");
        assert_eq!(size_words(1), "1 byte");
        assert_eq!(size_words(999), "999 bytes");
        assert_eq!(size_words(1_000), "1.0 kB");
        assert_eq!(size_words(4_959), "4.9 kB");
        assert_eq!(size_words(68_219_904), "68.2 MB");
        assert_eq!(size_words(2_147_483_649), "2.1 GB");
        assert_eq!(size_words(u64::MAX), "18446744073.7 GB");
    }

    #[test]
    fn lists_read_as_a_sentence_does() {
        assert_eq!(list_words(&[]), "");
        assert_eq!(list_words(&["a"]), "a");
        assert_eq!(list_words(&["a", "b"]), "a and b");
        assert_eq!(list_words(&["a", "b", "c"]), "a, b and c");
    }

    #[test]
    fn a_short_id_is_a_prefix() {
        assert_eq!(short("0123456789abcdef"), "0123456789ab");
        assert_eq!(short("abc"), "abc");
    }
}
