//! The findings as a table for a terminal: what a scan prints, so that a
//! person sees what was found without opening the report.
//!
//! It is drawn from the same view as the HTML report, so the two never
//! disagree. Under each app are the companies whose code or servers were
//! found in it, and under each company what was found, with its category,
//! its grade and its confidence. Then, where there are any: the hosts of the
//! app's own that a name under another domain answers for, with that name
//! and who is behind it; the code that can inspect the device; what names no
//! company; and how many permissions the app asks for. After the apps comes
//! what the scan did not read.
//!
//! Under a service whose request was found in an app's HTTP cache, and whose
//! rule says what its fields hold, is what those requests carried: in how
//! many of them each kind of data was, and on which days.
//!
//! A scan of a whole machine finds more than a screen holds. Unless the
//! whole table is asked for, it lists the [`TABLE_APPS`] apps a person would
//! look at first and [`TABLE_ROWS`] findings of each, names the code that
//! can inspect the device and what names no company on a line each, and
//! says how many more the report has: it never reads as if that were all.
//! The only app of a scan is listed in full, up to a length no app is
//! likely to reach.
//!
//! Every line fits [`WIDTH`] columns unless a single name is longer than
//! that. The values come out of scanned apps, so each is passed through
//! [`plain`] first: an app's name cannot reach the terminal as an escape
//! sequence. The only escape sequences in the table are the ones that
//! colour it, and only when [`TableStyle::colour`] asks for them.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Reverse;

use xs_model::carried::DataGroup;
use xs_model::claim::{
    CATEGORY_CLOAKED_HOST, CATEGORY_CONTENT_DELIVERY, CATEGORY_DEVICE_INSPECTION,
    CATEGORY_FRAUD_DETECTION, Party,
};
use xs_model::pack::{Entity, Pack};
use xs_model::record::{EdgeRecord, Grade, Record, SubjectKind, declared};
use xs_model::{Claim, Confidence, EvidenceSet, MatcherKind};

use crate::carried::{CAVEAT, Summary};
use crate::html::view::{App, Finding, View};
use crate::html::words::{confidence_name, grade_name, list_words, plural};
use crate::html::{build_words, plain, words};
use crate::{RenderError, ReportMeta, check_honest, not_checked, not_read, unlisted_hosts};

/// The width the table is kept within.
pub const WIDTH: usize = 80;

/// How many apps the table lists before it says how many more the report
/// has.
pub const TABLE_APPS: usize = 5;

/// How many findings of one app the table lists when it lists more than one
/// app, before it says how many more the report has.
pub const TABLE_ROWS: usize = 6;

/// How many findings it lists of the only app it lists.
const ROWS_OF_ONE_APP: usize = 30;

/// How many names a line lists before it says how many more there are.
const NAMED: usize = 3;

/// The widest the column of what was found gets.
const NAME_WIDTH: usize = 30;
/// The widest the column of categories gets.
const CATEGORY_WIDTH: usize = 24;

/// How the table is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableStyle {
    /// Whether headings and grades are marked with ANSI colours. The text
    /// is the same either way: colour adds escape sequences and nothing
    /// else.
    pub colour: bool,
    /// Whether every app and every finding is listed. Otherwise the table
    /// is cut to [`TABLE_APPS`] apps and a few findings of each, and says
    /// how many more the report has.
    pub whole: bool,
}

/// The findings as a table for a terminal, ending with a newline.
///
/// `pack` is the rule pack the claims were derived with, as for
/// [`html`](crate::html). For the same claims, evidence, `meta`, pack and
/// `style` it is the same text, whatever order the claims are given in.
///
/// # Errors
///
/// Fails where [`html`](crate::html) fails.
pub fn table(
    claims: &[Claim],
    evidence: &EvidenceSet,
    meta: &ReportMeta,
    pack: &Pack,
    style: TableStyle,
) -> Result<String, RenderError> {
    check_honest(claims, evidence)?;
    if meta.packs != pack.refs() {
        return Err(RenderError::PackMismatch);
    }
    let view = View::new(claims, evidence, pack)?;
    let pen = Pen { colour: style.colour };
    let mut out = Lines::default();

    let mut blocks = blocks(&view);
    blocks.sort_by_key(Block::order);
    let found = blocks.len();
    let listed = if style.whole { found } else { found.min(TABLE_APPS) };
    blocks.truncate(listed);
    let rows_each = match (style.whole, listed) {
        (true, _) => usize::MAX,
        (false, 1) => ROWS_OF_ONE_APP,
        (false, _) => TABLE_ROWS,
    };
    // One app is listed in full; of several, each is cut to what matters.
    let detailed = style.whole || listed == 1;
    let parts: Vec<Vec<Part>> =
        blocks.iter().map(|block| block.parts(detailed, style.whole)).collect();
    let columns = Columns::of(parts.iter().flatten().flat_map(|part| &part.rows));

    if parts.iter().flatten().any(|part| !part.rows.is_empty()) {
        out.push(pen.dim("App"));
        out.push(pen.dim("  Company"));
        out.push(pen.dim(&columns.row("What was found", "Category", "Grade, confidence")));
    }
    // Apps that would be named alike are told apart by their app ids, and
    // two builds of one app by the start of their digests.
    let mut names: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut ids: BTreeMap<(String, String, &str), usize> = BTreeMap::new();
    for block in &blocks {
        *names.entry((block.title(), block.kind())).or_default() += 1;
        *ids.entry((block.title(), block.kind(), block.app.subject.id.as_str())).or_default() += 1;
    }
    let mut grades: BTreeSet<Grade> = BTreeSet::new();
    for (block, parts) in blocks.iter().zip(&parts) {
        out.gap();
        let alike = |count: Option<&usize>| count.is_some_and(|&count| count > 1);
        let told_by = Alike {
            name: alike(names.get(&(block.title(), block.kind()))),
            id: alike(ids.get(&(block.title(), block.kind(), block.app.subject.id.as_str()))),
        };
        block.heading(&mut out, &pen, told_by);
        grades.extend(block.draw(&mut out, &pen, &columns, parts, rows_each, detailed));
    }

    let (apps, extensions) = counts(view.read_apps().map(|app| app.subject.kind));
    let (with_apps, with_extensions) =
        counts(view.apps.iter().filter(|app| app.findings > 0).map(|app| app.subject.kind));
    let (listed_apps, listed_extensions) =
        counts(blocks.iter().map(|block| block.app.subject.kind));
    let none = (apps.saturating_sub(with_apps), extensions.saturating_sub(with_extensions));
    out.gap();
    if let Some(more) = subjects(
        with_apps.saturating_sub(listed_apps),
        with_extensions.saturating_sub(listed_extensions),
        "more ",
    ) {
        let verb = if found - listed == 1 { "is" } else { "are" };
        out.wrapped(
            &format!(
                "{more} with findings {verb} in the report. `exposure scan --table-only` lists \
                 every one."
            ),
            "",
            "",
        );
    }
    match (found, subjects(none.0, none.1, if found == 0 { "" } else { "other " })) {
        (0, None) => out.push(String::from("Nothing was read.")),
        (_, Some(none)) => out.wrapped(&format!("No finding in {none}."), "", ""),
        (_, None) => {}
    }

    legend(&mut out, &pen, &grades);
    unread(&mut out, &pen, &view, evidence, meta);
    Ok(out.text())
}

/// How many apps and how many browser extensions are among `kinds`.
fn counts(kinds: impl Iterator<Item = SubjectKind>) -> (u64, u64) {
    kinds.fold((0, 0), |(apps, extensions), kind| match kind {
        SubjectKind::Extension => (apps, extensions + 1),
        _ => (apps + 1, extensions),
    })
}

/// `3 apps and 2 browser extensions`, with `which` before each noun, as in
/// `3 more apps`, or nothing when there is neither.
fn subjects(apps: u64, extensions: u64, which: &str) -> Option<String> {
    let counted = |count: u64, one: &str, many: &str| {
        (count > 0).then(|| format!("{count} {which}{}", if count == 1 { one } else { many }))
    };
    let apps = counted(apps, "app", "apps");
    let extensions = counted(extensions, "browser extension", "browser extensions");
    match (apps, extensions) {
        (Some(apps), Some(extensions)) => Some(format!("{apps} and {extensions}")),
        (one, other) => one.or(other),
    }
}

/// Where a finding stands among those a person would look at first, lowest
/// first. It follows the checklist of the report: code of a company in a
/// category the headline counts, or an answer from its servers in the app's
/// cache, comes first; then a fraud or bot-detection
/// service, another company behind a name of the app's own, a tracking
/// domain the app declares, and what the first rests on weak evidence for;
/// then the other services of other companies; then the rest.
fn rank(finding: &Finding<'_>) -> u8 {
    let claim = finding.claim;
    let category = claim.category.as_str();
    let named = finding.company.is_some();
    let weak = claim.confidence == Confidence::Low;
    let counted = finding.category.headline;
    let notable = category == CATEGORY_FRAUD_DETECTION || category == CATEGORY_CLOAKED_HOST;
    // An update feed, or a network that mostly carries the publisher's own
    // servers: nothing to act on.
    let own_way = category == CATEGORY_CONTENT_DELIVERY
        || declared::category(declared::UPDATE_FEED) == Some(category);
    let tracking = declared::category(declared::TRACKING_DOMAIN) == Some(category);
    if claim.party == Party::First || own_way {
        3
    } else if named && counted && !weak {
        0
    } else if tracking || (named && (counted || (notable && !weak))) {
        1
    } else if named {
        2
    } else {
        3
    }
}

/// The order of findings under one heading: what a person would look at
/// first, then the higher grade, then the higher confidence, then by name.
fn in_order(findings: &mut [&Finding<'_>]) {
    findings.sort_by_key(|finding| {
        let claim = finding.claim;
        (
            rank(finding),
            Reverse(claim.grade),
            Reverse(claim.confidence),
            claim.object.name.to_lowercase(),
            claim.object.id.as_str(),
        )
    });
}

/// What another app the table lists has in common with this one.
#[derive(Clone, Copy)]
struct Alike {
    /// The name, the version and the kind.
    name: bool,
    /// Those and the app id: another build of the same app.
    id: bool,
}

/// What was found in one app.
struct Block<'v, 'a> {
    /// Where the app is in [`View::apps`].
    at: usize,
    app: &'v App<'a>,
    /// The companies the findings name, each with its findings.
    companies: Vec<(&'a Entity, Vec<&'v Finding<'a>>)>,
    /// The domains that answer for a host of the app's own.
    behind: Vec<&'v Finding<'a>>,
    /// The code that can inspect the device.
    inspection: Vec<&'v Finding<'a>>,
    /// The rest that names no company: components, hosts no rule lists and
    /// the tracking domains the app declares.
    unnamed: Vec<&'v Finding<'a>>,
    /// What the app may access.
    access: Vec<&'v Finding<'a>>,
}

/// The apps with findings, each with what was found in it.
fn blocks<'v, 'a>(view: &'v View<'a>) -> Vec<Block<'v, 'a>> {
    let mut blocks: BTreeMap<usize, Block<'v, 'a>> = BTreeMap::new();
    for company in &view.companies {
        for group in &company.apps {
            let Some(block) = block_of(&mut blocks, view, group.app) else { continue };
            let (behind, named): (Vec<_>, Vec<_>) = group
                .findings
                .iter()
                .partition(|finding| finding.claim.category == CATEGORY_CLOAKED_HOST);
            block.behind.extend(behind);
            if !named.is_empty() {
                block.companies.push((company.entity, named));
            }
        }
    }
    for group in &view.unnamed {
        let Some(block) = block_of(&mut blocks, view, group.app) else { continue };
        for finding in &group.findings {
            match finding.claim.category.as_str() {
                CATEGORY_CLOAKED_HOST => block.behind.push(finding),
                CATEGORY_DEVICE_INSPECTION => block.inspection.push(finding),
                _ => block.unnamed.push(finding),
            }
        }
    }
    for group in &view.access {
        let Some(block) = block_of(&mut blocks, view, group.app) else { continue };
        block.access.extend(&group.findings);
    }
    let mut blocks: Vec<Block<'v, 'a>> = blocks.into_values().collect();
    for block in &mut blocks {
        for (_, findings) in &mut block.companies {
            in_order(findings);
        }
        block.companies.sort_by_key(|&(entity, ref findings)| {
            (
                findings.iter().map(|finding| rank(finding)).min(),
                Reverse(findings.iter().map(|finding| finding.claim.grade).max()),
                Reverse(findings.iter().map(|finding| finding.claim.confidence).max()),
                entity.name.to_lowercase(),
                entity.id.as_str(),
            )
        });
        in_order(&mut block.behind);
        in_order(&mut block.inspection);
        in_order(&mut block.unnamed);
        block.access.sort_by_key(|finding| {
            let claim = finding.claim;
            (claim.object.name.to_lowercase(), claim.object.id.as_str())
        });
    }
    blocks
}

/// The block of the app at `at` in [`View::apps`], made when it is first
/// asked for.
fn block_of<'m, 'v, 'a>(
    blocks: &'m mut BTreeMap<usize, Block<'v, 'a>>,
    view: &'v View<'a>,
    at: usize,
) -> Option<&'m mut Block<'v, 'a>> {
    let app = view.apps.get(at)?;
    Some(blocks.entry(at).or_insert_with(|| Block {
        at,
        app,
        companies: Vec::new(),
        behind: Vec::new(),
        inspection: Vec::new(),
        unnamed: Vec::new(),
        access: Vec::new(),
    }))
}

/// One line of the table: a thing that was found, or a host of the app's
/// own with who answers for it.
struct Row {
    name: String,
    /// The category. Empty where the heading says it.
    category: String,
    grade: Grade,
    confidence: Confidence,
    /// What is said under the row.
    under: Vec<Under>,
}

/// Something said under a row.
enum Under {
    /// A sentence.
    Text(String),
    /// A kind of data, and how many requests carried it.
    Count(&'static str, String),
}

impl Row {
    fn of(finding: &Finding<'_>, category: bool) -> Self {
        Self {
            name: plain(&finding.claim.object.name),
            category: if category { plain(finding.category.name) } else { String::new() },
            grade: finding.claim.grade,
            confidence: finding.claim.confidence,
            under: Vec::new(),
        }
    }
}

/// What the requests of a service carried, for under its row: who the
/// person is and what they had open, kind by kind, and what it says of the
/// device in a sentence. In the `whole` table every kind has its line.
fn carried_lines(carried: &Summary, whole: bool) -> Vec<Under> {
    let mut lines = Vec::new();
    lines.push(Under::Text(format!("{} carried:", carried.subject())));
    let groups: &[DataGroup] = if whole {
        &[DataGroup::PersonAndPage, DataGroup::Device, DataGroup::Request]
    } else {
        &[DataGroup::PersonAndPage]
    };
    for &group in groups {
        lines.extend(carried.kinds(group).map(|(kind, count)| Under::Count(kind.name(), count)));
    }
    if !whole {
        let (seen, all) = carried.seen(DataGroup::Device);
        if !seen.is_empty() {
            lines.push(Under::Text(format!(
                "And {} of {all} kinds of data about the device and the browser: {}.",
                seen.len(),
                seen.join("; "),
            )));
        }
    }
    lines.push(Under::Text(carried.days()));
    lines.extend(carried.left_out().map(Under::Text));
    lines.push(Under::Text(String::from(CAVEAT)));
    lines
}

/// What a group of rows is under.
enum Heading<'a> {
    /// A company, and whether it publishes the app.
    Company(&'a Entity, bool),
    /// Hosts of the app's own that a name under another domain answers for.
    Behind,
    /// Code that can inspect the device, under the name the pack gives the
    /// category.
    Inspection(&'a str),
    /// What names no company.
    Unnamed,
}

/// A heading and the rows under it.
struct Part<'a> {
    heading: Heading<'a>,
    rows: Vec<Row>,
}

impl<'v, 'a> Block<'v, 'a> {
    /// The findings' records a claim rests on.
    fn edges<'s>(&'s self, claim: &'s Claim) -> impl Iterator<Item = &'s EdgeRecord> {
        let records = &self.app.records;
        claim.evidence.iter().filter_map(move |id| {
            let at = records.binary_search_by(|(other, _)| (*other).cmp(id)).ok()?;
            match records.get(at)? {
                (_, Record::Edge(edge)) => Some(edge),
                _ => None,
            }
        })
    }

    /// The row of a finding that names a company, with what its requests
    /// carried under it.
    fn row(&self, finding: &Finding<'_>, whole: bool) -> Row {
        let mut row = Row::of(finding, true);
        if let Some(carried) = Summary::of(self.edges(finding.claim)) {
            row.under = carried_lines(&carried, whole);
        }
        row
    }

    /// Every finding about a channel, whatever it is listed under.
    fn channels(&self) -> impl Iterator<Item = &'v Finding<'a>> {
        self.companies
            .iter()
            .flat_map(|(_, findings)| findings)
            .chain(&self.behind)
            .chain(&self.inspection)
            .chain(&self.unnamed)
            .copied()
    }

    /// Where the app sorts: the apps with the most a person would look at
    /// first come first ([`rank`]), then those with more findings, then by
    /// name as the report lists them.
    fn order(&self) -> ([Reverse<usize>; 4], Reverse<usize>, usize) {
        let mut ranks = [0_usize; 4];
        for finding in self.channels() {
            if let Some(count) = ranks.get_mut(usize::from(rank(finding))) {
                *count += 1;
            }
        }
        (ranks.map(Reverse), Reverse(self.access.len()), self.at)
    }

    /// The headings of the app and the rows under each, in the order they
    /// are listed: the companies other than the publisher, what is behind a
    /// name of the app's own, the code that can inspect the device, the
    /// publisher's own services, and what names no company. Unless
    /// `detailed`, the code that can inspect the device and what names no
    /// company are left to a line each ([`Self::draw`]). `whole` is whether
    /// everything is listed ([`TableStyle::whole`]).
    fn parts(&self, detailed: bool, whole: bool) -> Vec<Part<'a>> {
        let company = |own: bool| {
            self.companies
                .iter()
                .filter(move |(_, findings)| {
                    findings.iter().all(|finding| finding.claim.party == Party::First) == own
                })
                .map(move |&(entity, ref findings)| Part {
                    heading: Heading::Company(entity, own),
                    rows: findings.iter().map(|finding| self.row(finding, whole)).collect(),
                })
        };
        let mut parts: Vec<Part<'a>> = company(false).collect();
        parts.push(Part { heading: Heading::Behind, rows: self.behind_rows() });
        if let Some(first) = self.inspection.first()
            && detailed
        {
            parts.push(Part {
                heading: Heading::Inspection(first.category.name),
                rows: self.inspection.iter().map(|finding| Row::of(finding, false)).collect(),
            });
        }
        parts.extend(company(true));
        if detailed {
            parts.push(Part {
                heading: Heading::Unnamed,
                rows: self.unnamed.iter().map(|finding| self.row(finding, whole)).collect(),
            });
        }
        parts.retain(|part| !part.rows.is_empty());
        parts
    }

    /// A row for each host of the app's own that a name under another
    /// domain answers for, with that name, the certificate it showed and
    /// who is behind the domain, as far as the rule pack says.
    fn behind_rows(&self) -> Vec<Row> {
        let mut rows = Vec::new();
        for finding in &self.behind {
            let claim = finding.claim;
            // The app's own host, then the names it was answered under and
            // the names on the certificates.
            let mut hosts: BTreeMap<&str, (BTreeSet<&str>, BTreeSet<&str>)> = BTreeMap::new();
            for edge in self.edges(claim) {
                let proof = &edge.proof;
                let names = hosts.entry(proof.token.as_str()).or_default();
                match (proof.matcher, proof.example.as_deref()) {
                    (MatcherKind::CacheAlias, Some(name)) => names.0.insert(name),
                    (MatcherKind::CacheCertificate, Some(name)) => names.1.insert(name),
                    _ => false,
                };
            }
            for (host, (aliases, certificates)) in hosts {
                if aliases.is_empty() && certificates.is_empty() {
                    continue;
                }
                let mut how: Vec<String> = Vec::new();
                if !aliases.is_empty() {
                    how.push(format!("under the name {}", named(&aliases)));
                }
                if !certificates.is_empty() {
                    how.push(format!("with a certificate for {}", named(&certificates)));
                }
                let how = how.join(", ");
                let detail = match finding.company {
                    Some(company) => format!("Answered by {} {how}.", company.name),
                    None => format!(
                        "Answered {how}. Who runs {} is not known to this report: it may be \
                         the publisher's own.",
                        claim.object.name,
                    ),
                };
                rows.push(Row {
                    name: plain(host),
                    category: String::new(),
                    grade: claim.grade,
                    confidence: claim.confidence,
                    under: vec![Under::Text(plain(&detail))],
                });
            }
        }
        rows
    }

    /// The name of the app and its version, as the table shows them.
    fn title(&self) -> String {
        let mut title = plain(self.app.title());
        if let Some(version) = &self.app.subject.version {
            title.push(' ');
            title.push_str(&plain(version));
        }
        title
    }

    /// What kind of thing the app is, in a few words.
    fn kind(&self) -> String {
        let subject = self.app.subject;
        match (subject.kind, self.app.browser) {
            (SubjectKind::Extension, Some(browser)) => format!("extension in {}", browser.name()),
            (SubjectKind::Extension, None) => {
                format!("{} extension", words::platform_name(subject.platform))
            }
            _ => format!("{} app", words::platform_name(subject.platform)),
        }
    }

    /// Writes the line that names the app and says what kind of thing it
    /// is, with its app id when another app in the table is named alike,
    /// or the start of its build digest when that one has the same app id
    /// too.
    fn heading(&self, out: &mut Lines, pen: &Pen, alike: Alike) {
        let mut kind = self.kind();
        match build_words(self.app.subject) {
            // The same app twice: its id would not tell the two apart.
            Some(build) if alike.id => {
                kind.push_str(", build ");
                kind.push_str(&build);
            }
            _ if alike.name => {
                kind.push_str(", ");
                kind.push_str(&plain(&self.app.subject.id));
            }
            _ => {}
        }
        let (title, kind) = (self.title(), format!("({kind})"));
        if title.chars().count() + 1 + kind.chars().count() <= WIDTH {
            out.push(format!("{} {}", pen.bold(&title), pen.dim(&kind)));
        } else {
            // A long name and a long app id: each on a line of its own.
            out.push(pen.bold(&title));
            out.push(format!("  {}", pen.dim(&kind)));
        }
    }

    /// Writes what was found in the app under each heading, at most
    /// `rows_each` findings in all, and how many permissions it asks for.
    /// Unless `detailed`, the code that can inspect the device and what
    /// names no company are named on a line each. Returns the grades of the
    /// rows it wrote.
    fn draw(
        &self,
        out: &mut Lines,
        pen: &Pen,
        columns: &Columns,
        parts: &[Part<'_>],
        rows_each: usize,
        detailed: bool,
    ) -> BTreeSet<Grade> {
        let mut grades = BTreeSet::new();
        let total: usize = parts.iter().map(|part| part.rows.len()).sum();
        let mut shown = 0;
        for part in parts {
            if shown == rows_each {
                break;
            }
            out.push(match part.heading {
                Heading::Company(entity, own) => {
                    let note = if own { pen.dim(" (publishes this app)") } else { String::new() };
                    format!("  {}{note}", plain(&entity.name))
                }
                Heading::Behind => format!("  {}", pen.mark("Behind a first-party name")),
                Heading::Inspection(name) => format!("  {}", pen.mark(&plain(name))),
                Heading::Unnamed => String::from("  No company named"),
            });
            for row in part.rows.iter().take(rows_each - shown) {
                grades.insert(row.grade);
                let grade = match row.grade {
                    Grade::Contacts | Grade::Confirmed => pen.mark(grade_name(row.grade)),
                    _ => String::from(grade_name(row.grade)),
                };
                let confidence = match row.confidence {
                    Confidence::Low => pen.dim(confidence_name(row.confidence)),
                    _ => String::from(confidence_name(row.confidence)),
                };
                out.push(columns.row(&row.name, &row.category, &format!("{grade}, {confidence}")));
                let width = row.under.iter().map(|under| match under {
                    Under::Text(_) => 0,
                    Under::Count(name, _) => name.chars().count(),
                });
                let width = width.max().unwrap_or(0);
                for under in &row.under {
                    match under {
                        Under::Text(text) => out.wrapped(text, "      ", "      "),
                        Under::Count(name, count) => {
                            out.push(format!("        {name:<width$}  {count}"));
                        }
                    }
                }
                shown += 1;
            }
        }
        if total > shown {
            let more = plural((total - shown) as u64, "more finding", "more findings");
            out.push(format!("    and {more} in the report"));
        }
        let mut counted = |lead: &str, marked: bool, findings: &[&Finding<'_>]| {
            let mut names: Vec<String> = Vec::new();
            for finding in findings {
                let name = plain(&finding.claim.object.name);
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            if !findings.is_empty() {
                out.push(count_line(pen, lead, marked, findings.len(), &names));
            }
        };
        if !detailed {
            if let Some(first) = self.inspection.first() {
                counted(&plain(first.category.name), true, &self.inspection);
            }
            counted("No company named", false, &self.unnamed);
        }
        counted("Permissions", false, &self.access);
        grades
    }
}

/// The names of a set as a sentence lists them, the first few and how many
/// more there are.
fn named(names: &BTreeSet<&str>) -> String {
    let names: Vec<String> = names.iter().map(|&name| String::from(name)).collect();
    some_of(&names)
}

/// The line that counts what is under `lead` and names it ([`one_line`]).
/// A lead that is `marked` is coloured after the line is measured, so that
/// colour leaves out no name the plain line has.
fn count_line(pen: &Pen, lead: &str, marked: bool, count: usize, names: &[String]) -> String {
    let start = format!("  {lead}");
    let line = one_line(&format!("{start}: {count}"), names);
    match line.strip_prefix(&start) {
        Some(rest) if marked => format!("  {}{rest}", pen.mark(lead)),
        _ => line,
    }
}

/// `lead` and as many of `names` after it, in brackets, as one line of the
/// table holds, with how many more there are. The names are set apart by
/// commas, or by semicolons when a name has a comma of its own.
fn one_line(lead: &str, names: &[String]) -> String {
    let between = if names.iter().any(|name| name.contains(',')) { "; " } else { ", " };
    let mut line = String::from(lead);
    for (at, name) in names.iter().enumerate() {
        let open = if at == 0 { " (" } else { between };
        let left = names.len() - at - 1;
        // What has to follow the name for the line to end well.
        let close = if left == 0 { String::from(")") } else { format!(" and {left} more)") };
        let fits = |text: &str| {
            line.chars().count() + open.len() + text.chars().count() + close.chars().count()
                <= WIDTH
        };
        if !fits(name) {
            if at > 0 {
                line.push_str(&format!(" and {} more)", left + 1));
            }
            return line;
        }
        line.push_str(open);
        line.push_str(name);
    }
    if !names.is_empty() {
        line.push(')');
    }
    line
}

/// The first few of `names` and how many more there are.
fn some_of(names: &[String]) -> String {
    let all: Vec<&str> = names.iter().map(String::as_str).collect();
    if all.len() <= NAMED + 1 {
        return list_words(&all);
    }
    let shown = all.get(..NAMED).unwrap_or(&all).join(", ");
    format!("{shown} and {} more", all.len() - NAMED)
}

/// How far a row is indented.
const INDENT: usize = 4;
/// The space between two columns.
const GAP: usize = 2;

/// How wide the columns of the rows are.
struct Columns {
    name: usize,
    category: usize,
}

impl Columns {
    /// Wide enough for the longest name and the longest category among
    /// `rows`, within [`NAME_WIDTH`] and [`CATEGORY_WIDTH`].
    fn of<'r>(rows: impl Iterator<Item = &'r Row>) -> Self {
        let mut columns = Self { name: "What was found".len(), category: "Category".len() };
        let mut alone = 0;
        for row in rows {
            let name = row.name.chars().count();
            if row.category.is_empty() {
                alone = alone.max(name);
            } else {
                columns.name = columns.name.max(name);
                columns.category = columns.category.max(row.category.chars().count());
            }
        }
        columns.name = columns.name.min(NAME_WIDTH);
        columns.category = columns.category.min(CATEGORY_WIDTH);
        // A name with no category beside it runs into that column: widen
        // the columns for the longest such name, as far as they may go.
        let short = alone.saturating_sub(columns.name + GAP + columns.category);
        let wider = short.min(CATEGORY_WIDTH - columns.category);
        columns.category += wider;
        columns.name += (short - wider).min(NAME_WIDTH - columns.name);
        columns
    }

    /// One row. A name with no category beside it may run into that
    /// column; a cell longer than its column ends the line, and the rest of
    /// the row goes under it, in its own columns.
    fn row(&self, name: &str, category: &str, last: &str) -> String {
        let mut out = " ".repeat(INDENT);
        let cell = |out: &mut String, text: &str, start: usize, width: usize| {
            out.push_str(text);
            let used = text.chars().count();
            if used > width {
                out.push('\n');
                out.push_str(&" ".repeat(start + width));
            } else {
                out.push_str(&" ".repeat(width - used));
            }
            out.push_str(&" ".repeat(GAP));
        };
        if category.is_empty() {
            cell(&mut out, name, INDENT, self.name + GAP + self.category);
        } else {
            cell(&mut out, name, INDENT, self.name);
            cell(&mut out, category, INDENT + self.name + GAP, self.category);
        }
        out.push_str(last);
        out
    }
}

/// What the grades in the table show, a line each, and what confidence is.
fn legend(out: &mut Lines, pen: &Pen, grades: &BTreeSet<Grade>) {
    if grades.is_empty() {
        return;
    }
    out.gap();
    for &grade in grades {
        let shows = match grade {
            Grade::Declares => "the app's own files name it; no connection was observed",
            Grade::Contains => "the app ships the code; that does not show that it runs",
            Grade::Contacts => {
                "the app's cache has an answer from there, which a web page shown in the app may \
                 have asked for; by itself not what was sent"
            }
            Grade::Confirmed => "the receiver lists the app as a sender, or a payload was read",
            Grade::Requested | Grade::Granted | Grade::Used => continue,
        };
        for line in wrap(&format!("{}: {shows}.", grade_name(grade)), "", "  ") {
            out.push(pen.dim(&line));
        }
    }
    out.push(pen.dim("Confidence is how direct the evidence is: high, medium or low."));
}

/// What the scan did not read: what it reads only when asked, what it could
/// not look at at all, and how many coverage notes the report has.
fn unread(out: &mut Lines, pen: &Pen, view: &View<'_>, evidence: &EvidenceSet, meta: &ReportMeta) {
    let mut items: Vec<String> = Vec::new();
    for item in not_read(evidence, &meta.also_read) {
        items.push(plain(&format!("{}{}", item.sentence(), item.named())));
    }
    for item in not_checked(evidence) {
        items.push(plain(&item.sentence()));
    }
    items.extend(unlisted_hosts(evidence));
    if view.coverage_notes > 0 {
        items.push(format!(
            "{}: what the scan set aside or could not interpret, each in the report with its \
             reason",
            plural(view.coverage_notes, "coverage note", "coverage notes"),
        ));
    }
    if items.is_empty() {
        return;
    }
    out.gap();
    out.push(pen.bold("Not read"));
    for item in items {
        out.wrapped(&item, "  - ", "    ");
    }
}

/// Marks text for a terminal, or leaves it as it is.
struct Pen {
    colour: bool,
}

impl Pen {
    fn paint(&self, code: &str, text: &str) -> String {
        if self.colour && !text.is_empty() {
            // A row that broke over two lines is marked line by line, so
            // that no mark is left open at the end of a line.
            text.split('\n')
                .map(|line| format!("\u{1b}[{code}m{line}\u{1b}[0m"))
                .collect::<Vec<String>>()
                .join("\n")
        } else {
            String::from(text)
        }
    }

    fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }

    fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }

    /// What a person should not miss: yellow.
    fn mark(&self, text: &str) -> String {
        self.paint("33", text)
    }
}

/// The lines of the table.
#[derive(Default)]
struct Lines {
    lines: Vec<String>,
}

impl Lines {
    fn push(&mut self, line: String) {
        self.lines.push(line);
    }

    /// An empty line, unless the table is empty or already ends with one.
    fn gap(&mut self) {
        if self.lines.last().is_some_and(|line| !line.is_empty()) {
            self.lines.push(String::new());
        }
    }

    /// `text` as lines within [`WIDTH`] ([`wrap`]).
    fn wrapped(&mut self, text: &str, first: &str, rest: &str) {
        self.lines.extend(wrap(text, first, rest));
    }

    fn text(mut self) -> String {
        while self.lines.last().is_some_and(String::is_empty) {
            self.lines.pop();
        }
        let mut out = self.lines.join("\n");
        out.push('\n');
        out
    }
}

/// `text` as lines within [`WIDTH`], the first after `first` and the others
/// after `rest`. A word longer than a line is kept whole.
fn wrap(text: &str, first: &str, rest: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::from(first);
    let mut indent = first.chars().count();
    for word in text.split_whitespace() {
        let filled = line.chars().count() > indent;
        if filled && line.chars().count() + 1 + word.chars().count() > WIDTH {
            lines.push(core::mem::replace(&mut line, String::from(rest)));
            indent = rest.chars().count();
        } else if filled {
            line.push(' ');
        }
        line.push_str(word);
    }
    lines.push(line);
    lines
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;
    use std::format;

    use xs_model::record::Platform;
    use xs_model::report::AlsoRead;

    use super::*;
    use crate::html::tests::{artifact, claims, evidence, feed, meta, pack, sdk, set, subject};

    const CUT: TableStyle = TableStyle { colour: false, whole: false };
    const WHOLE: TableStyle = TableStyle { colour: false, whole: true };

    fn drawn(evidence: &EvidenceSet, style: TableStyle) -> String {
        let pack = pack();
        table(&claims(evidence, &pack), evidence, &meta(&pack), &pack, style).unwrap()
    }

    /// `count` apps that each ship Acme's analytics SDK, and one more, *Big*,
    /// that also declares eight update feeds on Google's hosts.
    fn many(count: u8) -> EvidenceSet {
        let mut records = vec![];
        for seed in 0..count {
            let app = subject(Platform::Macos, &format!("org.example.app{seed}"), seed);
            records.push(artifact(&app, &format!("App {seed}"), None));
            records.push(sdk(&app, "sdk/acme-analytics", MatcherKind::AppleFramework, None));
        }
        let big = subject(Platform::Macos, "org.example.big", 200);
        records.push(artifact(&big, "Big", None));
        records.push(sdk(&big, "sdk/acme-analytics", MatcherKind::AppleFramework, None));
        for host in 0..8 {
            records.push(feed(&big, &format!("feed{host}.google.com")));
        }
        set(records)
    }

    /// The made-up scan of four apps, line by line. *Notes* ships Acme's
    /// analytics SDK and the Sparkle component and declares two update
    /// feeds, one on Google's host and one on a host no rule lists; *Droid*
    /// ships Acme's SDK; *Mail* is Google's own and ships Crashlytics, which
    /// Google owns; *Clean* has nothing. Two files of *Notes* were set
    /// aside, and the scan read neither an app's cache nor what the apps
    /// installed outside their bundles.
    #[test]
    fn each_app_lists_its_companies_with_category_grade_and_confidence() {
        let expected = "\
App
  Company
    What was found  Category         Grade, confidence

Notes 1.0 (macOS app)
  Acme <Analytics> & \"Sons\"
    AcmeAnalytics   Analytics        contains, high
  Google LLC
    dl.google.com   Update feed      declares, high
  No company named: 2 (Sparkle, updates.example.org)

Droid 1.0 (Android app)
  Acme <Analytics> & \"Sons\"
    AcmeAnalytics   Analytics        contains, high

Mail 1.0 (macOS app)
  Google LLC (publishes this app)
    Crashlytics     Crash reporting  contains, high

No finding in 1 other app.

declares: the app's own files name it; no connection was observed.
contains: the app ships the code; that does not show that it runs.
Confidence is how direct the evidence is: high, medium or low.

Not read
  - what the scanned apps set up outside their bundles to be started without
    being opened (--installed-items reads it)
  - the HTTP cache each scanned app keeps in your home folder (--app-cache reads
    it)
  - 2 coverage notes: what the scan set aside or could not interpret, each in
    the report with its reason
";
        assert_eq!(drawn(&evidence(), CUT), expected);
    }

    /// Apps the table would name alike are told apart: by their app ids,
    /// and two builds of one app by the start of their build digests, as
    /// the report tells them apart. The builds of this test are the SHA-256
    /// of one byte: of 02 it starts dbc1b4c900ff, of 03 084fed08b978.
    #[test]
    fn apps_named_alike_are_told_apart() {
        let apps = [
            subject(Platform::Android, "org.example.one", 1),
            subject(Platform::Android, "org.example.two", 2),
            subject(Platform::Android, "org.example.two", 3),
            subject(Platform::Macos, "org.example.one", 4),
        ];
        let mut records = vec![];
        for app in &apps {
            records.push(artifact(app, "Same", None));
            let (matcher, example) = match app.platform {
                Platform::Android => (MatcherKind::AndroidClassPrefix, Some("com.acme.A")),
                _ => (MatcherKind::AppleFramework, None),
            };
            records.push(sdk(app, "sdk/acme-analytics", matcher, example));
        }
        let said = drawn(&set(records), CUT);
        let mut headings: Vec<&str> =
            said.lines().filter(|line| line.starts_with("Same 1.0 ")).collect();
        headings.sort_unstable();
        assert_eq!(
            headings,
            [
                "Same 1.0 (Android app, build sha256:084fed08b978…)",
                "Same 1.0 (Android app, build sha256:dbc1b4c900ff…)",
                "Same 1.0 (Android app, org.example.one)",
                "Same 1.0 (macOS app)",
            ],
            "{said}"
        );
    }

    /// A name and an app id too long for one line are on a line each, so
    /// that neither is cut and the line still fits.
    #[test]
    fn a_long_name_and_a_long_app_id_take_a_line_each() {
        let long = "An App With A Name That Goes On For Quite A While";
        let id = "org.example.a-rather-long-identifier.for-an-app";
        let mut records = vec![];
        for seed in [1, 2] {
            let app = subject(Platform::Macos, &format!("{id}.{seed}"), seed);
            records.push(artifact(&app, long, None));
            records.push(sdk(&app, "sdk/acme-analytics", MatcherKind::AppleFramework, None));
        }
        let said = drawn(&set(records), CUT);
        let heading = format!("{long} 1.0\n  (macOS app, {id}.1)\n");
        assert!(said.contains(&heading), "{said}");
        for line in said.lines() {
            assert!(line.chars().count() <= WIDTH, "{line}");
        }
    }

    /// The only app of a scan is listed in full: what names no company has
    /// rows of its own, with category, grade and confidence.
    #[test]
    fn the_only_app_of_a_scan_is_listed_in_full() {
        let notes = subject(Platform::Macos, "org.example.notes", 1);
        let evidence = set([
            artifact(&notes, "Notes", None),
            sdk(&notes, "sdk/acme-analytics", MatcherKind::AppleFramework, None),
            sdk(&notes, "sdk/sparkle", MatcherKind::AppleFramework, None),
        ]);
        let said = drawn(&evidence, CUT);
        let rows = "\
Notes 1.0 (macOS app)
  Acme <Analytics> & \"Sons\"
    AcmeAnalytics   Analytics  contains, high
  No company named
    Sparkle         Component  contains, high
";
        assert!(said.contains(rows), "{said}");
        assert!(!said.contains("No finding in"), "{said}");
    }

    /// A long listing is cut to [`TABLE_APPS`] apps and [`TABLE_ROWS`]
    /// findings of each, and says how many more of each the report has: the
    /// numbers add up to what was found.
    #[test]
    fn a_long_listing_is_cut_and_says_how_many_more_the_report_has() {
        let evidence = many(8);
        let said = drawn(&evidence, CUT);
        let apps = said.lines().filter(|line| line.ends_with("(macOS app)")).count();
        assert_eq!(apps, TABLE_APPS, "{said}");
        // Nine apps have findings.
        let more = format!(
            "{} more apps with findings are in the report. `exposure scan --table-only` lists\n\
             every one.",
            9 - TABLE_APPS,
        );
        assert!(said.contains(&more), "{said}");
        // Big has the most findings of all, so it leads, cut to its first rows.
        let big: Vec<&str> = said
            .lines()
            .skip_while(|line| !line.starts_with("Big "))
            .take(TABLE_ROWS + 4)
            .collect();
        assert_eq!(big.first(), Some(&"Big 1.0 (macOS app)"), "{said}");
        let rows = big.iter().filter(|line| line.starts_with("    ") && line.contains(", high"));
        assert_eq!(rows.count(), TABLE_ROWS, "{said}");
        let left = format!("    and {} more findings in the report", 9 - TABLE_ROWS);
        assert!(big.contains(&left.as_str()), "{said}");

        // Asked for whole, it lists every app and every finding, and says
        // nothing of more.
        let whole = drawn(&evidence, WHOLE);
        assert_eq!(whole.lines().filter(|line| line.ends_with("(macOS app)")).count(), 9);
        assert_eq!(whole.matches("google.com").count(), 8, "{whole}");
        assert!(!whole.contains(" more "), "{whole}");
    }

    /// One app more than the listing holds is said in the singular.
    #[test]
    fn one_app_more_is_said_in_the_singular() {
        let said = drawn(&many(u8::try_from(TABLE_APPS).unwrap()), CUT);
        assert!(said.contains("1 more app with findings is in the report."), "{said}");
    }

    #[test]
    fn every_line_fits_the_width() {
        for evidence in [evidence(), many(8)] {
            for style in [CUT, WHOLE] {
                let said = drawn(&evidence, style);
                for line in said.lines() {
                    assert!(line.chars().count() <= WIDTH, "{} columns: {line}", line.len());
                }
                assert!(said.ends_with('\n') && !said.ends_with("\n\n"), "{said:?}");
            }
        }
    }

    /// Colour marks the text and changes none of it: without the escape
    /// sequences the coloured table is the plain one.
    #[test]
    fn colour_adds_escape_sequences_and_nothing_else() {
        for whole in [false, true] {
            let plain = drawn(&evidence(), TableStyle { colour: false, whole });
            let coloured = drawn(&evidence(), TableStyle { colour: true, whole });
            assert!(!plain.contains('\u{1b}'), "{plain:?}");
            assert!(coloured.contains("\u{1b}[1mNotes 1.0\u{1b}[0m"), "{coloured:?}");
            let mut stripped = String::new();
            let mut rest = coloured.as_str();
            while let Some(at) = rest.find("\u{1b}[") {
                stripped.push_str(&rest[..at]);
                let end = rest[at..].find('m').expect("a colour sequence ends with m");
                rest = &rest[at + end + 1..];
            }
            stripped.push_str(rest);
            assert_eq!(stripped, plain);
            // No mark is left open at the end of a line.
            for line in coloured.lines() {
                assert_eq!(line.matches("\u{1b}[").count() % 2, 0, "{line:?}");
                assert!(!line.contains('\u{1b}') || line.contains("\u{1b}[0m"), "{line:?}");
            }
        }
    }

    /// A marked lead is measured as the plain one is. The plain line here
    /// is exactly [`WIDTH`] columns, so a lead measured with its colour
    /// would leave the last name out.
    #[test]
    fn a_marked_lead_takes_no_room_from_the_names() {
        let names = ["Hardware ids", "Running tasks", "Open ports"].map(String::from);
        let lead = "Code that can inspect the device";
        let plain = count_line(&Pen { colour: false }, lead, true, 12, &names);
        assert_eq!(
            plain,
            "  Code that can inspect the device: 12 (Hardware ids, Running tasks, Open ports)"
        );
        assert_eq!(plain.chars().count(), WIDTH);
        let coloured = count_line(&Pen { colour: true }, lead, true, 12, &names);
        assert_eq!(
            coloured,
            "  \u{1b}[33mCode that can inspect the device\u{1b}[0m: 12 (Hardware ids, Running \
             tasks, Open ports)"
        );
        // A lead that is not marked is left as it is.
        assert_eq!(count_line(&Pen { colour: true }, lead, false, 12, &names), plain);
    }

    /// The same claims in another order are the same table.
    #[test]
    fn the_order_of_the_claims_does_not_change_the_table() {
        let pack = pack();
        let evidence = many(8);
        let mut claims = claims(&evidence, &pack);
        let one = table(&claims, &evidence, &meta(&pack), &pack, CUT).unwrap();
        claims.reverse();
        assert_eq!(table(&claims, &evidence, &meta(&pack), &pack, CUT).unwrap(), one);
    }

    /// What a scan reads only when asked is listed as not read until it was
    /// read.
    #[test]
    fn what_was_read_on_request_is_no_longer_listed_as_not_read() {
        let pack = pack();
        let evidence = evidence();
        let claims = claims(&evidence, &pack);
        let mut meta = meta(&pack);
        meta.also_read = AlsoRead::ALL.to_vec();
        let said = table(&claims, &evidence, &meta, &pack, CUT).unwrap();
        assert!(!said.contains("reads it)"), "{said}");
        assert!(said.contains("Not read\n  - 2 coverage notes:"), "{said}");
    }

    #[test]
    fn a_scan_that_found_nothing_says_so_and_never_that_an_app_is_clean() {
        let clean = subject(Platform::Macos, "org.example.clean", 4);
        let said = drawn(&set([artifact(&clean, "Clean", None)]), CUT);
        assert!(said.starts_with("No finding in 1 app.\n"), "{said}");
        assert!(!said.to_lowercase().contains("clean"), "{said}");
        assert_eq!(drawn(&set([]), CUT), "Nothing was read.\n");
    }

    /// A table is refused where the report is: a claim that cites a record
    /// the evidence does not hold.
    #[test]
    fn a_claim_without_its_record_is_refused() {
        let pack = pack();
        let evidence = evidence();
        let claims = claims(&evidence, &pack);
        let result = table(&claims, &set([]), &meta(&pack), &pack, CUT);
        assert!(result.is_err(), "{result:?}");
    }

    #[test]
    fn a_line_of_names_ends_within_the_width_and_says_how_many_it_left_out() {
        let names = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(
            one_line("  Permissions: 2", &names(&["Camera", "Microphone"])),
            "  Permissions: 2 (Camera, Microphone)"
        );
        // 85 columns with the second name and what must follow it: cut.
        let long = names(&[
            "Automation of other apps",
            "Files in the Documents folder",
            "Keyboard and mouse monitoring",
            "Screen and system audio recording",
        ]);
        assert_eq!(
            one_line("  Permissions: 4", &long),
            "  Permissions: 4 (Automation of other apps and 3 more)"
        );
        // Two short names fit, the third would make 82 columns.
        let mixed = names(&[
            "Bluetooth",
            "Camera",
            "Keyboard and mouse monitoring outside the app",
            "Screen and system audio recording",
        ]);
        assert_eq!(
            one_line("  Permissions: 4", &mixed),
            "  Permissions: 4 (Bluetooth, Camera and 2 more)"
        );
        // A first name that does not fit leaves the count alone.
        let wide = "x".repeat(WIDTH);
        assert_eq!(one_line("  Permissions: 1", &names(&[&wide])), "  Permissions: 1");
        assert_eq!(one_line("  Permissions: 0", &[]), "  Permissions: 0");
        // A name with a comma of its own: semicolons keep four names four.
        let commas = names(&["Clipboard, reading", "Cookies", "Every website", "Open tabs"]);
        assert_eq!(
            one_line("  Permissions: 4", &commas),
            "  Permissions: 4 (Clipboard, reading; Cookies; Every website; Open tabs)"
        );
    }
}
