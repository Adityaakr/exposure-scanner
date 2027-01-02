//! `--show-titles`: the page titles that requests in an app's HTTP cache
//! carried, for the screen of the person who asked to see them.
//!
//! What is made here is printed to a terminal and goes nowhere else: no
//! report, no file and no pipe. [`refusal`] says when it may not be shown,
//! and is asked before anything is read. The titles come from
//! [`xs_collect::PageTitles`], with everything that could drive a terminal
//! taken out of them already; the other names are passed through
//! [`plain`].

use std::collections::BTreeMap;

use xs_collect::PageTitles;
use xs_model::carried::DataKind;
use xs_model::record::{Record, Subject};
use xs_model::{EvidenceSet, Pack};

/// What is printed before the first title.
const WARNING: &str = "\
Page titles
Warning: a page title can be private. It can hold the subject of a message, the
name of a document or what you were looking for. Check what is below before you
share a screenshot of it. The titles are shown here only: no report has them,
and the scan keeps them nowhere.
";

/// What is printed after the last.
const CAVEAT: &str = "\
A cache keeps only some of the requests an app made, so a title that is not here
may have been sent all the same.
";

/// Why titles cannot be shown, if they cannot: they are for a person at a
/// terminal, and for nothing that keeps what it is given.
pub(crate) const fn refusal(terminal: bool, streamed: bool) -> Option<&'static str> {
    if streamed {
        Some(
            "--show-titles cannot be given when a report goes to standard output, a device or a \
             pipe",
        )
    } else if !terminal {
        Some(
            "--show-titles shows titles on a terminal only, and standard output is not one: \
             nothing was read",
        )
    } else {
        None
    }
}

/// The titles one app's requests to one service carried.
#[derive(Default)]
struct Group<'a> {
    requests: u32,
    left_out: u32,
    titles: BTreeMap<&'a str, u32>,
}

/// The text to print: a warning, then under each app and service its
/// titles, the most frequent first.
pub(crate) fn text(found: &[PageTitles], evidence: &EvidenceSet, pack: &Pack) -> String {
    let mut groups: BTreeMap<(String, &str, &str), Group<'_>> = BTreeMap::new();
    for one in found {
        let app = app_name(&one.subject, evidence);
        let group = groups.entry((app, one.subject.id.as_str(), one.rule.as_str())).or_default();
        group.requests = group.requests.saturating_add(one.requests);
        group.left_out = group.left_out.saturating_add(one.left_out);
        for (title, count) in &one.titles {
            let sum = group.titles.entry(title).or_default();
            *sum = sum.saturating_add(*count);
        }
    }
    let mut out = String::from(WARNING);
    for ((app, _, rule), group) in &groups {
        let rule = pack.rule(rule);
        let service = rule.map_or("a service", |rule| rule.name.as_str());
        let with = group.titles.values().fold(group.left_out, |sum, n| sum.saturating_add(*n));
        out.push_str(&format!(
            "\n{app}: {with} of {} to {} in its cache carried a page title\n",
            if group.requests == 1 {
                String::from("1 request")
            } else {
                format!("{} requests", group.requests)
            },
            plain(service),
        ));
        let mut titles: Vec<(&&str, &u32)> = group.titles.iter().collect();
        titles.sort_by_key(|&(title, count)| (std::cmp::Reverse(*count), *title));
        for (title, count) in titles {
            let title = if title.is_empty() { "(nothing in it can be printed)" } else { title };
            let times = if *count == 1 { String::new() } else { format!(" ({count} times)") };
            out.push_str(&format!("  {title}{times}\n"));
        }
        if group.left_out > 0 {
            out.push_str(&format!("  and more titles, in {} requests\n", group.left_out));
        }
        let about = rule
            .and_then(|rule| rule.carried.iter().find(|data| data.kind == DataKind::PageTitle))
            .filter(|_| with > 0);
        if let Some(about) = about {
            out.push_str(&format!("What the field holds: {}\n", plain(&about.about)));
        }
    }
    if groups.is_empty() {
        out.push_str(
            "\nNo request was found in an app's cache whose field for a page title is known.\n",
        );
    }
    out.push('\n');
    out.push_str(CAVEAT);
    out
}

/// The name the app gives itself, or its id.
fn app_name(subject: &Subject, evidence: &EvidenceSet) -> String {
    let name = evidence.iter().find_map(|(_, record)| match record {
        Record::Artifact(artifact) if artifact.subject == *subject => artifact.facts.name.clone(),
        _ => None,
    });
    plain(name.as_deref().unwrap_or(&subject.id))
}

/// `text` without what could drive a terminal.
fn plain(text: &str) -> String {
    text.chars().filter(|&character| xs_collect::is_printable(character)).collect()
}
