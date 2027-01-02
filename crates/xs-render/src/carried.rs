//! What the requests in an app's own HTTP cache carried, added up over the
//! records behind one finding and put into words.
//!
//! Every sentence here is about the requests that are in the cache. None
//! says what was sent besides them, and none says what the company that
//! answered did with it.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use xs_model::carried::{DataGroup, DataKind, Day};
use xs_model::record::EdgeRecord;

use crate::html::words::plural;

/// What a reader must know of a count of 0.
pub(crate) const CAVEAT: &str = "A cache keeps only some of the requests an app made, so none found here does not prove that \
     none was sent.";

/// What the requests behind one finding carried. An app can have more than
/// one record of them: one for the cache of its default session, and one for
/// those of all its partitions together.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Summary {
    /// How many requests were read to the end of their address.
    pub(crate) requests: u64,
    /// How many were not, and are counted nowhere below.
    pub(crate) cut: u64,
    days: Option<(Day, Day)>,
    undated: u64,
    /// The most fields of one request that the rule does not explain.
    unexplained: u64,
    /// Every kind the rule explains: in how many requests it was filled,
    /// and in how many it was empty.
    kinds: BTreeMap<DataKind, (u64, u64)>,
}

impl Summary {
    /// Adds up what the records behind a finding say. `None` when none of
    /// them says anything.
    pub(crate) fn of<'r>(edges: impl Iterator<Item = &'r EdgeRecord>) -> Option<Self> {
        let mut sum: Option<Self> = None;
        for edge in edges {
            let Some(carried) = &edge.proof.carried else { continue };
            let sum = sum.get_or_insert_with(|| Self {
                requests: 0,
                cut: 0,
                days: None,
                undated: 0,
                unexplained: 0,
                kinds: BTreeMap::new(),
            });
            sum.requests += u64::from(carried.requests);
            sum.cut += u64::from(edge.proof.count.saturating_sub(carried.requests));
            sum.undated += u64::from(carried.undated);
            sum.unexplained = sum.unexplained.max(carried.unexplained.into());
            if let (Some(first), Some(last)) = (carried.first, carried.last) {
                let (earliest, latest) = sum.days.unwrap_or((first, last));
                sum.days = Some((earliest.min(first), latest.max(last)));
            }
            for count in &carried.kinds {
                let counts = sum.kinds.entry(count.kind).or_default();
                counts.0 += u64::from(count.filled);
                counts.1 += u64::from(count.empty);
            }
        }
        sum
    }

    /// `The 46 requests of this kind in the cache`.
    pub(crate) fn subject(&self) -> String {
        match self.requests {
            1 => String::from("The request of this kind in the cache"),
            count => format!("The {count} requests of this kind in the cache"),
        }
    }

    /// The kinds of `group`, each with how many requests carried it.
    pub(crate) fn kinds(&self, group: DataGroup) -> impl Iterator<Item = (DataKind, String)> {
        self.kinds
            .iter()
            .filter(move |(kind, _)| kind.group() == group)
            .map(|(&kind, &counts)| (kind, self.count(counts)))
    }

    /// `46 of 46`, and in how many the field was there with nothing in it.
    fn count(&self, (filled, empty): (u64, u64)) -> String {
        let mut words = format!("{filled} of {}", self.requests);
        if empty > 0 {
            words.push_str(&format!(" (sent empty in {empty})"));
        }
        words
    }

    /// The names of the kinds of `group` that at least one request carried,
    /// and how many kinds the rule explains in all.
    pub(crate) fn seen(&self, group: DataGroup) -> (Vec<&'static str>, usize) {
        let of_group = || self.kinds.iter().filter(move |(kind, _)| kind.group() == group);
        let seen = of_group().filter(|(_, counts)| counts.0 > 0).map(|(kind, _)| kind.name());
        (seen.collect(), of_group().count())
    }

    /// When the requests were made, as far as the cache recorded it.
    pub(crate) fn days(&self) -> String {
        let Some((first, last)) = self.days else {
            return String::from("First and last request: unknown.");
        };
        let mut words = format!("First request: {first}. Last request: {last} (days in UTC).");
        if self.undated > 0 {
            words.push_str(&format!(
                " {} no date that can be trusted.",
                plural(self.undated, "request has", "requests have"),
            ));
        }
        words
    }

    /// What the counts leave out. `None` when they leave out nothing.
    pub(crate) fn left_out(&self) -> Option<String> {
        let mut words: Vec<String> = Vec::new();
        if self.unexplained > 0 {
            words.push(format!(
                "Not explained by the rule: up to {} of a request.",
                plural(self.unexplained, "field", "fields"),
            ));
        }
        if self.cut > 0 {
            words.push(format!(
                "Not counted: {} too long to be read to the end.",
                plural(self.cut, "request", "requests"),
            ));
        }
        (!words.is_empty()).then(|| words.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use std::vec;

    use xs_model::carried::{Carried, KindCount};
    use xs_model::record::{Platform, Record};
    use xs_model::{EvidenceSet, MatcherKind};

    use super::*;
    use crate::html::tests::{artifact, claims, meta, pack, sdk, set, subject};
    use crate::{TableStyle, table};

    /// Records of the requests in two cache folders of one app, one of them
    /// with a request that was cut, and both with kinds of data.
    fn requests() -> Vec<EdgeRecord> {
        let app = subject(Platform::Macos, "org.example.notes", 1);
        let day = |text: &str| Some(text.parse::<Day>().unwrap());
        let count = |kind, filled, empty| KindCount { kind, filled, empty };
        let carried = [
            Carried {
                requests: 2,
                first: day("2026-12-09"),
                last: day("2026-12-11"),
                undated: 0,
                kinds: vec![
                    count(DataKind::AccountId, 2, 0),
                    count(DataKind::PageTitle, 0, 1),
                    count(DataKind::Screen, 2, 0),
                    count(DataKind::Touch, 0, 2),
                    count(DataKind::CustomerKey, 2, 0),
                ],
                unexplained: 1,
            },
            Carried {
                requests: 3,
                first: day("2026-12-01"),
                last: day("2026-12-10"),
                undated: 1,
                kinds: vec![
                    count(DataKind::AccountId, 3, 0),
                    count(DataKind::PageTitle, 1, 0),
                    count(DataKind::Screen, 0, 0),
                    count(DataKind::Touch, 0, 0),
                    count(DataKind::CustomerKey, 3, 0),
                ],
                unexplained: 4,
            },
        ];
        let mut edges = Vec::new();
        for (carried, count) in carried.into_iter().zip([2, 4]) {
            let Record::Edge(mut edge) =
                sdk(&app, "sdk/acme-analytics", MatcherKind::CacheParam, None)
            else {
                unreachable!()
            };
            edge.collector = xs_model::record::Collector::MacosHttpCache;
            edge.proof.region = xs_model::record::Region::HttpCache;
            edge.proof.count = count;
            edge.proof.carried = Some(carried);
            edges.push(edge);
        }
        edges
    }

    #[test]
    fn what_several_folders_hold_is_added_up() {
        let edges = requests();
        let sum = Summary::of(edges.iter()).unwrap();
        assert_eq!(sum.subject(), "The 5 requests of this kind in the cache");
        let kinds: Vec<_> = sum.kinds(DataGroup::PersonAndPage).collect();
        assert_eq!(
            kinds,
            [
                (DataKind::AccountId, "5 of 5".into()),
                (DataKind::PageTitle, "1 of 5 (sent empty in 1)".into()),
            ]
        );
        assert_eq!(sum.seen(DataGroup::Device), (vec!["Screen and window"], 2));
        assert_eq!(
            sum.days(),
            "First request: 2026-12-01. Last request: 2026-12-11 (days in UTC). 1 request has \
             no date that can be trusted."
        );
        assert_eq!(
            sum.left_out().unwrap(),
            "Not explained by the rule: up to 4 fields of a request. Not counted: 1 request too \
             long to be read to the end."
        );
        assert_eq!(Summary::of(edges.iter().take(0)), None);
    }

    #[test]
    fn a_request_whose_day_is_not_known_says_so() {
        let mut edges = requests();
        edges.truncate(1);
        let carried = edges[0].proof.carried.as_mut().unwrap();
        (carried.first, carried.last, carried.undated) = (None, None, 2);
        let sum = Summary::of(edges.iter()).unwrap();
        assert_eq!(sum.days(), "First and last request: unknown.");
    }

    /// The whole table has a line for every kind, also the device's.
    #[test]
    fn the_whole_table_lists_every_kind_of_data() {
        let app = subject(Platform::Macos, "org.example.notes", 1);
        let mut records = vec![artifact(&app, "Notes", None)];
        // Two records differ in more than their counts: in their folders.
        for (at, mut edge) in requests().into_iter().enumerate() {
            let folder = format!("Library/Application Support/Notes/{at}/Cache_Data");
            edge.proof.location = xs_model::RelPath::new(&folder).unwrap();
            records.push(Record::Edge(edge));
        }
        let evidence: EvidenceSet = set(records);
        let pack = pack();
        let drawn = |whole| {
            let style = TableStyle { colour: false, whole };
            table(&claims(&evidence, &pack), &evidence, &meta(&pack), &pack, style).unwrap()
        };
        let whole = drawn(true);
        assert!(
            whole.contains(
                "
      The 5 requests of this kind in the cache carried:
        Account ID                        5 of 5
        Page title                        1 of 5 (sent empty in 1)
        Screen and window                 2 of 5
        Touch support                     0 of 5 (sent empty in 2)
        The app's own key at the service  5 of 5
      First request: 2026-12-01."
            ),
            "{whole}"
        );
        let cut = drawn(false);
        assert!(
            cut.contains("And 1 of 2 kinds of data about the device and the browser: Screen and"),
            "{cut}"
        );
        assert!(!cut.contains("own key"), "{cut}");
    }
}
