//! What the requests in an app's own HTTP cache carried: which kinds of
//! data, and on which days. Never a value.
//!
//! A rule of the pack says which query parameter of its vendor's request
//! holds which [`DataKind`], on the word of the vendor's own code
//! ([`CarriedData`]). A collector then counts, for the requests of one
//! cache folder, in how many the field was there and filled, and in how
//! many it was there and empty ([`Carried`]). A value is looked at for that
//! one question and is in nothing this module can hold: not the value, not
//! its length, not a hash of it.
//!
//! It is about the requests that are in the cache. A cache keeps only some
//! of the requests an app made, so a kind that no cached request carried
//! may have been sent all the same.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::serde_str::impl_serde_str;

/// Longest name of a query parameter a rule may explain, in bytes: the
/// longest the cache reader keeps.
pub const MAX_PARAMETER_BYTES: usize = 48;

macro_rules! data_kinds {
    ($($(#[$doc:meta])* $variant:ident, $id:literal, $name:literal, $group:ident;)+) => {
        /// A kind of data a request can carry. The list is fixed, so the
        /// words a reader sees are the scanner's own; which parameter of
        /// which vendor holds which kind is for the rule pack to say.
        ///
        /// Declared in the order a report lists them.
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[serde(rename_all = "snake_case")]
        pub enum DataKind {
            $($(#[$doc])* $variant,)+
        }

        impl DataKind {
            /// Every kind, in the order a report lists them.
            pub const ALL: &[Self] = &[$(Self::$variant,)+];

            /// The id used in records and rules.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $id,)+
                }
            }

            /// The name a reader knows it by.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }

            /// What it is about.
            #[must_use]
            pub const fn group(self) -> DataGroup {
                match self {
                    $(Self::$variant => DataGroup::$group,)+
                }
            }
        }
    };
}

data_kinds! {
    /// The id the app gives the service for the signed-in user.
    AccountId, "account_id", "Account ID", PersonAndPage;
    /// An id of the user at a partner of the app.
    PartnerUserId, "partner_user_id", "Partner's user ID", PersonAndPage;
    /// An id of the session.
    SessionId, "session_id", "Session ID", PersonAndPage;
    /// An id the service keeps in the browser to know it again.
    BrowserId, "browser_id", "Browser ID", PersonAndPage;
    /// The title of the page that was open.
    PageTitle, "page_title", "Page title", PersonAndPage;
    /// The address of the page that was open.
    PageAddress, "page_address", "Page address", PersonAndPage;
    /// The host name of the page that was open.
    PageHost, "page_host", "Page's host name", PersonAndPage;
    /// The address of the page before it.
    PreviousPage, "previous_page", "Address of the page before", PersonAndPage;
    /// The name and version of the browser.
    Browser, "browser", "Browser name and version", Device;
    /// The browser's plugins and the file types they open.
    Plugins, "plugins", "Plugins and file types", Device;
    /// The languages the browser is set to.
    Language, "language", "Language", Device;
    /// The time zone.
    TimeZone, "time_zone", "Time zone", Device;
    /// The size and the colours of the screen, and the size of the window.
    Screen, "screen", "Screen and window", Device;
    /// How the person set up the display: contrast, inverted colours,
    /// reduced motion.
    DisplaySettings, "display_settings", "Display and accessibility settings", Device;
    /// The operating system.
    OperatingSystem, "operating_system", "Operating system", Device;
    /// The processor and the memory.
    Processor, "processor", "Processor and memory", Device;
    /// What the device can be touched with.
    Touch, "touch", "Touch support", Device;
    /// The graphics card.
    GraphicsCard, "graphics_card", "Graphics card", Device;
    /// Results of drawing, sound or arithmetic that differ from one device
    /// to another.
    Rendering, "rendering", "Drawing, sound and arithmetic tests", Device;
    /// Which kinds of storage and cookies the browser allows.
    Storage, "storage", "Storage and cookies allowed", Device;
    /// Whether the person asks not to be tracked, browses in private or
    /// blocks ads.
    PrivacySettings, "privacy_settings", "Privacy settings", Device;
    /// Whether the browser is online and what it is allowed to do.
    BrowserState, "browser_state", "Browser state", Device;
    /// Signs that the browser is driven by a program or hides what it is.
    Disguise, "disguise", "Signs of automation or disguise", Device;
    /// The key that says which customer of the service the app is.
    CustomerKey, "customer_key", "The app's own key at the service", Request;
    /// What the request says about itself: a version, a random number, how
    /// long it took to put together.
    RequestDetails, "request_details", "About the request itself", Request;
}

/// What a [`DataKind`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DataGroup {
    /// Who uses the app, and what they have open in it.
    PersonAndPage,
    /// The device and the browser.
    Device,
    /// The request, and who it is from as a customer of the service.
    Request,
}

/// What a rule says about one kind of data its vendor's request carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarriedData {
    /// The kind of data.
    pub kind: DataKind,
    /// The names of the query parameters that hold it. A request carries
    /// the kind when one of them is filled.
    pub names: Vec<String>,
    /// What the vendor's code puts there, in a sentence.
    pub about: String,
}

/// Whether `name` can be the name of a query parameter: what the cache
/// reader keeps as one.
#[must_use]
pub fn is_parameter_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_PARAMETER_BYTES
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-.[]".contains(&byte))
}

/// What the requests of one shape in one cache folder carried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Carried {
    /// How many requests this is about: those whose address was read to its
    /// end. At most the count of the proof, and at least 1.
    pub requests: u32,
    /// The day of the earliest of them, as the cache recorded it. Absent
    /// when it recorded none that can be trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first: Option<Day>,
    /// The day of the latest of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<Day>,
    /// How many of them have no day that can be trusted.
    pub undated: u32,
    /// Every kind of data the rule explains, each once and in the order of
    /// [`DataKind::ALL`], also those no request carried.
    pub kinds: Vec<KindCount>,
    /// The most parameters one request had that the rule does not explain.
    pub unexplained: u32,
}

/// In how many requests a kind of data was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindCount {
    /// The kind of data.
    pub kind: DataKind,
    /// How many requests had it filled.
    pub filled: u32,
    /// How many requests had a field for it, and nothing in it. The rest
    /// had no field for it.
    pub empty: u32,
}

impl Carried {
    /// Whether the counts can be those of `matched` requests.
    #[must_use]
    pub fn is_consistent(&self, matched: u32) -> bool {
        let dated = match (self.first, self.last) {
            (Some(first), Some(last)) => first <= last && self.undated < self.requests,
            (None, None) => self.undated == self.requests,
            _ => false,
        };
        dated
            && (1..=matched).contains(&self.requests)
            && !self.kinds.is_empty()
            && self.kinds.is_sorted_by(|one, next| one.kind < next.kind)
            && self.kinds.iter().all(|count| {
                count.filled.checked_add(count.empty).is_some_and(|sum| sum <= self.requests)
            })
    }
}

/// A day in UTC, written `2027-01-02`.
///
/// A day and not a moment: it says when a thing was going on, which is what
/// a reader needs, and not at what time of the day the person was at it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Day {
    year: u16,
    month: u8,
    day: u8,
}

/// Days from 1601-01-01, where Chromium counts time from, to 2008-09-02,
/// when Chromium was first released: no cache of its kind is older.
const EARLIEST: u64 = 148_898;
/// Days from 1601-01-01 to 2100-01-01.
const LATEST: u64 = 182_256;
const MICROSECONDS_PER_DAY: u64 = 86_400_000_000;

const fn is_leap(year: u16) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

const fn days_in(year: u16, month: u8) -> u8 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl Day {
    /// The day of a moment counted in microseconds from 1601-01-01, as
    /// Chromium stores time. `None` for a moment before Chromium existed or
    /// from the year 2100 on: a clock that was not set, or a damaged entry.
    #[must_use]
    pub fn from_windows_micros(micros: u64) -> Option<Self> {
        let days = micros / MICROSECONDS_PER_DAY;
        if !(EARLIEST..LATEST).contains(&days) {
            return None;
        }
        let mut left = days - EARLIEST;
        // 2 September 2008, and on from there: at most some 1100 months.
        let (mut year, mut month, mut day) = (2008_u16, 9_u8, 2_u8);
        loop {
            let rest = u64::from(days_in(year, month) - day);
            if left <= rest {
                day += u8::try_from(left).ok()?;
                return Some(Self { year, month, day });
            }
            left -= rest + 1;
            day = 1;
            (year, month) = if month == 12 { (year + 1, 1) } else { (year, month + 1) };
        }
    }
}

impl fmt::Display for Day {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// Text that is not a [`Day`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DayParseError;

impl fmt::Display for DayParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected a day such as \"2027-01-02\"")
    }
}

impl core::error::Error for DayParseError {}

impl FromStr for Day {
    type Err = DayParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut parts = text.split('-');
        let mut number = |width: usize| {
            parts
                .next()
                .filter(|part| part.len() == width && part.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|part| part.parse::<u16>().ok())
                .ok_or(DayParseError)
        };
        let (year, month, day) = (number(4)?, number(2)?, number(2)?);
        let month = u8::try_from(month).map_err(|_| DayParseError)?;
        let day = u8::try_from(day).map_err(|_| DayParseError)?;
        let real = (1..=12).contains(&month) && (1..=days_in(year, month)).contains(&day);
        if !real || parts.next().is_some() {
            return Err(DayParseError);
        }
        Ok(Self { year, month, day })
    }
}

impl_serde_str!(Day, "a day such as \"2027-01-02\"");

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;

    fn day(text: &str) -> Day {
        text.parse().unwrap()
    }

    #[test]
    fn a_kind_has_one_id_in_records_and_rules() {
        for &kind in DataKind::ALL {
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
            assert!(crate::text::is_clean(kind.name(), 40), "{}", kind.name());
        }
        assert!(DataKind::ALL.is_sorted_by(|one, next| one < next));
        // A group is one run of the list: a report can go through it once.
        assert!(DataKind::ALL.is_sorted_by_key(|kind| kind.group()));
    }

    /// The moments are `date -u -j -f '%F %T' … +%s` plus the 11,644,473,600
    /// seconds from 1601 to 1970, and the one Chrome 131 wrote into
    /// `tests/fixtures/outside/chrome-131.cache-entry`.
    #[test]
    fn a_moment_gives_its_day_in_utc() {
        for (micros, expected) in [
            (13_443_272_723_324_249, "2027-01-01"),
            (12_864_787_200_000_000, "2008-09-02"),
            (12_864_873_599_999_999, "2008-09-02"),
            (12_864_873_600_000_000, "2008-09-03"),
            // 2024-02-29 00:00:00 and the second before 2024-03-01.
            (13_353_638_400_000_000, "2024-02-29"),
            (13_353_724_799_000_000, "2024-02-29"),
            (13_353_724_800_000_000, "2024-03-01"),
            // The last second of 2099.
            (15_746_918_399_000_000, "2099-12-31"),
        ] {
            assert_eq!(Day::from_windows_micros(micros).unwrap().to_string(), expected, "{micros}");
        }
        for micros in [0, 1, 12_864_787_199_999_999, 15_746_918_400_000_000, u64::MAX] {
            assert_eq!(Day::from_windows_micros(micros), None, "{micros}");
        }
    }

    #[test]
    fn a_day_is_read_only_as_it_is_written() {
        assert_eq!(day("2024-02-29").to_string(), "2024-02-29");
        assert!(day("2026-12-31") < day("2027-01-01"));
        for not in [
            "",
            "2027-1-2",
            "2027-13-01",
            "2027-00-01",
            "2027-01-00",
            "2023-02-29",
            "2100-02-29",
            "2027-01-02-03",
            "2027-01-02T10:00",
            "+027-01-02",
            "27-01-02",
        ] {
            assert!(not.parse::<Day>().is_err(), "{not}");
        }
    }

    #[test]
    fn counts_that_cannot_be_are_told() {
        let good = Carried {
            requests: 3,
            first: Some(day("2026-12-30")),
            last: Some(day("2027-01-01")),
            undated: 1,
            kinds: vec![
                KindCount { kind: DataKind::AccountId, filled: 3, empty: 0 },
                KindCount { kind: DataKind::PageTitle, filled: 0, empty: 2 },
            ],
            unexplained: 2,
        };
        assert!(good.is_consistent(3) && good.is_consistent(4));
        assert!(!good.is_consistent(2), "more requests than were matched");
        let bad = |change: fn(&mut Carried)| {
            let mut carried = good.clone();
            change(&mut carried);
            assert!(!carried.is_consistent(3), "{carried:?}");
        };
        bad(|c| c.requests = 0);
        bad(|c| c.first = None);
        bad(|c| core::mem::swap(&mut c.first, &mut c.last));
        bad(|c| c.undated = 3);
        bad(|c| (c.first, c.last) = (None, None));
        bad(|c| c.kinds.clear());
        bad(|c| c.kinds.reverse());
        bad(|c| c.kinds[0].empty = 1);
        bad(|c| c.kinds[0].empty = u32::MAX);
    }
}
