//! What stands around a literal: whether it was found in code, or in a list
//! of other parties' hosts.
//!
//! Some files name many services and talk to none of them. A page auditor
//! ships a catalogue of every third party it can recognise, and a policy
//! checker ships the hosts it warns about. The breadth guard (see
//! [`crate::judge`]) does not see such a list when the rule pack knows only a
//! few of its entries. But the list is there to be seen: around each entry
//! stand dozens of other domains. Around a host in the code of an SDK there
//! are few. Counted over the two kilobytes on either side:
//!
//! | Where the host stands | Other domains around it |
//! |---|---|
//! | 326 places in published SDKs and in four desktop apps | 13 at most, where LogRocket lists its own |
//! | The third-party catalogue of Lighthouse, in `chrome-devtools-mcp` 1.17.0 | 33 or more |
//! | The list of abusable hosts of `csp_evaluator` 1.1.8 | 42 |
//!
//! A second, smaller sign is a host that stands **bare**: with nothing after
//! it, as an entry of an array or of a content policy does. Code that loads a
//! script or sends a request mostly goes on with a path. It says little
//! about one host, and is only used where several stand bare in one file. An
//! address in a **pattern** counts as bare whatever its path: `*://host/*` and
//! `||host/path^` are how a browser and an ad blocker are told what to stop,
//! and no request can be sent to one.

use alloc::collections::BTreeSet;

/// How many bytes before and after a literal are looked at.
pub(crate) const REACH: usize = 2048;

/// This many different domains around a literal make it an entry of a list.
pub(crate) const LIST_DOMAINS: usize = 20;

/// The top-level domains a name must end in to be counted as a host. In
/// script text `this.name` has the form of one, so the list is short and
/// closed, and the name must also stand between the characters that
/// [`opens`] and [`closes`] allow.
const TOP_LEVELS: [&[u8]; 20] = [
    b"ai", b"app", b"biz", b"cn", b"co", b"com", b"de", b"eu", b"fr", b"info", b"io", b"jp", b"me",
    b"net", b"org", b"ru", b"tv", b"uk", b"us", b"cloud",
];

/// Whether a host name can begin after `byte`.
const fn opens(byte: u8) -> bool {
    matches!(byte, b'"' | b'\'' | b'`' | b'/' | b'*' | b'|' | b'.' | b'\n' | 0)
}

/// Whether a host name can end before `byte`.
const fn closes(byte: u8) -> bool {
    matches!(
        byte,
        b'"' | b'\'' | b'`' | b'/' | b':' | b'\\' | b'^' | b'|' | b';' | b',' | b' ' | b'\n' | 0
    )
}

const fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_')
}

/// The last two labels of `name`, if it has the form of a host under one of
/// [`TOP_LEVELS`].
fn domain_of(name: &[u8]) -> Option<&[u8]> {
    let last = name.iter().rposition(|&byte| byte == b'.')?;
    let top = name.get(last.checked_add(1)?..)?;
    if !TOP_LEVELS.contains(&top) {
        return None;
    }
    let before = name.get(..last)?;
    let start =
        before.iter().rposition(|&byte| byte == b'.').map_or(0, |dot| dot.saturating_add(1));
    (start < last).then(|| name.get(start..)).flatten()
}

/// Whether the literal at `start..end` of `window` is an entry of a list:
/// whether [`LIST_DOMAINS`] different domains stand within [`REACH`] bytes of
/// it. `window` must hold that many bytes on either side wherever the stream
/// has them.
pub(crate) fn in_a_list(window: &[u8], start: usize, end: usize) -> bool {
    let from = start.saturating_sub(REACH);
    let to = end.saturating_add(REACH).min(window.len());
    let Some(around) = window.get(from..to) else { return false };
    let mut domains: BTreeSet<&[u8]> = BTreeSet::new();
    // A name cut by the edge of what is looked at has no byte before it and
    // is passed over.
    let mut before: Option<u8> = None;
    let mut rest = around;
    while !rest.is_empty() {
        let length = rest.iter().position(|&byte| !is_name_byte(byte)).unwrap_or(rest.len());
        let (name, after) = rest.split_at_checked(length).unwrap_or((rest, &[]));
        // `*.example.com`, and the `.example.com` of a cookie's domain.
        let trimmed = name.strip_prefix(b".").unwrap_or(name);
        if before.is_some_and(opens)
            && after.first().copied().is_some_and(closes)
            && let Some(domain) = domain_of(trimmed)
        {
            domains.insert(domain);
            if domains.len() >= LIST_DOMAINS {
                return true;
            }
        }
        before = after.first().copied();
        rest = after.get(1..).unwrap_or_default();
    }
    false
}

/// Whether `byte` can be part of an address after its host.
const fn is_address_byte(byte: u8) -> bool {
    is_name_byte(byte) || matches!(byte, b'/' | b':' | b'?' | b'=' | b'&' | b'%' | b'~' | b'+')
}

/// Whether the address that the literal at `start..end` of `window` is part
/// of is a pattern for addresses: it has a `*` in place of its scheme, of a
/// part of its host or of a part of its path, or the `||` or `^` of an ad
/// blocker's filter.
pub(crate) fn in_a_pattern(window: &[u8], start: usize, end: usize) -> bool {
    let before = window.get(start.saturating_sub(REACH)..start).unwrap_or_default();
    let name = before.iter().rev().take_while(|&&byte| is_name_byte(byte)).count();
    let before = before.get(..before.len().saturating_sub(name)).unwrap_or_default();
    let mut after = window.get(end..).unwrap_or_default().iter().take(REACH);
    [&b"*"[..], b"*://", b"||"].iter().any(|opening| before.ends_with(opening))
        || matches!(after.find(|&&byte| !is_address_byte(byte)), Some(b'*' | b'^'))
}

/// Whether the literal that ends at `end` of `window` stands bare: followed
/// by the end of a string, of a list entry or of the stream, with at most
/// one `/` in between.
pub(crate) fn is_bare(window: &[u8], end: usize) -> bool {
    let next = |at: usize| window.get(at).copied();
    let after = match next(end) {
        Some(b'/') => end.checked_add(1).and_then(next),
        other => other,
    };
    after.is_none_or(|byte| {
        matches!(byte, b'"' | b'\'' | b'`' | b'\\' | b',' | b';' | b'|' | b'^' | 0)
            || byte.is_ascii_whitespace()
    })
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;

    use super::*;

    /// A catalogue of `count` made-up vendors around `api.vendor.example`.
    fn list(count: usize) -> String {
        let entries = |from: usize, to: usize| -> String {
            (from..to).map(|n| format!("\"*.vendor-{n}.com\",")).collect()
        };
        format!("[{}\"api.vendor.example\",{}]", entries(0, count / 2), entries(count / 2, count))
    }

    fn listed(text: &str) -> bool {
        let start = text.find("api.vendor.example").unwrap();
        in_a_list(text.as_bytes(), start, start + "api.vendor.example".len())
    }

    #[test]
    fn an_entry_among_many_domains_is_in_a_list() {
        assert!(!listed(&list(LIST_DOMAINS - 1)));
        assert!(listed(&list(LIST_DOMAINS)));
    }

    #[test]
    fn many_hosts_of_one_domain_are_no_list() {
        let own: String = (0..60).map(|n| format!("\"r{n}.vendor.com\",")).collect();
        assert!(!listed(&format!("[{own}\"api.vendor.example\"]")));
    }

    #[test]
    fn what_is_out_of_reach_does_not_count() {
        let far = " ".repeat(REACH);
        let hosts: String = (0..60).map(|n| format!("\"vendor-{n}.com\",")).collect();
        assert!(!listed(&format!("{hosts}{far}api.vendor.example{far}{hosts}")));
        assert!(listed(&format!("{hosts}api.vendor.example{far}")));
        assert!(listed(&format!("{far}api.vendor.example,{hosts}")));
    }

    #[test]
    fn properties_of_script_objects_are_no_hosts() {
        let code: String =
            (0..80).map(|n| format!("e{n}.app=t{n}.io;console.info(r{n}.me,a{n}.co);")).collect();
        assert!(!listed(&format!("{code}fetch('https://api.vendor.example/e');{code}")));
    }

    #[test]
    fn filter_lists_and_host_files_are_lists() {
        for shape in ["||vendor-N.com^\n", "vendor-N.com\n", "https://vendor-N.com/x.js\n"] {
            let lines: String =
                (0..60).map(|n| shape.replace('N', &format!("{n}"))).collect::<String>();
            assert!(listed(&format!("\n{lines}api.vendor.example\n{lines}")), "{shape}");
        }
    }

    #[test]
    fn a_bare_host_has_nothing_after_it() {
        for (text, bare) in [
            ("\"api.vendor.example\"", true),
            ("\"https://api.vendor.example/\"", true),
            ("script-src https://api.vendor.example https://other.example", true),
            ("script-src https://api.vendor.example; img-src *", true),
            ("api.vendor.example", true),
            ("\"https://api.vendor.example/v1/track\"", false),
            ("\"https://api.vendor.example?id=\"", false),
        ] {
            let end = text.find("api.vendor.example").unwrap() + "api.vendor.example".len();
            assert_eq!(is_bare(text.as_bytes(), end), bare, "{text}");
        }
    }

    #[test]
    fn a_pattern_for_addresses_is_told_from_an_address() {
        for (text, pattern) in [
            ("\"*://api.vendor.example/*\"", true),
            ("\"*://*.eu.api.vendor.example/v1/track\"", true),
            ("\"https://api.vendor.example/*\"", true),
            ("\"https://api.vendor.example:*/\"", true),
            ("\"https://api.vendor.example/v1/track*\"", true),
            ("\"||api.vendor.example/v1/track\"", true),
            ("\"api.vendor.example/v1/track^$third-party\"", true),
            ("\"https://api.vendor.example\"", false),
            ("\"https://eu.api.vendor.example/v1/track\"", false),
            ("`https://api.vendor.example/v1/${id}`", false),
            ("a||\"https://api.vendor.example/v1\"", false),
            ("// https://api.vendor.example/v1 *", false),
        ] {
            let start = text.find("api.vendor.example").unwrap();
            let end = start + "api.vendor.example".len();
            assert_eq!(in_a_pattern(text.as_bytes(), start, end), pattern, "{text}");
        }
    }
}
