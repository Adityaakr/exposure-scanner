//! Reading a Native Messaging host manifest.
//!
//! A browser lets an extension start a program on the computer and exchange
//! messages with it when a small JSON file in one of the browser's folders
//! says so (Chrome for Developers, "Native messaging"; MDN, "Native
//! manifests"). The file names the program and the extensions that may
//! start it, and this reader takes those and nothing else:
//!
//! | Key | What is taken |
//! |---|---|
//! | `name` | the text: the name of the host |
//! | `path` | the text: the path of the program |
//! | `allowed_origins` | the extension id of every entry of the form `chrome-extension://<id>/` (Chromium family) |
//! | `allowed_extensions` | the text entries: extension ids (Firefox) |
//!
//! A key of an unexpected type is passed over, as is an entry that names no
//! extension. Only a file that is not a JSON object is malformed.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::{Budget, FormatError};

/// Largest manifest the reader accepts, in bytes. Real ones are a few
/// hundred.
pub const MAX_BYTES: usize = 64 * 1024;
/// Most extension ids kept from one manifest.
pub const MAX_EXTENSIONS: usize = 64;
/// Longest name or path kept, in bytes.
pub const MAX_TEXT_BYTES: usize = 4096;
/// Longest extension id kept, in bytes. A Chromium id is 32 letters; a
/// Firefox id is an address-like name or a UUID in braces.
pub const MAX_ID_BYTES: usize = 80;

const ORIGIN_PREFIX: &str = "chrome-extension://";

/// What a Native Messaging manifest says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Host {
    /// `name`.
    pub name: Option<String>,
    /// `path`: the program the browser starts.
    pub path: Option<String>,
    /// The ids of the extensions that may start it, in byte order, each
    /// once.
    pub extensions: Vec<String>,
    /// Whether the ids are Firefox's (`allowed_extensions`) and not the
    /// Chromium family's (`allowed_origins`).
    pub firefox: bool,
}

/// Whether `id` is the id of a Chromium extension: 32 letters from `a` to
/// `p`.
#[must_use]
pub fn is_chromium_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| matches!(byte, b'a'..=b'p'))
}

fn is_firefox_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_BYTES
        && id.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'@' | b'.' | b'-' | b'_' | b'{' | b'}')
        })
}

fn text(value: Option<&Value>) -> Option<String> {
    let text = value?.as_str()?;
    (!text.is_empty() && text.len() <= MAX_TEXT_BYTES).then(|| text.to_owned())
}

/// Reads a Native Messaging manifest.
///
/// # Errors
///
/// [`FormatError::OverBudget`] if the input is larger than [`MAX_BYTES`] or
/// names more than [`MAX_EXTENSIONS`] extensions. [`FormatError::Malformed`]
/// if it is not a JSON object.
pub fn parse(json: &[u8]) -> Result<Host, FormatError> {
    if json.len() > MAX_BYTES {
        return Err(FormatError::OverBudget(Budget::Bytes));
    }
    // A byte order mark is not JSON, and some installers write one.
    let json = json.strip_prefix(b"\xef\xbb\xbf").unwrap_or(json);
    let value: Value = serde_json::from_slice(json).map_err(|_| FormatError::Malformed)?;
    let object = value.as_object().ok_or(FormatError::Malformed)?;
    let mut extensions: BTreeSet<String> = BTreeSet::new();
    let origins = object.get("allowed_origins").and_then(Value::as_array);
    for origin in origins.into_iter().flatten().filter_map(Value::as_str) {
        let id = origin.strip_prefix(ORIGIN_PREFIX).map(|rest| rest.trim_end_matches('/'));
        if let Some(id) = id.filter(|id| is_chromium_id(id)) {
            extensions.insert(id.to_owned());
        }
    }
    let allowed = object.get("allowed_extensions").and_then(Value::as_array);
    let firefox = extensions.is_empty() && allowed.is_some();
    for id in allowed.into_iter().flatten().filter_map(Value::as_str) {
        if is_firefox_id(id) {
            extensions.insert(id.to_owned());
        }
    }
    if extensions.len() > MAX_EXTENSIONS {
        return Err(FormatError::OverBudget(Budget::Items));
    }
    Ok(Host {
        name: text(object.get("name")),
        path: text(object.get("path")),
        extensions: extensions.into_iter().collect(),
        firefox,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const ID_A: &str = "abcdefghijklmnopabcdefghijklmnop";
    const ID_B: &str = "ponmlkjihgfedcbaponmlkjihgfedcba";

    #[test]
    fn reads_the_program_and_the_extensions_that_may_start_it() {
        let json = format!(
            r#"{{"name": "com.example.bridge", "description": "not read",
                "path": "/Applications/Example.app/Contents/Helpers/bridge", "type": "stdio",
                "allowed_origins": ["chrome-extension://{ID_B}/", "chrome-extension://{ID_A}/",
                    "chrome-extension://{ID_A}", "https://example.com/", 7,
                    "chrome-extension://short/"]}}"#
        );
        let host = parse(json.as_bytes()).unwrap();
        assert_eq!(host.name.as_deref(), Some("com.example.bridge"));
        assert_eq!(host.path.as_deref(), Some("/Applications/Example.app/Contents/Helpers/bridge"));
        assert_eq!(host.extensions, [ID_A, ID_B]);
        assert!(!host.firefox);
    }

    #[test]
    fn reads_the_firefox_form() {
        let host = parse(
            br#"{"name": "bridge", "path": "/opt/bridge",
                "allowed_extensions": ["addon@example.com", "{0a1b2c3d-0000-4000-8000-000000000000}", "bad id", 7]}"#,
        )
        .unwrap();
        assert_eq!(
            host.extensions,
            ["addon@example.com", "{0a1b2c3d-0000-4000-8000-000000000000}"]
        );
        assert!(host.firefox);
    }

    #[test]
    fn odd_types_are_passed_over_and_only_an_object_is_a_manifest() {
        let host = parse(br#"{"name": 7, "path": ["x"], "allowed_origins": "all"}"#).unwrap();
        assert_eq!(host, Host::default());
        assert_eq!(parse(b"\xef\xbb\xbf{}").unwrap(), Host::default());
        for bad in [&b""[..], b"[]", b"\"x\"", b"{", b"<plist/>"] {
            assert_eq!(parse(bad), Err(FormatError::Malformed));
        }
    }

    #[test]
    fn stops_at_its_budgets() {
        assert_eq!(parse(&vec![b' '; MAX_BYTES + 1]), Err(FormatError::OverBudget(Budget::Bytes)));
        let ids: Vec<String> = (0..=MAX_EXTENSIONS)
            .map(|n| {
                let tail: String = (0..4)
                    .map(|shift| char::from(b'a' + ((n >> (shift * 4)) & 15) as u8))
                    .collect();
                format!("\"chrome-extension://{}{tail}/\"", "a".repeat(28))
            })
            .collect();
        let json = format!("{{\"allowed_origins\": [{}]}}", ids.join(","));
        assert_eq!(parse(json.as_bytes()), Err(FormatError::OverBudget(Budget::Items)));
    }

    proptest! {
        #[test]
        fn never_panics_and_keeps_only_well_formed_ids(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
            if let Ok(host) = parse(&bytes) {
                prop_assert!(host.extensions.len() <= MAX_EXTENSIONS);
                for id in &host.extensions {
                    prop_assert!(is_chromium_id(id) || is_firefox_id(id));
                }
            }
        }
    }
}
