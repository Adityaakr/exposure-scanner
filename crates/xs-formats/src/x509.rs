//! Reading who a TLS certificate was issued to.
//!
//! A certificate names its holder in its subject: a common name, which for a
//! server is a host name, and for certificates a company was vetted for, the
//! organization. That is all this reader takes out of one, and it is enough
//! to tell that a host under one company's domain was answered by a server
//! of another: `s-cdn.example.com`, answered with a certificate whose
//! subject is `b-0.tracker-cdn.example` of `Tracker, Inc.`.
//!
//! A certificate is a DER structure (RFC 5280, section 4.1):
//!
//! ```text
//! Certificate ::= SEQUENCE {
//!     tbsCertificate ::= SEQUENCE {
//!         [0] version (optional), serialNumber, signature,
//!         issuer   Name,
//!         validity,
//!         subject  Name,
//!         ... }
//!     ... }
//! Name ::= SEQUENCE OF SET OF SEQUENCE { type OID, value string }
//! ```
//!
//! Nothing is verified here: no signature, no date, no chain. The reader
//! says what a certificate states, and the report says it that way. The
//! names of a certificate's other holders, its subject alternative names,
//! are deliberately not read: on a certificate shared by many customers of
//! one service they would name companies that have nothing to do with the
//! app.

use crate::{Budget, FormatError};

/// Largest certificate the reader accepts, in bytes.
pub const MAX_BYTES: usize = 64 << 10;
/// Most attributes looked at in one name.
const MAX_ATTRIBUTES: usize = 64;
/// Longest attribute value kept, in bytes.
pub const MAX_VALUE_BYTES: usize = 256;

/// The object identifier of the `commonName` attribute, 2.5.4.3.
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// The object identifier of the `organizationName` attribute, 2.5.4.10.
const ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0a];

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OBJECT_IDENTIFIER: u8 = 0x06;
const EXPLICIT_VERSION: u8 = 0xa0;
const UTF8_STRING: u8 = 0x0c;
const PRINTABLE_STRING: u8 = 0x13;
const TELETEX_STRING: u8 = 0x14;
const IA5_STRING: u8 = 0x16;
const BMP_STRING: u8 = 0x1e;

/// Who a certificate says it was issued to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Names {
    /// The subject's common name, as written: for a server, a host name,
    /// which may start with `*.`.
    pub common_name: Option<String>,
    /// The subject's organization, as written. Present on certificates a
    /// company was vetted for, and absent on domain-validated ones.
    pub organization: Option<String>,
}

/// One DER value: its tag and its content.
struct Value<'a> {
    tag: u8,
    content: &'a [u8],
}

/// Reads the value at the start of `bytes` and returns it with what follows.
///
/// A length is at most four bytes long, and a tag is one byte: a certificate
/// uses no other.
fn value(bytes: &[u8]) -> Option<(Value<'_>, &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first & 0x80 == 0 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let (digits, rest) = rest.split_at_checked(count)?;
        let len = digits.iter().fold(0usize, |len, &digit| (len << 8) | usize::from(digit));
        (len, rest)
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((Value { tag, content }, rest))
}

/// The content of the value at the start of `bytes` if it has `tag`, with
/// what follows it.
fn expect(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (value, rest) = value(bytes)?;
    (value.tag == tag).then_some((value.content, rest))
}

/// The text of a string value, or `None` for a kind of string a name does
/// not use. What is not valid in its encoding is replaced, never refused:
/// the caller cleans and cuts the text before it enters a record.
fn text(value: &Value<'_>) -> Option<String> {
    let content = value.content.get(..MAX_VALUE_BYTES).unwrap_or(value.content);
    match value.tag {
        UTF8_STRING | PRINTABLE_STRING | IA5_STRING => {
            Some(String::from_utf8_lossy(content).into_owned())
        }
        // Teletex is Latin-1 in every certificate that still uses it.
        TELETEX_STRING => Some(content.iter().map(|&byte| char::from(byte)).collect()),
        BMP_STRING => {
            let units = content.chunks_exact(2).map(|pair| match pair {
                [high, low] => u16::from_be_bytes([*high, *low]),
                _ => 0,
            });
            Some(char::decode_utf16(units).map(|unit| unit.unwrap_or('\u{fffd}')).collect())
        }
        _ => None,
    }
}

/// Reads the attributes `commonName` and `organizationName` out of the
/// content of a `Name`. Where one occurs more than once, the last one
/// counts: names are written from the most general part to the most
/// specific.
fn name(mut sets: &[u8]) -> Option<Names> {
    let mut names = Names::default();
    let mut attributes = 0usize;
    while !sets.is_empty() {
        let (mut set, rest) = expect(sets, SET)?;
        sets = rest;
        while !set.is_empty() {
            attributes = attributes.saturating_add(1);
            if attributes > MAX_ATTRIBUTES {
                return None;
            }
            let (attribute, rest) = expect(set, SEQUENCE)?;
            set = rest;
            let (kind, rest) = expect(attribute, OBJECT_IDENTIFIER)?;
            let (value, _) = value(rest)?;
            let slot = match kind {
                COMMON_NAME => &mut names.common_name,
                ORGANIZATION => &mut names.organization,
                _ => continue,
            };
            if let Some(text) = text(&value) {
                *slot = Some(text);
            }
        }
    }
    Some(names)
}

/// Reads who the certificate in `der` says it was issued to.
///
/// # Errors
///
/// [`FormatError::OverBudget`] if the input is larger than [`MAX_BYTES`].
/// [`FormatError::Malformed`] if it is not a certificate as far as its
/// subject, or if a name holds more attributes than a name has.
pub fn names(der: &[u8]) -> Result<Names, FormatError> {
    if der.len() > MAX_BYTES {
        return Err(FormatError::OverBudget(Budget::Bytes));
    }
    subject(der).and_then(name).ok_or(FormatError::Malformed)
}

/// The content of the subject `Name` of a certificate.
fn subject(der: &[u8]) -> Option<&[u8]> {
    let (certificate, _) = expect(der, SEQUENCE)?;
    let (mut tbs, _) = expect(certificate, SEQUENCE)?;
    // The version is optional; a version 1 certificate has none.
    if let Some((_, rest)) = expect(tbs, EXPLICIT_VERSION) {
        tbs = rest;
    }
    // Serial number, signature algorithm, issuer, validity.
    for _ in 0..4 {
        let (_, rest) = value(tbs)?;
        tbs = rest;
    }
    expect(tbs, SEQUENCE).map(|(subject, _)| subject)
}

/// Writers of synthetic certificates, for tests here and in other crates.
#[cfg(any(test, feature = "testkit"))]
pub mod build {
    use super::{
        COMMON_NAME, EXPLICIT_VERSION, OBJECT_IDENTIFIER, ORGANIZATION, SEQUENCE, SET, UTF8_STRING,
    };

    /// One DER value with `tag` around `content`.
    #[must_use]
    pub fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            len @ 0..=0x7f => out.push(u8::try_from(len).unwrap_or(0)),
            len @ 0x80..=0xff => out.extend_from_slice(&[0x81, u8::try_from(len).unwrap_or(0)]),
            len => {
                let len = u16::try_from(len).unwrap_or(u16::MAX);
                out.push(0x82);
                out.extend_from_slice(&len.to_be_bytes());
            }
        }
        out.extend_from_slice(content);
        out
    }

    fn attribute(kind: &[u8], text: &str) -> Vec<u8> {
        let pair = [der(OBJECT_IDENTIFIER, kind), der(UTF8_STRING, text.as_bytes())].concat();
        der(SET, &der(SEQUENCE, &pair))
    }

    /// The content of a `Name` with this organization and common name.
    #[must_use]
    pub fn name(organization: Option<&str>, common_name: Option<&str>) -> Vec<u8> {
        let mut name = Vec::new();
        if let Some(organization) = organization {
            name.extend_from_slice(&attribute(ORGANIZATION, organization));
        }
        if let Some(common_name) = common_name {
            name.extend_from_slice(&attribute(COMMON_NAME, common_name));
        }
        name
    }

    /// A certificate that is well formed as far as its subject, issued to
    /// `common_name` of `organization` by a made-up authority. It carries no
    /// key and no signature: nothing could be verified with it.
    #[must_use]
    pub fn certificate(organization: Option<&str>, common_name: Option<&str>) -> Vec<u8> {
        let tbs = [
            der(EXPLICIT_VERSION, &der(0x02, &[2])),
            der(0x02, &[1]),
            der(SEQUENCE, &[]),
            der(SEQUENCE, &name(Some("Synthetic Test Authority"), Some("Synthetic CA"))),
            der(SEQUENCE, &[]),
            der(SEQUENCE, &name(organization, common_name)),
            der(SEQUENCE, &[]),
        ]
        .concat();
        der(SEQUENCE, &[der(SEQUENCE, &tbs), der(SEQUENCE, &[]), der(0x03, &[0])].concat())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::build::{certificate, der};
    use super::*;

    #[test]
    fn the_subject_names_the_holder() {
        let der = certificate(Some("Tracker, Inc."), Some("b-0.tracker-cdn.example"));
        assert_eq!(
            names(&der),
            Ok(Names {
                common_name: Some("b-0.tracker-cdn.example".into()),
                organization: Some("Tracker, Inc.".into()),
            })
        );
    }

    #[test]
    fn a_domain_validated_certificate_names_no_organization() {
        let der = certificate(None, Some("*.example.com"));
        let names = names(&der).unwrap();
        assert_eq!(names.common_name.as_deref(), Some("*.example.com"));
        assert_eq!(names.organization, None);
        // A subject may be empty altogether.
        assert_eq!(super::names(&certificate(None, None)), Ok(Names::default()));
    }

    #[test]
    fn the_issuer_is_not_mistaken_for_the_subject() {
        let names = names(&certificate(None, None)).unwrap();
        assert_eq!(names.common_name, None, "the authority's name is not the holder's");
    }

    #[test]
    fn every_string_kind_of_a_name_is_read() {
        for (tag, bytes, text) in [
            (PRINTABLE_STRING, &b"Example Ltd"[..], "Example Ltd"),
            (IA5_STRING, b"example.com", "example.com"),
            (TELETEX_STRING, b"Caf\xe9", "Caf\u{e9}"),
            (BMP_STRING, b"\x00E\x00x", "Ex"),
            (UTF8_STRING, b"\xff", "\u{fffd}"),
        ] {
            assert_eq!(super::text(&Value { tag, content: bytes }).as_deref(), Some(text));
        }
        assert_eq!(super::text(&Value { tag: 0x02, content: b"1" }), None);
        let long = vec![b'a'; MAX_VALUE_BYTES + 50];
        let cut = super::text(&Value { tag: UTF8_STRING, content: &long }).unwrap();
        assert_eq!(cut.len(), MAX_VALUE_BYTES);
    }

    #[test]
    fn a_version_1_certificate_without_the_version_field_is_read() {
        let subject = build::name(Some("Old Co"), Some("old.example"));
        let tbs = [
            der(0x02, &[1]),
            der(SEQUENCE, &[]),
            der(SEQUENCE, &[]),
            der(SEQUENCE, &[]),
            der(SEQUENCE, &subject),
        ]
        .concat();
        let certificate = der(SEQUENCE, &der(SEQUENCE, &tbs));
        assert_eq!(names(&certificate).unwrap().organization.as_deref(), Some("Old Co"));
    }

    #[test]
    fn what_is_not_a_certificate_is_refused() {
        for bytes in [
            &b""[..],
            b"\x30",
            b"\x30\x80",
            b"\x30\x85\x01\x01\x01\x01\x01",
            b"\x30\x03\x02\x01\x01",
            b"not a certificate at all",
        ] {
            assert_eq!(names(bytes), Err(FormatError::Malformed), "{bytes:?}");
        }
        let big = vec![0x30; MAX_BYTES + 1];
        assert_eq!(names(&big), Err(FormatError::OverBudget(Budget::Bytes)));
        // A certificate cut anywhere is refused or read, never a panic.
        let whole = certificate(Some("Tracker, Inc."), Some("b-0.tracker-cdn.example"));
        for end in 0..whole.len() {
            let _ = names(&whole[..end]);
        }
    }

    #[test]
    fn a_name_with_too_many_attributes_is_refused() {
        let one = build::name(Some("o"), None);
        let many: Vec<u8> = (0..=MAX_ATTRIBUTES).flat_map(|_| one.clone()).collect();
        assert_eq!(name(&many), None);
    }

    proptest! {
        #[test]
        fn no_input_makes_the_reader_panic(bytes in prop::collection::vec(any::<u8>(), 0..400)) {
            if let Ok(names) = names(&bytes) {
                for text in [names.common_name, names.organization].into_iter().flatten() {
                    prop_assert!(text.len() <= MAX_VALUE_BYTES * 3);
                }
            }
        }
    }
}
