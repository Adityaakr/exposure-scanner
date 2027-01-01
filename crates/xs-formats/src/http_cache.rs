//! Reading who an app talked to from one entry of its own HTTP cache.
//!
//! An Electron or other Chromium-based app keeps the responses it fetched in
//! a folder of its own, `Cache/Cache_Data`, in Chromium's "simple" cache
//! format: one file per response, named `<16 hex digits>_0`. Chromium lays
//! such a file out as
//!
//! ```text
//! SimpleFileHeader   magic, version, key length, key hash
//! key                "1/0/https://host/path?query", see `request`
//! stream 1           the response body                      (never read)
//! SimpleFileEOF      for stream 1
//! stream 0           a pickled HttpResponseInfo, see `answer`
//! SHA-256 of the key (optional)
//! SimpleFileEOF      for stream 0, with the size of stream 0
//! ```
//!
//! (`net/disk_cache/simple/simple_entry_format.h` in the Chromium source).
//! Only the two ends of a file are needed, and only those are looked at:
//!
//! * [`key_span`] and [`request`] read the start: the address the response
//!   was fetched from, cut down to its **host**, the **shape of its path**
//!   and the **names** of its query parameters. No parameter value leaves
//!   this module, and no fragment, user name or password.
//! * [`stream0_span`] and [`answer`] read the end: the DNS aliases the
//!   network stack followed to reach the host, and the first certificate of
//!   the chain the server presented (`HttpResponseInfo::InitFromPickle` in
//!   `net/http/http_response_info.cc`). The stored response headers sit in
//!   the same block; they are stepped over by their length and no byte of
//!   them is interpreted. A cookie is a header, so none is read.
//!
//! The body, in the middle of the file, is never opened by anything here:
//! the caller reads the two ends with a seek and hands them over.
//!
//! What this gives is the app's own record of a connection it made, which
//! is what the `contacts` grade means. It says nothing about what was sent.

use crate::le::{u32_at, usize_at};
use crate::{Budget, FormatError, host};

/// `kSimpleInitialMagicNumber`: the first eight bytes of an entry file.
pub const INITIAL_MAGIC: u64 = 0xfcfb_6d1b_a772_5c30;
/// `kSimpleFinalMagicNumber`: the first eight bytes of a `SimpleFileEOF`.
pub const FINAL_MAGIC: u64 = 0xf4fa_6f45_970d_41d8;
/// The entry format this reader knows (`kSimpleEntryVersionOnDisk`).
pub const VERSION: u32 = 5;
/// Size of a `SimpleFileHeader`, in bytes.
pub const HEADER_BYTES: usize = 24;
/// Size of a `SimpleFileEOF`, in bytes.
pub const EOF_BYTES: usize = 24;
/// Size of the optional SHA-256 of the key before the last `SimpleFileEOF`.
const KEY_HASH_BYTES: usize = 32;
/// `SimpleFileEOF::FLAG_HAS_KEY_SHA256`.
const FLAG_HAS_KEY_SHA256: u32 = 1 << 1;

/// Longest key that is read, in bytes. An address longer than this is cut,
/// which can only lose the names of its last query parameters.
pub const MAX_KEY_BYTES: usize = 16 << 10;
/// Largest stream 0 that is read, in bytes. It holds the response headers
/// and a certificate chain, a few kilobytes together.
pub const MAX_STREAM0_BYTES: usize = 256 << 10;
/// Most DNS aliases kept of one entry.
pub const MAX_ALIASES: usize = 16;
/// Most certificates stepped over in one chain.
const MAX_CERTIFICATES: usize = 32;
/// Most query parameter names kept of one address.
pub const MAX_PARAMETERS: usize = 256;
/// Longest query parameter name kept, in bytes. A longer "name" is not one.
pub const MAX_PARAMETER_BYTES: usize = 48;
/// Most segments a path shape spells out.
const MAX_SEGMENTS: usize = 8;
/// Longest word a path shape keeps as it is, in bytes.
const MAX_WORD_BYTES: usize = 24;
/// Longest file extension a path shape keeps, in bytes: `woff2`.
const MAX_EXTENSION_BYTES: usize = 5;

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let low = u64::from(u32_at(bytes, at)?);
    let high = u64::from(u32_at(bytes, at.checked_add(4)?)?);
    Some(low | (high << 32))
}

/// How many bytes from the start of an entry file hold its header and its
/// key, cut at [`MAX_KEY_BYTES`] of key. `header` is the first
/// [`HEADER_BYTES`] of the file.
///
/// # Errors
///
/// [`FormatError::Malformed`] if the bytes are not the header of an entry of
/// the known version.
pub fn key_span(header: &[u8]) -> Result<usize, FormatError> {
    if u64_at(header, 0) != Some(INITIAL_MAGIC) || u32_at(header, 8) != Some(VERSION) {
        return Err(FormatError::Malformed);
    }
    let key = usize_at(header, 12).ok_or(FormatError::Malformed)?;
    Ok(HEADER_BYTES.saturating_add(key.min(MAX_KEY_BYTES)))
}

/// Where stream 0 sits, counted back from the end of an entry file: how many
/// bytes before the end it starts, and how long it is. `tail` is the last
/// [`EOF_BYTES`] of the file.
///
/// # Errors
///
/// [`FormatError::Malformed`] if the bytes are no `SimpleFileEOF`, and
/// [`FormatError::OverBudget`] if stream 0 is larger than
/// [`MAX_STREAM0_BYTES`].
pub fn stream0_span(tail: &[u8]) -> Result<(usize, usize), FormatError> {
    let start = tail.len().checked_sub(EOF_BYTES).ok_or(FormatError::Malformed)?;
    if u64_at(tail, start) != Some(FINAL_MAGIC) {
        return Err(FormatError::Malformed);
    }
    let flags = start.checked_add(8).and_then(|at| u32_at(tail, at));
    let size = start.checked_add(16).and_then(|at| usize_at(tail, at));
    let (Some(flags), Some(size)) = (flags, size) else { return Err(FormatError::Malformed) };
    if size > MAX_STREAM0_BYTES {
        return Err(FormatError::OverBudget(Budget::Bytes));
    }
    let hash = if flags & FLAG_HAS_KEY_SHA256 == 0 { 0 } else { KEY_HASH_BYTES };
    Ok((EOF_BYTES.saturating_add(hash).saturating_add(size), size))
}

/// The address a cached response was fetched from, as far as it is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The host, in the one spelling [`host`] produces.
    pub host: String,
    /// The path with everything that could name a person or a thing taken
    /// out: see [`path_shape`].
    pub path_shape: String,
    /// The names of the query parameters, each once, in byte order. Their
    /// values are not kept.
    pub parameters: Vec<String>,
}

/// Reads the address out of the start of an entry file: its header and its
/// key, as far as [`key_span`] says.
///
/// A key is `credentials/upload/address`, and with a partitioned cache
/// `credentials/upload/_dk_site site address`
/// (`HttpCache::GenerateCacheKey`). Returns `None` for a key that holds no
/// `http` or `https` address, such as one of a `blob:` entry.
///
/// # Errors
///
/// [`FormatError::Malformed`] if the bytes do not start with the header of
/// an entry.
pub fn request(head: &[u8]) -> Result<Option<Request>, FormatError> {
    key_span(head)?;
    let key = head.get(HEADER_BYTES..).ok_or(FormatError::Malformed)?;
    // A key that was cut may end inside a character.
    let key = String::from_utf8_lossy(key);
    // credentials "/" upload "/" rest
    let mut parts = key.splitn(3, '/');
    let (Some(_), Some(_), Some(rest)) = (parts.next(), parts.next(), parts.next()) else {
        return Ok(None);
    };
    // The partition, when there is one, ends at the last space: an address
    // holds none.
    let address = match rest.strip_prefix("_dk_") {
        Some(partitioned) => match partitioned.rsplit_once(' ') {
            Some((_, address)) => address,
            None => return Ok(None),
        },
        None => rest,
    };
    let Some(host) = host::of_url(address) else { return Ok(None) };
    let after_scheme = address.split_once("://").map_or("", |(_, rest)| rest);
    let from_path =
        after_scheme.find(['/', '?', '#']).map_or("", |at| after_scheme.get(at..).unwrap_or(""));
    let before_fragment = from_path.split('#').next().unwrap_or("");
    let (path, query) = before_fragment.split_once('?').unwrap_or((before_fragment, ""));
    Ok(Some(Request { host, path_shape: path_shape(path), parameters: parameter_names(query) }))
}

/// The names of the parameters of `query`, each once, in byte order.
///
/// Only what stands before an `=` is a name. A part without one, such as the
/// whole of `?c29tZXRoaW5n`, may be a value, and is left out. So is anything
/// that is not a short run of letters, digits, `_`, `-`, `.`, `[` and `]`.
fn parameter_names(query: &str) -> Vec<String> {
    let mut names: Vec<String> = query
        .split(['&', ';'])
        .filter_map(|part| part.split_once('='))
        .map(|(name, _)| name)
        .filter(|name| {
            !name.is_empty()
                && name.len() <= MAX_PARAMETER_BYTES
                && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-.[]".contains(&byte))
        })
        .map(str::to_owned)
        .collect();
    names.sort_unstable();
    names.dedup();
    names.truncate(MAX_PARAMETERS);
    names
}

/// The shape of a path: what kind of thing each segment is, without what it
/// says where that could identify a person, a document or a session.
///
/// A segment made of letters, `-` and `_` only, at most 24 bytes long, is a
/// word and is kept. A run of digits becomes `<n>`. Anything else becomes
/// `<id>`. A file extension is kept when it is at most five letters and
/// digits and starts with a letter. So `/images/901578.gif` gives
/// `/images/<n>.gif`, and `/u/4f9c2a77/photo.JPG` gives `/u/<id>/photo.JPG`.
/// After eight segments the rest is `…`.
#[must_use]
pub fn path_shape(path: &str) -> String {
    let mut shape = String::new();
    for (index, segment) in path.split('/').skip(1).enumerate() {
        shape.push('/');
        if index >= MAX_SEGMENTS {
            shape.push('…');
            break;
        }
        let (stem, extension) = match segment.rsplit_once('.') {
            Some((stem, extension))
                if !stem.is_empty()
                    && extension.len() <= MAX_EXTENSION_BYTES
                    && extension.bytes().next().is_some_and(|byte| byte.is_ascii_alphabetic())
                    && extension.bytes().all(|byte| byte.is_ascii_alphanumeric()) =>
            {
                (stem, Some(extension))
            }
            _ => (segment, None),
        };
        shape.push_str(word_shape(stem));
        if let Some(extension) = extension {
            shape.push('.');
            shape.push_str(extension);
        }
    }
    if shape.is_empty() {
        shape.push('/');
    }
    shape
}

fn word_shape(stem: &str) -> &str {
    let is_word = stem.len() <= MAX_WORD_BYTES
        && stem.bytes().all(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'-' | b'_'));
    if stem.is_empty() || is_word {
        stem
    } else if stem.bytes().all(|byte| byte.is_ascii_digit()) {
        "<n>"
    } else {
        "<id>"
    }
}

/// What the cache stored about the server that answered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer<'a> {
    /// The DNS aliases the network stack followed for the host, each in the
    /// one spelling [`host`] produces, in byte order. The host itself is
    /// usually among them. Empty when the entry holds none.
    pub aliases: Vec<String>,
    /// Whether the fields after the certificate chain could not be read, so
    /// that the aliases the entry may hold are not known. `aliases` is then
    /// empty, and that does not mean the entry holds none.
    pub aliases_unread: bool,
    /// The first certificate of the chain the server presented, in DER, for
    /// [`crate::x509::names`]. `None` for a response that did not come over
    /// TLS.
    pub certificate: Option<&'a [u8]>,
}

// The flags of a pickled `HttpResponseInfo` that say which fields follow.
const VERSION_MASK: u32 = 0xff;
const RESPONSE_INFO_VERSION: u32 = 3;
const HAS_CERT: u32 = 1 << 8;
const HAS_SECURITY_BITS: u32 = 1 << 9;
const HAS_CERT_STATUS: u32 = 1 << 10;
const HAS_VARY_DATA: u32 = 1 << 11;
const HAS_SSL_CONNECTION_STATUS: u32 = 1 << 16;
const HAS_ALPN_NEGOTIATED_PROTOCOL: u32 = 1 << 17;
const HAS_CONNECTION_INFO: u32 = 1 << 18;
const HAS_SIGNED_CERTIFICATE_TIMESTAMPS: u32 = 1 << 20;
const HAS_KEY_EXCHANGE_GROUP: u32 = 1 << 22;
const HAS_STALENESS: u32 = 1 << 24;
const HAS_PEER_SIGNATURE_ALGORITHM: u32 = 1 << 25;
const HAS_DNS_ALIASES: u32 = 1 << 27;
const HAS_EXTRA_FLAGS: u32 = 1 << 31;
const EXTRA_HAS_ORIGINAL_RESPONSE_TIME: u32 = 1 << 2;

/// A cursor over the payload of a pickle: 32-bit little-endian integers, and
/// byte strings that carry their length and are padded to four bytes.
struct Pickle<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Pickle<'a> {
    fn u32(&mut self) -> Option<u32> {
        let value = u32_at(self.bytes, self.at)?;
        self.at = self.at.checked_add(4)?;
        Some(value)
    }

    fn skip(&mut self, bytes: usize) -> Option<()> {
        let end = self.at.checked_add(bytes)?;
        (end <= self.bytes.len()).then(|| self.at = end)
    }

    /// A byte string: its length, its bytes, and padding to four bytes.
    fn data(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u32()?).ok()?;
        let end = self.at.checked_add(len)?;
        let data = self.bytes.get(self.at..end)?;
        let padded = len.checked_add(3)? & !3;
        self.skip(padded)?;
        Some(data)
    }
}

/// Reads who answered out of stream 0 of an entry: the aliases and the
/// first certificate.
///
/// The reader follows `HttpResponseInfo::InitFromPickle` field by field,
/// because the aliases come after fields of varying length. Where an entry
/// holds a field this reader does not know the size of, it stops, gives
/// back what it has and says that the aliases were not read: the
/// certificate comes before all of them.
///
/// # Errors
///
/// [`FormatError::OverBudget`] if the stream is larger than
/// [`MAX_STREAM0_BYTES`]. [`FormatError::Malformed`] if it is not a pickled
/// response of the known version, or ends inside its headers or its
/// certificate chain.
pub fn answer(stream0: &[u8]) -> Result<Answer<'_>, FormatError> {
    if stream0.len() > MAX_STREAM0_BYTES {
        return Err(FormatError::OverBudget(Budget::Bytes));
    }
    // A pickle starts with the size of its payload.
    let payload_len = usize_at(stream0, 0).ok_or(FormatError::Malformed)?;
    let payload =
        stream0.get(4..).and_then(|rest| rest.get(..payload_len)).ok_or(FormatError::Malformed)?;
    let mut pickle = Pickle { bytes: payload, at: 0 };
    let mut answer = Answer::default();
    required(&mut pickle, &mut answer).ok_or(FormatError::Malformed)?;
    Ok(answer)
}

/// The part of a response every entry must hold: flags, times, headers and,
/// over TLS, the certificate chain. Then the optional rest.
fn required<'a>(pickle: &mut Pickle<'a>, answer: &mut Answer<'a>) -> Option<()> {
    let flags = pickle.u32()?;
    let extra = if flags & HAS_EXTRA_FLAGS == 0 { 0 } else { pickle.u32()? };
    if flags & VERSION_MASK != RESPONSE_INFO_VERSION {
        return None;
    }
    // Request time and response time, and sometimes the original one.
    pickle.skip(16)?;
    if extra & EXTRA_HAS_ORIGINAL_RESPONSE_TIME != 0 {
        pickle.skip(8)?;
    }
    // The response headers: stepped over, not read.
    pickle.data()?;
    if flags & HAS_CERT != 0 {
        let count = usize::try_from(pickle.u32()?).ok()?;
        if count > MAX_CERTIFICATES {
            return None;
        }
        for index in 0..count {
            let certificate = pickle.data()?;
            if index == 0 {
                answer.certificate = Some(certificate);
            }
        }
    }
    // From here on a field of unknown size ends the reading, not the entry.
    match aliases(pickle, flags) {
        Some(aliases) => answer.aliases = aliases,
        None => answer.aliases_unread = true,
    }
    Some(())
}

/// Steps over the fields between the certificate chain and the aliases, and
/// reads the aliases.
fn aliases(pickle: &mut Pickle<'_>, flags: u32) -> Option<Vec<String>> {
    for flag in [HAS_CERT_STATUS, HAS_SECURITY_BITS, HAS_SSL_CONNECTION_STATUS] {
        if flags & flag != 0 {
            pickle.skip(4)?;
        }
    }
    // Chromium stopped writing these, and their size is not fixed.
    if flags & HAS_SIGNED_CERTIFICATE_TIMESTAMPS != 0 {
        return None;
    }
    if flags & HAS_VARY_DATA != 0 {
        // Chromium now writes the kind of hash, then the hash
        // (`HttpVaryData::Persist`): 0 and an MD5 digest, or 1 and a
        // SHA-256 one. It used to write the MD5 digest alone, as Chrome 131
        // does, and no flag says which form an entry has. So four bytes
        // that are no kind are taken as the start of a digest alone.
        match pickle.u32()? {
            0 => pickle.skip(16)?,
            1 => pickle.skip(32)?,
            _ => pickle.skip(12)?,
        }
    }
    // The address and the port of the socket. The address is an IP address
    // of the server and is not kept.
    pickle.data()?;
    pickle.skip(4)?;
    if flags & HAS_ALPN_NEGOTIATED_PROTOCOL != 0 {
        pickle.data()?;
    }
    for flag in [HAS_CONNECTION_INFO, HAS_KEY_EXCHANGE_GROUP] {
        if flags & flag != 0 {
            pickle.skip(4)?;
        }
    }
    if flags & HAS_STALENESS != 0 {
        pickle.skip(8)?;
    }
    if flags & HAS_PEER_SIGNATURE_ALGORITHM != 0 {
        pickle.skip(4)?;
    }
    if flags & HAS_DNS_ALIASES == 0 {
        return Some(Vec::new());
    }
    let count = usize::try_from(pickle.u32()?).ok()?;
    let mut aliases = Vec::new();
    for _ in 0..count.min(MAX_ALIASES) {
        let alias = pickle.data()?;
        if let Some(name) = core::str::from_utf8(alias).ok().and_then(host::of_name) {
            aliases.push(name);
        }
    }
    aliases.sort_unstable();
    aliases.dedup();
    Some(aliases)
}

/// Writers of synthetic cache entries, for tests here and in other crates.
#[cfg(any(test, feature = "testkit"))]
pub mod build {
    use super::{EOF_BYTES, FINAL_MAGIC, HEADER_BYTES, INITIAL_MAGIC, VERSION};

    fn push_data(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(data);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    /// One synthetic cache entry.
    #[derive(Debug, Clone, Default)]
    pub struct Entry<'a> {
        /// The key, such as `1/0/https://example.com/a?b=c`.
        pub key: &'a str,
        /// The response body. It is only there to be stepped over.
        pub body: &'a [u8],
        /// The certificate chain, first certificate first; empty for a
        /// response that did not come over TLS.
        pub certificates: &'a [&'a [u8]],
        /// The DNS aliases, or `None` for an entry without the field.
        pub aliases: Option<&'a [&'a str]>,
        /// Whether the entry varies on a request header, which puts a hash
        /// between the certificate and the aliases.
        pub vary: bool,
    }

    impl Entry<'_> {
        /// Stream 0: the pickled response.
        #[must_use]
        pub fn stream0(&self) -> Vec<u8> {
            let mut flags: u32 = super::RESPONSE_INFO_VERSION | super::HAS_EXTRA_FLAGS;
            if !self.certificates.is_empty() {
                flags |= super::HAS_CERT
                    | super::HAS_CERT_STATUS
                    | super::HAS_SSL_CONNECTION_STATUS
                    | super::HAS_KEY_EXCHANGE_GROUP
                    | super::HAS_PEER_SIGNATURE_ALGORITHM;
            }
            if self.vary {
                flags |= super::HAS_VARY_DATA;
            }
            if self.aliases.is_some() {
                flags |= super::HAS_DNS_ALIASES;
            }
            flags |= super::HAS_ALPN_NEGOTIATED_PROTOCOL | super::HAS_CONNECTION_INFO;

            let mut payload = Vec::new();
            payload.extend_from_slice(&flags.to_le_bytes());
            payload.extend_from_slice(&super::EXTRA_HAS_ORIGINAL_RESPONSE_TIME.to_le_bytes());
            payload.extend_from_slice(&[0; 24]);
            // Headers a reader must step over without reading: a cookie.
            push_data(&mut payload, b"HTTP/1.1 200\0set-cookie: session=not-to-be-read\0\0");
            if !self.certificates.is_empty() {
                let count = u32::try_from(self.certificates.len()).unwrap_or(u32::MAX);
                payload.extend_from_slice(&count.to_le_bytes());
                for certificate in self.certificates {
                    push_data(&mut payload, certificate);
                }
                payload.extend_from_slice(&0u32.to_le_bytes());
                payload.extend_from_slice(&0x0304u32.to_le_bytes());
            }
            if self.vary {
                payload.extend_from_slice(&1u32.to_le_bytes());
                payload.extend_from_slice(&[7; 32]);
            }
            push_data(&mut payload, b"192.0.2.7");
            payload.extend_from_slice(&443u32.to_le_bytes());
            push_data(&mut payload, b"h2");
            payload.extend_from_slice(&4u32.to_le_bytes());
            if !self.certificates.is_empty() {
                payload.extend_from_slice(&0x001du32.to_le_bytes());
                payload.extend_from_slice(&0x0403u32.to_le_bytes());
            }
            if let Some(aliases) = self.aliases {
                let count = u32::try_from(aliases.len()).unwrap_or(u32::MAX);
                payload.extend_from_slice(&count.to_le_bytes());
                for alias in aliases {
                    push_data(&mut payload, alias.as_bytes());
                }
            }
            let mut stream = Vec::new();
            stream
                .extend_from_slice(&u32::try_from(payload.len()).unwrap_or(u32::MAX).to_le_bytes());
            stream.extend_from_slice(&payload);
            stream
        }

        /// The whole entry file, as Chromium writes one.
        #[must_use]
        pub fn file(&self) -> Vec<u8> {
            let eof = |size: usize| {
                let mut record = Vec::with_capacity(EOF_BYTES);
                record.extend_from_slice(&FINAL_MAGIC.to_le_bytes());
                record.extend_from_slice(&0u32.to_le_bytes());
                record.extend_from_slice(&0u32.to_le_bytes());
                record.extend_from_slice(&u32::try_from(size).unwrap_or(u32::MAX).to_le_bytes());
                record.extend_from_slice(&0u32.to_le_bytes());
                record
            };
            let mut file = Vec::with_capacity(HEADER_BYTES);
            file.extend_from_slice(&INITIAL_MAGIC.to_le_bytes());
            file.extend_from_slice(&VERSION.to_le_bytes());
            file.extend_from_slice(
                &u32::try_from(self.key.len()).unwrap_or(u32::MAX).to_le_bytes(),
            );
            file.extend_from_slice(&[0; 8]);
            file.extend_from_slice(self.key.as_bytes());
            file.extend_from_slice(self.body);
            file.extend_from_slice(&eof(self.body.len()));
            let stream0 = self.stream0();
            file.extend_from_slice(&stream0);
            file.extend_from_slice(&eof(stream0.len()));
            file
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::build::Entry;
    use super::*;

    /// Splits an entry file the way a caller does: the start, and stream 0.
    fn ends(file: &[u8]) -> (&[u8], &[u8]) {
        let head = &file[..key_span(&file[..HEADER_BYTES]).unwrap()];
        let (back, size) = stream0_span(&file[file.len() - EOF_BYTES..]).unwrap();
        let start = file.len() - back;
        (head, &file[start..start + size])
    }

    #[test]
    fn an_address_is_cut_down_to_host_path_shape_and_parameter_names() {
        let entry = Entry {
            key: "1/0/https://S-CDN.Example.com/images/901578.gif?sw=1728&sh=1117&to=-420&fph=abc#frag",
            body: b"GIF89a secret body",
            ..Entry::default()
        };
        let file = entry.file();
        let (head, _) = ends(&file);
        let request = request(head).unwrap().unwrap();
        assert_eq!(request.host, "s-cdn.example.com");
        assert_eq!(request.path_shape, "/images/<n>.gif");
        assert_eq!(request.parameters, ["fph", "sh", "sw", "to"]);
    }

    #[test]
    fn a_partitioned_key_gives_the_address_after_the_partition() {
        let entry = Entry {
            key: "1/0/_dk_https://app.example https://app.example https://cdn.example.net/a/b.js?v=3",
            ..Entry::default()
        };
        let file = entry.file();
        let request = request(ends(&file).0).unwrap().unwrap();
        assert_eq!(request.host, "cdn.example.net");
        assert_eq!(request.path_shape, "/a/b.js");
        assert_eq!(request.parameters, ["v"]);
    }

    #[test]
    fn a_key_without_a_web_address_is_no_request() {
        for key in ["", "1", "1/0/", "1/0/blob:https://example.com/x", "1/0/_dk_nothing", "x/y/z"] {
            let file = Entry { key, ..Entry::default() }.file();
            assert_eq!(request(ends(&file).0), Ok(None), "{key}");
        }
    }

    #[test]
    fn values_and_things_that_may_be_values_are_not_names() {
        let names = parameter_names("a=1&token=s3cret&c29tZXRoaW5n&=x&b[0]=2&a=3&we ird=1&x%20y=1");
        assert_eq!(names, ["a", "b[0]", "token"]);
        assert!(parameter_names("").is_empty());
        let long = format!("{}=1", "n".repeat(MAX_PARAMETER_BYTES + 1));
        assert!(parameter_names(&long).is_empty());
    }

    #[test]
    fn a_path_shape_keeps_words_and_hides_the_rest() {
        for (path, shape) in [
            ("", "/"),
            ("/", "/"),
            ("/images/901578.gif", "/images/<n>.gif"),
            ("/u/4f9c2a77/photo.JPG", "/u/<id>/photo.JPG"),
            ("/api/v2/users/jane.doe@example.com", "/api/<id>/users/<id>.com"),
            ("/cdn-cgi/challenge-platform/h/b", "/cdn-cgi/challenge-platform/h/b"),
            ("/a/b/c/d/e/f/g/h/i/j", "/a/b/c/d/e/f/g/h/…"),
            ("/averyveryverylongwordthatisnotaword", "/<id>"),
            ("/file.", "/<id>"),
            ("/.hidden", "/<id>"),
            ("/report.20270101", "/<id>"),
            ("/clip.mp4", "/clip.mp4"),
        ] {
            assert_eq!(path_shape(path), shape, "{path}");
        }
    }

    #[test]
    fn the_answer_holds_the_aliases_and_the_first_certificate() {
        for vary in [false, true] {
            let entry = Entry {
                key: "1/0/https://s-cdn.example.com/x",
                body: b"body",
                certificates: &[b"leaf certificate", b"intermediate"],
                aliases: Some(&["s-cdn.example.com", "B-0.Tracker-CDN.example.", "not a host"]),
                vary,
            };
            let file = entry.file();
            let answer = answer(ends(&file).1).unwrap();
            assert_eq!(answer.aliases, ["b-0.tracker-cdn.example", "s-cdn.example.com"]);
            assert_eq!(answer.certificate, Some(&b"leaf certificate"[..]));
        }
    }

    #[test]
    fn an_entry_without_tls_or_aliases_has_neither() {
        let file = Entry { key: "1/0/http://example.com/", ..Entry::default() }.file();
        assert_eq!(answer(ends(&file).1), Ok(Answer::default()));
    }

    #[test]
    fn a_field_of_unknown_size_ends_the_reading_and_keeps_the_certificate() {
        let entry = Entry {
            key: "1/0/https://example.com/",
            certificates: &[b"leaf"],
            aliases: Some(&["example.com"]),
            ..Entry::default()
        };
        let mut stream = entry.stream0();
        // Set the flag for signed certificate timestamps.
        let flags = u32::from_le_bytes(stream[4..8].try_into().unwrap());
        stream[4..8].copy_from_slice(&(flags | HAS_SIGNED_CERTIFICATE_TIMESTAMPS).to_le_bytes());
        let answer = answer(&stream).unwrap();
        assert_eq!(answer.certificate, Some(&b"leaf"[..]));
        assert!(answer.aliases.is_empty());
        assert!(answer.aliases_unread);
    }

    /// The older form of the vary data, a digest with no kind before it,
    /// as `tests/fixtures/outside/chrome-131.cache-entry` holds it: the
    /// aliases after it are read.
    #[test]
    fn aliases_after_vary_data_without_a_kind_are_read() {
        let entry = Entry {
            key: "1/0/https://example.com/",
            certificates: &[b"leaf"],
            aliases: Some(&["alias.example.net"]),
            vary: true,
            ..Entry::default()
        };
        let mut stream = entry.stream0();
        // Where the vary data starts: after the pickle's size, the flags,
        // the extra flags, three times, the headers, the chain of one
        // certificate, the certificate status and the connection status.
        let headers = usize_at(&stream, 36).unwrap();
        let kind = 40 + headers.next_multiple_of(4) + 4 + 4 + 4 + 4 + 4;
        assert_eq!(stream[kind..kind + 4], 1u32.to_le_bytes());
        // The kind and a SHA-256 digest give way to an MD5 digest alone.
        stream
            .splice(kind..kind + 36, [0xd4, 0x1d, 0x8c, 0xd9, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7]);
        let payload = u32::try_from(stream.len() - 4).unwrap();
        stream[..4].copy_from_slice(&payload.to_le_bytes());
        let read = answer(&stream).unwrap();
        assert_eq!(read.certificate, Some(&b"leaf"[..]));
        assert_eq!(read.aliases, ["alias.example.net"]);
        assert!(!read.aliases_unread);
    }

    #[test]
    fn what_is_not_an_entry_is_refused() {
        assert_eq!(key_span(&[0; HEADER_BYTES]), Err(FormatError::Malformed));
        assert_eq!(key_span(&[]), Err(FormatError::Malformed));
        assert_eq!(stream0_span(&[0; EOF_BYTES]), Err(FormatError::Malformed));
        assert_eq!(stream0_span(&[]), Err(FormatError::Malformed));
        assert_eq!(answer(&[]), Err(FormatError::Malformed));
        assert_eq!(answer(&[200, 0, 0, 0, 1, 2]), Err(FormatError::Malformed));
        // Another version of the response format.
        let mut stream = Entry { key: "", ..Entry::default() }.stream0();
        stream[4] = 2;
        assert_eq!(answer(&stream), Err(FormatError::Malformed));
        // A stream over its budget.
        let mut eof = Vec::new();
        eof.extend_from_slice(&FINAL_MAGIC.to_le_bytes());
        eof.extend_from_slice(&[0; 8]);
        eof.extend_from_slice(&u32::MAX.to_le_bytes());
        eof.extend_from_slice(&[0; 4]);
        assert_eq!(stream0_span(&eof), Err(FormatError::OverBudget(Budget::Bytes)));
    }

    #[test]
    fn a_key_hash_before_the_last_record_is_stepped_over() {
        let mut eof = Vec::new();
        eof.extend_from_slice(&FINAL_MAGIC.to_le_bytes());
        eof.extend_from_slice(&FLAG_HAS_KEY_SHA256.to_le_bytes());
        eof.extend_from_slice(&[0; 4]);
        eof.extend_from_slice(&100u32.to_le_bytes());
        eof.extend_from_slice(&[0; 4]);
        assert_eq!(stream0_span(&eof), Ok((EOF_BYTES + 32 + 100, 100)));
    }

    proptest! {
        /// No input makes a reader panic, and whatever comes out is within
        /// its budgets and in the one spelling.
        #[test]
        fn readers_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
            let _ = key_span(&bytes);
            let _ = stream0_span(&bytes);
            if let Ok(Some(request)) = request(&bytes) {
                prop_assert!(host::of_name(&request.host).is_some());
                prop_assert!(request.parameters.len() <= MAX_PARAMETERS);
            }
            if let Ok(answer) = answer(&bytes) {
                prop_assert!(answer.aliases.len() <= MAX_ALIASES);
            }
        }

        /// Outside a short file extension, a path shape holds no digit and
        /// no word longer than the budget: nothing that could be an id.
        #[test]
        fn a_path_shape_holds_no_id(path in "(/[a-zA-Z0-9._-]{0,30}){0,10}") {
            let shape = path_shape(&path);
            for segment in shape.split('/') {
                let stem = match segment.rsplit_once('.') {
                    Some((stem, extension)) => {
                        prop_assert!(extension.len() <= MAX_EXTENSION_BYTES, "{shape}");
                        stem
                    }
                    None => segment,
                };
                prop_assert!(!stem.bytes().any(|byte| byte.is_ascii_digit()), "{shape}");
                prop_assert!(stem.len() <= MAX_WORD_BYTES, "{shape}");
            }
        }
    }
}
