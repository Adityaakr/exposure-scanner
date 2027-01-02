//! The reader of an entry of the HTTP cache an app keeps (Chromium's simple
//! cache), and the reader of the names on the certificate an entry stores.
//!
//! The input is read as a whole entry file, the way the collector reads
//! one: the header and the key from the front, stream 0 from the back. It
//! is also read as stream 0 alone and as a certificate alone. Whatever the
//! bytes are, an address keeps no more parameter names than its budget and
//! none longer than its budget, a title asked for holds nothing that could
//! drive a terminal, an answer no more aliases than its budget,
//! and a certificate's names stay within three times theirs: the budget
//! counts the bytes stored, and a byte that is not valid text is replaced
//! by a character of three.
#![no_main]

use libfuzzer_sys::fuzz_target;
use xs_formats::{http_cache, x509};

fn certificate(der: &[u8]) {
    let Ok(names) = x509::names(der) else { return };
    for name in [names.common_name, names.organization].into_iter().flatten() {
        assert!(name.len() <= x509::MAX_VALUE_BYTES * 3);
    }
}

fn answer(stream0: &[u8]) {
    let Ok(answer) = http_cache::answer(stream0) else { return };
    assert!(answer.aliases.len() <= http_cache::MAX_ALIASES);
    if let Some(der) = answer.certificate {
        certificate(der);
    }
}

fuzz_target!(|bytes: &[u8]| {
    if let Ok(end) = http_cache::key_span(bytes)
        && let Ok(Some(request)) = http_cache::request(bytes.get(..end).unwrap_or(bytes))
    {
        assert!(request.parameters.len() <= http_cache::MAX_PARAMETERS);
        for name in &request.parameters {
            assert!(name.len() <= http_cache::MAX_PARAMETER_BYTES);
        }
        assert!(request.filled.len() <= http_cache::MAX_PARAMETERS);
        // A shape holds no query and no fragment.
        assert!(!request.path_shape.contains(['?', '#']));
    }
    if let Ok(Some(title)) = http_cache::text_of(bytes, &["t".to_owned()]) {
        assert!(title.chars().all(http_cache::is_printable));
        // The characters, a space after each at most, and the mark of a cut.
        assert!(title.chars().count() <= http_cache::MAX_TEXT_CHARS * 2 + 1);
    }
    if let Ok((back, size)) = http_cache::stream0_span(bytes) {
        assert!(size <= http_cache::MAX_STREAM0_BYTES);
        if let Some(start) = bytes.len().checked_sub(back)
            && let Some(stream0) = bytes.get(start..start.saturating_add(size))
        {
            answer(stream0);
        }
    }
    answer(bytes);
    certificate(bytes);
});
