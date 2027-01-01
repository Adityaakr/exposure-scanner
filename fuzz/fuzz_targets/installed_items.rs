//! The readers of what an app sets up outside its bundle: a launchd job
//! file, the helper tools an `Info.plist` names, and a Native Messaging
//! manifest in a browser's folder.
//!
//! Each reader is given the same bytes. Whatever they are, a job keeps no
//! more bundle ids than its budget and no text longer than its budget, and
//! a manifest keeps no more extension ids than its budget, each within the
//! budget of an id.
#![no_main]

use libfuzzer_sys::fuzz_target;
use xs_formats::{launchd, native_messaging};

fuzz_target!(|bytes: &[u8]| {
    if let Ok(job) = launchd::parse(bytes) {
        assert!(job.associated.len() <= launchd::MAX_NAMES);
        let texts = [&job.label, &job.program, &job.bundle_program];
        for text in texts.into_iter().flatten().chain(&job.associated) {
            assert!(text.len() <= launchd::MAX_TEXT_BYTES);
        }
    }
    if let Ok(helpers) = launchd::helpers(bytes) {
        assert!(helpers.len() <= launchd::MAX_NAMES);
        for helper in &helpers {
            assert!(helper.len() <= launchd::MAX_TEXT_BYTES);
        }
    }
    if let Ok(host) = native_messaging::parse(bytes) {
        assert!(host.extensions.len() <= native_messaging::MAX_EXTENSIONS);
        for id in &host.extensions {
            assert!(id.len() <= native_messaging::MAX_ID_BYTES);
        }
        for text in [&host.name, &host.path].into_iter().flatten() {
            assert!(text.len() <= native_messaging::MAX_TEXT_BYTES);
        }
    }
});
