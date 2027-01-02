//! What the Public Suffix List says about a host name.
//!
//! The list is compiled into the build as a table, like the rule pack, so it
//! is data and not a lookup: nothing is read at run time, from a file or
//! from the network. It is part of what a scanner version means.
//!
//! Every crate asks the list through this module, and not only so that they
//! agree. The table is some 850 kB of code, and its lookup is generic over
//! the iterator of a name's labels, so each crate that called the `psl`
//! crate for itself got a copy of all of it in the binary. The functions
//! here are not generic and are compiled once.

/// The registrable domain of `host`: the public suffix and one label more.
/// `None` for a name under no suffix the list knows, such as an IP address
/// or `localhost`, and for a name that is itself a suffix.
#[must_use]
pub fn registrable(host: &str) -> Option<&str> {
    let domain = psl::domain(host.as_bytes())?;
    if !domain.suffix().is_known() {
        return None;
    }
    core::str::from_utf8(domain.as_bytes()).ok()
}

/// Whether `domain` is a suffix under which unrelated parties register
/// names, such as `com`, `co.uk` or `github.io`.
#[must_use]
pub fn is_public_suffix(domain: &str) -> bool {
    psl::suffix(domain.as_bytes())
        .is_some_and(|suffix| suffix.is_known() && suffix.as_bytes() == domain.as_bytes())
}

/// Domains that the ids or the signatures of many developers' apps name, and
/// that are not theirs. A developer without a domain names an app after the place its code
/// is kept (`com.github.someone.app`), and a build tool gives an id of its own
/// to an app that states none.
///
/// Where a site gives each user a domain of their own, such as `github.io`,
/// the public suffix list already says so.
const SHARED: [&str; 16] = [
    // Link services and sign-in services. An app names its customer's own
    // host there among its web domains.
    "adj.st",
    "app.link",
    "auth0.com",
    "bitbucket.org",
    "codeberg.org",
    // electron-builder: "appId String = com.electron.${name}".
    "electron.com",
    "github.com",
    "gitlab.com",
    "go.link",
    "googlecode.com",
    "launchpad.net",
    "okta.com",
    "onelink.me",
    "page.link",
    "sourceforge.net",
    // ToDesktop signs its customers' apps as `com.todesktop.ID`.
    "todesktop.com",
];

/// Whether `domain`, which an app id spells or a signature names, is no sign
/// of who publishes the app: unrelated developers' apps do the same.
#[must_use]
pub fn is_shared(domain: &str) -> bool {
    SHARED.contains(&domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_is_cut_down_to_its_registrable_domain() {
        assert_eq!(registrable("ranchero.com"), Some("ranchero.com"));
        assert_eq!(registrable("updates.cdn.ranchero.com"), Some("ranchero.com"));
        assert_eq!(registrable("www.example.co.uk"), Some("example.co.uk"));
        assert_eq!(registrable("raw.githubusercontent.com"), Some("raw.githubusercontent.com"));
        for no_domain in ["com", "co.uk", "localhost", "10.0.0.1", "printer.lan", ""] {
            assert_eq!(registrable(no_domain), None, "{no_domain}");
        }
    }

    #[test]
    fn a_public_suffix_is_one_the_list_names_and_nothing_longer() {
        for suffix in ["com", "co.uk", "github.io"] {
            assert!(is_public_suffix(suffix), "{suffix}");
        }
        for not_a_suffix in ["example.com", "example.co.uk", "alice.github.io", "localhost", ""] {
            assert!(!is_public_suffix(not_a_suffix), "{not_a_suffix}");
        }
    }
}
