//! The vocabulary rules and proofs share: matcher kinds and token boundaries.

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::record::Grade;

/// An independent kind of witness for an SDK (design report, section 5.1).
///
/// Each kind looks in a different place, so each survives a different
/// obstacle: obfuscation, bundling or static linking. A claim counts how many
/// distinct kinds agreed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatcherKind {
    /// Component and `meta-data` names in an Android binary manifest.
    ManifestComponent,
    /// Names of classes defined in the DEX `class_defs` table.
    AndroidClassPrefix,
    /// Zip entry names inside an APK.
    ApkFile,
    /// Entries of the DEX string data.
    DexString,
    /// `node_modules/<pkg>/package.json` paths in an asar header.
    NpmPackage,
    /// Literals in script text.
    ContentLiteral,
    /// Folder names under `Contents/Frameworks`.
    AppleFramework,
    /// Library names in Mach-O load commands.
    MachoDylib,
    /// Class names in `__TEXT,__objc_classname`.
    MachoObjcClass,
    /// Literals in the non-code sections of a Mach-O file.
    MachoToken,
    /// Tracking domains declared in a `PrivacyInfo.xcprivacy` file.
    PrivacyManifest,
    /// The host of the update feed an app's own property list names. The
    /// collector reports that host as itself; a rule has no tokens of this
    /// kind.
    UpdateFeed,
    /// A usage description in the `Info.plist` of a macOS bundle: the app
    /// asks for a permission, and says why. Like the three kinds after it,
    /// this is a declaration of access (see [`access`](crate::access)): the
    /// keys are the platform's own, and a rule has no tokens of these kinds.
    UsageDescription,
    /// An entitlement in the code signature of a macOS bundle's main
    /// executable.
    Entitlement,
    /// A `uses-permission` element in an Android manifest.
    AndroidPermission,
    /// What a browser extension's manifest asks the browser for: site
    /// patterns and interface names under fixed keys. The collector reports
    /// each as a permission from the fixed list in
    /// [`permission`](crate::permission).
    ExtensionManifest,
    /// The host a response in the app's own HTTP cache came from, or a DNS
    /// alias the cache stored for that host. The cache is the app's own
    /// record of a connection it made, so a hit is graded `contacts`.
    CacheHost,
    /// The names of the query parameters of one request in the app's own
    /// HTTP cache: the shape of a beacon. A rule can match a name and never
    /// a value, and asks for several names of one request with
    /// `min_distinct`.
    CacheParam,
    /// A DNS alias the cache stored for a host under the app's own domain,
    /// or the name the certificate it answered with was issued to, for the
    /// rules that name the delivery network a company's own host is served
    /// through.
    CacheDelivery,
    /// A DNS alias the cache stored for a host under the app's own domain,
    /// which sits under another domain: somebody else answers for the host.
    /// The collector reports the host as itself; a rule has no tokens of
    /// this kind or the next.
    CacheAlias,
    /// The subject of the certificate that answered for a host under the
    /// app's own domain, when it was issued for a name under another domain.
    CacheCertificate,
    /// Something an app set up so that it is started without being opened:
    /// a login item, a launch agent or daemon, a helper tool, or a Native
    /// Messaging manifest that lets browser extensions start one of its
    /// programs. Like the declarations of access before it, the keys are a
    /// fixed list (see [`access`](crate::access)) and a rule has no tokens
    /// of this kind.
    InstalledItem,
}

impl MatcherKind {
    /// Every kind, in declaration order.
    pub const ALL: [Self; 22] = [
        Self::ManifestComponent,
        Self::AndroidClassPrefix,
        Self::ApkFile,
        Self::DexString,
        Self::NpmPackage,
        Self::ContentLiteral,
        Self::AppleFramework,
        Self::MachoDylib,
        Self::MachoObjcClass,
        Self::MachoToken,
        Self::PrivacyManifest,
        Self::UpdateFeed,
        Self::UsageDescription,
        Self::Entitlement,
        Self::AndroidPermission,
        Self::ExtensionManifest,
        Self::CacheHost,
        Self::CacheParam,
        Self::CacheDelivery,
        Self::CacheAlias,
        Self::CacheCertificate,
        Self::InstalledItem,
    ];

    /// The name used in rule files and records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ManifestComponent => "manifest_component",
            Self::AndroidClassPrefix => "android_class_prefix",
            Self::ApkFile => "apk_file",
            Self::DexString => "dex_string",
            Self::NpmPackage => "npm_package",
            Self::ContentLiteral => "content_literal",
            Self::AppleFramework => "apple_framework",
            Self::MachoDylib => "macho_dylib",
            Self::MachoObjcClass => "macho_objc_class",
            Self::MachoToken => "macho_token",
            Self::PrivacyManifest => "privacy_manifest",
            Self::UpdateFeed => "update_feed",
            Self::UsageDescription => "usage_description",
            Self::Entitlement => "entitlement",
            Self::AndroidPermission => "android_permission",
            Self::ExtensionManifest => "extension_manifest",
            Self::CacheHost => "cache_host",
            Self::CacheParam => "cache_param",
            Self::CacheDelivery => "cache_delivery",
            Self::CacheAlias => "cache_alias",
            Self::CacheCertificate => "cache_certificate",
            Self::InstalledItem => "installed_item",
        }
    }

    /// Whether this kind reads the HTTP cache an app keeps in its own data
    /// folder, outside the artifact. Such a hit shows a connection the app
    /// made on this device.
    #[must_use]
    pub const fn is_cache(self) -> bool {
        matches!(
            self,
            Self::CacheHost
                | Self::CacheParam
                | Self::CacheDelivery
                | Self::CacheAlias
                | Self::CacheCertificate
        )
    }

    /// Whether this kind searches free-form bytes rather than a parsed table.
    ///
    /// Content matchers are the ones that can hit by coincidence, so the pack
    /// compiler holds their tokens to stricter rules.
    #[must_use]
    pub const fn is_content(self) -> bool {
        matches!(self, Self::DexString | Self::ContentLiteral | Self::MachoToken)
    }

    /// The boundaries a token of this kind may use. The first is the default
    /// for kinds whose tokens may be written as bare strings. A kind with
    /// none takes no tokens: it is a kind of proof only.
    #[must_use]
    pub const fn boundaries(self) -> &'static [Boundary] {
        match self {
            Self::AndroidClassPrefix => &[Boundary::Prefix],
            Self::ApkFile | Self::NpmPackage | Self::AppleFramework | Self::MachoDylib => {
                &[Boundary::Exact]
            }
            Self::ManifestComponent | Self::MachoObjcClass => &[Boundary::Exact, Boundary::Prefix],
            Self::PrivacyManifest => &[Boundary::Exact, Boundary::Host],
            Self::CacheHost | Self::CacheDelivery => &[Boundary::Host],
            Self::CacheParam => &[Boundary::Exact],
            Self::UpdateFeed
            | Self::UsageDescription
            | Self::Entitlement
            | Self::AndroidPermission
            | Self::ExtensionManifest
            | Self::CacheAlias
            | Self::CacheCertificate
            | Self::InstalledItem => &[],
            Self::DexString => &[Boundary::Host, Boundary::Word, Boundary::Exact, Boundary::None],
            Self::ContentLiteral | Self::MachoToken => {
                &[Boundary::Host, Boundary::Word, Boundary::None]
            }
        }
    }

    /// The boundary a bare-string token gets, or `None` for content matchers,
    /// whose tokens must state their boundary, and for a kind that takes no
    /// tokens.
    #[must_use]
    pub const fn default_boundary(self) -> Option<Boundary> {
        if self.is_content() {
            return None;
        }
        match self.boundaries() {
            [first, ..] => Some(*first),
            [] => None,
        }
    }

    /// Whether this kind is a declaration of access: the app asks for a
    /// permission. Such a hit supports an access edge, every other kind a
    /// channel edge.
    #[must_use]
    pub const fn is_access(self) -> bool {
        matches!(
            self,
            Self::UsageDescription
                | Self::Entitlement
                | Self::AndroidPermission
                | Self::ExtensionManifest
                | Self::InstalledItem
        )
    }

    /// The grade a hit of this kind supports. A privacy manifest and an
    /// update feed are the app's own declarations of a channel. A
    /// declaration of access shows that the app or extension asks for a
    /// permission, which a report words as "may access". An entry of the
    /// app's own HTTP cache shows a connection it made. Everything else
    /// shows that code is shipped.
    #[must_use]
    pub const fn grade(self) -> Grade {
        match self {
            Self::PrivacyManifest | Self::UpdateFeed => Grade::Declares,
            Self::UsageDescription
            | Self::Entitlement
            | Self::AndroidPermission
            | Self::ExtensionManifest
            | Self::InstalledItem => Grade::Requested,
            Self::CacheHost
            | Self::CacheParam
            | Self::CacheDelivery
            | Self::CacheAlias
            | Self::CacheCertificate => Grade::Contacts,
            _ => Grade::Contains,
        }
    }
}

impl fmt::Display for MatcherKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a token must sit in its surroundings to count as a hit.
///
/// This fixed list is all the pattern language there is. A rule is a literal
/// plus one of these, which is data rather than a regular expression, so a
/// rule pack cannot run code or stall the scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Boundary {
    /// The literal may occur anywhere.
    None,
    /// The value must start with the literal.
    Prefix,
    /// The value must equal the literal.
    Exact,
    /// The byte before and the byte after must not be an ASCII letter, digit
    /// or underscore. So `sentry.javascript.` hits in `"sentry.javascript."`
    /// and in the template `sentry.javascript.${name}`, and not inside a
    /// longer identifier.
    Word,
    /// The literal must sit on hostname boundaries: the byte before is not a
    /// hostname character unless it is a dot, and the byte after does not
    /// continue the hostname.
    Host,
}

impl Boundary {
    /// The name used in rule files.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Prefix => "prefix",
            Self::Exact => "exact",
            Self::Word => "word",
            Self::Host => "host",
        }
    }
}

impl fmt::Display for Boundary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn names_match_the_serialized_form() {
        for kind in MatcherKind::ALL {
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(json, alloc::format!("\"{kind}\""));
            assert_eq!(serde_json::from_str::<MatcherKind>(&json).unwrap(), kind);
        }
        for boundary in
            [Boundary::None, Boundary::Prefix, Boundary::Exact, Boundary::Word, Boundary::Host]
        {
            assert_eq!(serde_json::to_string(&boundary).unwrap(), alloc::format!("\"{boundary}\""));
        }
    }

    #[test]
    fn content_matchers_have_no_default_boundary() {
        for kind in MatcherKind::ALL {
            if kind.boundaries().is_empty() {
                assert_eq!(kind.default_boundary(), None, "{kind}");
                continue;
            }
            match kind.default_boundary() {
                Some(boundary) => {
                    assert!(!kind.is_content(), "{kind}");
                    assert_eq!(kind.boundaries().first(), Some(&boundary));
                }
                None => assert!(kind.is_content(), "{kind}"),
            }
        }
        assert_eq!(MatcherKind::ContentLiteral.to_string(), "content_literal");
    }

    /// The update feed is reported as its host and mapped to nothing by a
    /// rule, so the kind offers a token no boundary at all. A declaration of
    /// access is read by the platform's own key, which no rule holds either.
    /// A host that somebody else answers for is reported as itself too.
    #[test]
    fn the_app_s_own_declarations_that_no_rule_names_take_no_tokens() {
        let declarations = [
            MatcherKind::UpdateFeed,
            MatcherKind::UsageDescription,
            MatcherKind::Entitlement,
            MatcherKind::AndroidPermission,
            MatcherKind::ExtensionManifest,
            MatcherKind::CacheAlias,
            MatcherKind::CacheCertificate,
            MatcherKind::InstalledItem,
        ];
        for kind in MatcherKind::ALL {
            let takes_none = declarations.contains(&kind);
            assert_eq!(kind.boundaries().is_empty(), takes_none, "{kind}");
            if takes_none {
                assert_eq!(kind.default_boundary(), None, "{kind}");
            }
        }
    }

    #[test]
    fn only_the_app_s_own_declarations_declare() {
        for kind in MatcherKind::ALL {
            let declaration =
                matches!(kind, MatcherKind::PrivacyManifest | MatcherKind::UpdateFeed);
            let expected = if declaration {
                Grade::Declares
            } else if kind.is_access() {
                Grade::Requested
            } else if kind.is_cache() {
                Grade::Contacts
            } else {
                Grade::Contains
            };
            assert_eq!(kind.grade(), expected, "{kind}");
            // A declared value is a whole value: it is matched, not searched.
            // So is a name read from a cache entry.
            let whole = declaration || kind.is_access() || kind.is_cache();
            assert!(!(whole && kind.is_content()), "{kind}");
        }
    }

    /// A kind of witness supports edges of one type: a declaration of access
    /// an access edge, and nothing else does.
    #[test]
    fn the_grade_of_a_kind_is_on_the_ladder_of_its_edge_type() {
        use crate::record::EdgeType;
        for kind in MatcherKind::ALL {
            let ladder = if kind.is_access() { EdgeType::Access } else { EdgeType::Channel };
            assert_eq!(kind.grade().ladder(), ladder, "{kind}");
            let rule = match kind {
                MatcherKind::ExtensionManifest => Some(crate::permission::RULE),
                _ => crate::access::rule_of(kind),
            };
            assert_eq!(rule.is_some(), kind.is_access(), "{kind}");
        }
    }
}
