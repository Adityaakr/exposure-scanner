//! What a person can do about what the report found.
//!
//! The report changes nothing on the device (project spec, "Fixes"): it
//! tells a person what they can do, where, and what it will and will not
//! achieve. That advice comes in two shapes, written from the same pieces
//! so the two always agree:
//!
//! * **under each finding**, the steps for that finding;
//! * **a checklist** near the top of the page, one entry per thing to do,
//!   with what exposes the most first.
//!
//! What holds for every app of a platform is fixed here, next to the fixed
//! lists of permissions it is about: where macOS and Android let a person
//! turn a permission off, and how a browser lets a person narrow or remove
//! an extension. What holds for one app or one SDK, such as an app's own
//! setting for usage data or the hosts an SDK sends to, is data the rule
//! pack carries ([`xs_model::fix`]).
//!
//! The advice keeps to the report's wording rule. It says what a setting is
//! documented to do, never that it stops a given SDK, which no scan of files
//! can show; it says an app "may" use a permission it asks for; and where
//! nothing can be done, or nothing is known, it says so.

pub(crate) mod text;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Reverse;

use xs_model::Claim;
use xs_model::MatcherKind;
use xs_model::access;
use xs_model::claim::{
    CATEGORY_CLOAKED_HOST, CATEGORY_CONTENT_DELIVERY, CATEGORY_DEVICE_INSPECTION,
    CATEGORY_FRAUD_DETECTION, Confidence, Party,
};
use xs_model::fix::{AppFix, NoSetting, Setting};
use xs_model::matcher::Boundary;
use xs_model::pack::Pack;
use xs_model::permission::{self, Permission};
use xs_model::record::{
    Browser, EdgeRecord, EdgeType, Grade, ObjectKind, Platform, Record, SubjectKind, declared,
};

use super::view::{App, Finding, Found, View};
use super::words::{list_words, plural};
use crate::markup::{Markup, Value};

/// How much an entry of the checklist exposes, which is the order the
/// checklist lists them in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Priority {
    /// Code of a company in a category the headline counts, such as
    /// analytics or advertising, or an answer from its servers in the app's
    /// cache, in an app it does not publish; and a browser extension that
    /// may read the pages a person visits or what they do in the browser.
    High,
    /// What an app may reach of the person and their surroundings: the
    /// camera, the microphone, the screen, location and personal data. A
    /// domain an app itself declares it tracks through. And a fraud or
    /// bot-detection service of another company, or another company that
    /// answers under a name of the app's own publisher.
    Medium,
    /// The rest that a person can act on: other services of a company in an
    /// app, such as crash reporting, and access to files, nearby devices or
    /// other apps.
    Low,
}

impl Priority {
    const fn name(self) -> &'static str {
        match self {
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
        }
    }

    const fn class(self) -> &'static str {
        match self {
            Self::High => "prio p-high",
            Self::Medium => "prio p-medium",
            Self::Low => "prio p-low",
        }
    }
}

/// Where a person turns a permission off, or why there is nowhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Place {
    /// A pane under System Settings > Privacy & Security on macOS, by the
    /// name macOS gives it.
    Privacy(&'static str),
    /// Another place in the settings, written from the top.
    Path(&'static str),
    /// The app's own page of permissions on Android.
    AppPermissions,
    /// Nowhere: why not, as a sentence.
    Nowhere(&'static str),
    /// A place that takes more than the name of a switch to say: what to
    /// do there, as sentences.
    Steps(&'static str),
}

/// Where macOS lists what is started without the app being opened.
const BACKGROUND_ITEMS: &str = "Open System Settings > General > Login Items & Extensions. \
Remove the app from the items opened at login, and turn off its entry in the list of items \
allowed in the background, which may carry the name of its developer. macOS then no longer \
starts the program on its own; the app may ask again when it is next opened.";

/// What is said of a permission no place is known for.
const NO_PLACE_KNOWN: &str = "No place in the settings is known to this report where this can \
be turned off for one app.";

/// What is said of a permission the app holds by its signature alone.
const SIGNED_GRANT: &str = "The app's signature grants this. macOS has no switch for it: only \
removing the app takes it back.";

/// Where macOS lets a person turn off a permission an app asks for. The
/// names are those of System Settings on macOS 15 and later.
pub(crate) const fn macos_place(permission: &str) -> Place {
    match permission.as_bytes() {
        b"camera" => Place::Privacy("Camera"),
        b"microphone" => Place::Privacy("Microphone"),
        b"screen" | b"system-audio" => Place::Privacy("Screen & System Audio Recording"),
        b"speech-recognition" => Place::Privacy("Speech Recognition"),
        b"location" | b"location-background" => Place::Privacy("Location Services"),
        b"contacts" => Place::Privacy("Contacts"),
        b"calendars" | b"calendars-add" => Place::Privacy("Calendars"),
        b"reminders" => Place::Privacy("Reminders"),
        b"photos" | b"photos-add" => Place::Privacy("Photos"),
        b"media-library" => Place::Privacy("Media & Apple Music"),
        b"homekit" => Place::Privacy("Home"),
        b"bluetooth" => Place::Privacy("Bluetooth"),
        b"local-network" => Place::Privacy("Local Network"),
        b"automation" => Place::Privacy("Automation"),
        b"all-files" => Place::Privacy("Full Disk Access"),
        b"desktop-folder" | b"documents-folder" | b"downloads-folder" | b"network-volumes"
        | b"removable-volumes" => Place::Privacy("Files & Folders"),
        b"network-server" => Place::Path("System Settings > Network > Firewall > Options"),
        b"network-client" => Place::Nowhere(
            "macOS has no switch for an app's outgoing connections. An outbound firewall, such \
             as LuLu or Little Snitch, can block them.",
        ),
        b"user-selected-files" => Place::Nowhere(
            "The app can open only the files you choose in an Open or Save window. There is \
             nothing to turn off.",
        ),
        b"sandbox-exception-files" | b"movies-folder" | b"music-folder" | b"pictures-folder" => {
            Place::Nowhere(SIGNED_GRANT)
        }
        b"biometrics" => Place::Nowhere(
            "The app can ask Touch ID to confirm that it is you, and learns only whether it was. \
             It never receives a fingerprint, and there is no switch per app.",
        ),
        b"usb" => Place::Nowhere("macOS has no switch per app for USB devices."),
        b"login-item" | b"launch-agent" | b"launch-daemon" | b"privileged-helper" => {
            Place::Steps(BACKGROUND_ITEMS)
        }
        b"browser-bridge" => Place::Steps(
            "Nothing passes through this unless the extension the file names is installed in \
             that browser: the evidence says whether it is. To close it, remove that extension \
             from the browser. The file itself is in the browser's NativeMessagingHosts folder \
             and can be deleted; the app may write it again when it next runs.",
        ),
        _ => Place::Nowhere(NO_PLACE_KNOWN),
    }
}

/// Where Android lets a person turn off a permission an app asks for.
/// Phone makers rename menus, so the words are those of Android itself.
pub(crate) const fn android_place(permission: &str) -> Place {
    match permission.as_bytes() {
        b"all-files" => Place::Path("Settings > Apps > Special app access > All files access"),
        b"app-usage" => Place::Path("Settings > Apps > Special app access > Usage access"),
        b"network-client" => Place::Nowhere(
            "Android grants internet access when the app is installed, and has no switch for \
             it. A firewall app can block it.",
        ),
        b"installed-apps" | b"nfc" | b"advertising-id" => Place::Nowhere(
            "Android grants this when the app is installed, and has no switch for it per app.",
        ),
        b"biometrics" => Place::Nowhere(
            "The app can ask the fingerprint or face reader to confirm that it is you, and \
             learns only whether it was. It never receives a fingerprint.",
        ),
        b"screen" => Place::Nowhere(
            "Android asks you each time the app starts to record or share the screen.",
        ),
        _ => Place::AppPermissions,
    }
}

/// Where a permission of an app on `platform` is turned off.
const fn place(platform: Platform, permission: &str) -> Place {
    match platform {
        Platform::Android => android_place(permission),
        _ => macos_place(permission),
    }
}

/// What a person should know about a pane besides its name.
const fn pane_note(pane: &str) -> &'static str {
    match pane.as_bytes() {
        b"Files & Folders" => {
            "An app that is not in the list was not allowed through this pane: an app in the \
             App Sandbox may hold a folder by its signature, which has no switch."
        }
        b"Automation" => {
            "Each app is listed with the apps it may control; turn off any pair you do not use."
        }
        b"Location Services" => "Location Services also has a switch for all apps at once.",
        _ => "An app that is not in the list has not been allowed yet: macOS asks before it is.",
    }
}

/// The permissions of a browser extension that give it a wide view of
/// what a person does in the browser.
const fn is_wide(permission: Permission) -> bool {
    matches!(
        permission,
        Permission::AllSites
            | Permission::BroadSites
            | Permission::History
            | Permission::Cookies
            | Permission::WebRequest
            | Permission::WebNavigation
            | Permission::ClipboardRead
            | Permission::Debugger
            | Permission::Proxy
            | Permission::NativeMessaging
    )
}

/// The page of a browser that lists its extensions, as its address bar
/// takes it.
const fn extensions_page(browser: Option<Browser>, platform: Platform) -> &'static str {
    match (browser, platform) {
        (Some(Browser::Brave), _) => "brave://extensions",
        (Some(Browser::Edge), _) => "edge://extensions",
        (Some(Browser::Vivaldi), _) => "vivaldi://extensions",
        (Some(Browser::Firefox), _) | (None, Platform::Firefox) => "about:addons",
        _ => "chrome://extensions",
    }
}

/// The access category a permission of an app counts under, and what that
/// makes its priority.
fn access_priority(permission: &str) -> Priority {
    match access::permission(permission).map(|permission| permission.category) {
        Some("capture" | "location" | "personal_data" | "communications" | "tracking") => {
            Priority::Medium
        }
        _ => Priority::Low,
    }
}

/// What the app's publisher documents about turning off a service of one
/// category, for one app.
pub(crate) enum InApp<'a> {
    /// Settings that cover the category, in the order the publisher's steps
    /// are listed.
    Settings(&'a AppFix, Vec<&'a Setting>),
    /// The publisher documents that no setting covers it.
    None(&'a NoSetting),
    /// The rule pack holds nothing about it.
    Unknown,
}

pub(crate) fn in_app<'a>(pack: &'a Pack, app: &App<'_>, category: &str) -> InApp<'a> {
    let Some(fix) = pack.app_fix(app.subject.platform, &app.subject.id) else {
        return InApp::Unknown;
    };
    let covers = |list: &[String]| list.iter().any(|covered| covered == category);
    let settings: Vec<&Setting> =
        fix.settings.iter().filter(|setting| covers(&setting.covers)).collect();
    if !settings.is_empty() {
        return InApp::Settings(fix, settings);
    }
    match fix.no_setting.iter().find(|none| covers(&none.covers)) {
        Some(none) => InApp::None(none),
        None => InApp::Unknown,
    }
}

/// The hosts a firewall would block to cut off what a finding is about,
/// when blocking is advice the report gives: for a third-party SDK in a
/// category the headline counts, the hosts its rule names and those the
/// rule pack adds; for a domain an app's privacy manifest declares for
/// tracking, that domain, even when no company is named for it, since the
/// app itself says it tracks through it. `None` when blocking is not advice
/// for it at all: a crash reporter or an update feed is not blocked on the
/// report's word, and nor is anything of the app's own publisher (project
/// spec, "Fixes").
///
/// A fraud or bot-detection service of another company is blocked like an
/// SDK of a counted category, with its own warning of what that can cost.
/// A domain that answers under a host of the app's own is blocked by that
/// host, which is the name the app asks for: the hosts are those its
/// evidence names.
///
/// `counted` is whether the claim's category is one the headline counts.
pub(crate) fn block_hosts<'a>(
    pack: &'a Pack,
    view: &View<'a>,
    claim: &'a Claim,
    counted: bool,
) -> Option<Vec<&'a str>> {
    if claim.edge != EdgeType::Channel || claim.party == Party::First {
        return None;
    }
    match claim.object.kind {
        ObjectKind::Host if is_cloaked_host(&claim.category) => {
            let tracked = declares_tracking(view, claim);
            // The app's own hosts are named only when a company is: a
            // domain nobody lists may be the publisher's own hosting. A
            // domain the app declares it tracks through is named either
            // way, as it is without a host it answers for.
            if claim.company.is_none() && !tracked {
                return None;
            }
            let mut hosts =
                if claim.company.is_some() { own_hosts(view, claim) } else { Vec::new() };
            if tracked {
                hosts.push(claim.object.id.as_str());
            }
            hosts.sort_unstable();
            hosts.dedup();
            Some(hosts)
        }
        ObjectKind::Sdk
            if (counted || is_fraud_detection(&claim.category)) && claim.party == Party::Third =>
        {
            let mut hosts: Vec<&str> = Vec::new();
            if let Some(rule) = pack.rule(&claim.object.id) {
                hosts.extend(
                    rule.matchers
                        .values()
                        .flatten()
                        .filter(|token| token.at == Boundary::Host)
                        .map(|token| token.lit.as_str()),
                );
            }
            if let Some(fix) = pack.sdk_fix(&claim.object.id) {
                hosts.extend(fix.block.iter().map(String::as_str));
            }
            hosts.sort_unstable();
            hosts.dedup();
            Some(hosts)
        }
        ObjectKind::Host if declares_tracking(view, claim) => {
            Some(alloc::vec![claim.object.id.as_str()])
        }
        _ => None,
    }
}

fn is_tracking_domain(category: &str) -> bool {
    declared::category(declared::TRACKING_DOMAIN) == Some(category)
}

fn is_fraud_detection(category: &str) -> bool {
    category == CATEGORY_FRAUD_DETECTION
}

fn is_content_delivery(category: &str) -> bool {
    category == CATEGORY_CONTENT_DELIVERY
}

fn is_cloaked_host(category: &str) -> bool {
    category == CATEGORY_CLOAKED_HOST
}

fn is_device_inspection(category: &str) -> bool {
    category == CATEGORY_DEVICE_INSPECTION
}

/// The edges `claim` rests on.
fn evidence_edges<'a>(view: &View<'a>, claim: &'a Claim) -> Vec<&'a EdgeRecord> {
    let Some(app) = view.app_of(&claim.subject) else { return Vec::new() };
    claim
        .evidence
        .iter()
        .filter_map(|id| {
            let at = app.records.binary_search_by(|(other, _)| (*other).cmp(id)).ok()?;
            match app.records.get(at)? {
                (_, Record::Edge(edge)) => Some(edge),
                _ => None,
            }
        })
        .collect()
}

/// The hosts of the app's own that the evidence of `claim` names: those
/// another domain was seen to answer for. Only a record of an alias or of
/// a certificate names one; a claim about a domain may also rest on the
/// app's declaration of that domain, whose record names a key.
fn own_hosts<'a>(view: &View<'a>, claim: &'a Claim) -> Vec<&'a str> {
    evidence_edges(view, claim)
        .into_iter()
        .filter(|edge| {
            matches!(edge.proof.matcher, MatcherKind::CacheAlias | MatcherKind::CacheCertificate)
        })
        .map(|edge| edge.proof.token.as_str())
        .collect()
}

/// Whether the app declares the host `claim` is about as a domain it
/// tracks through, whatever category the claim has: a domain that is also
/// seen to answer for a host of the app's own is one claim, in that other
/// category.
fn declares_tracking(view: &View<'_>, claim: &Claim) -> bool {
    is_tracking_domain(&claim.category)
        || evidence_edges(view, claim).iter().any(|edge| edge.rule == declared::TRACKING_DOMAIN)
}

/// What a finding in one of the categories this build knows by name is, for
/// a reader who has not met one: what it is and what it can see. The
/// wording keeps to what the evidence can show: `named` is whether the
/// finding names a company, without which a domain that answers for a host
/// of the app's own is not shown to be another party's.
pub(crate) fn about_category(category: &str, named: bool) -> Option<&'static str> {
    if is_fraud_detection(category) {
        Some(
            "A service that an app calls to judge whether a device or a person looks like a \
             fraud risk or a bot. Such a service works by collecting what tells one device \
             from another, such as screen size, time zone, fonts, hardware and browser \
             details, and it can link what it collects across the apps and sites that use \
             it. Where requests to it were found in the app's cache and the rule explains \
             their fields, the finding says which kinds of data they carried. What else it \
             collected is not in the report.",
        )
    } else if is_cloaked_host(category) && !named {
        Some(
            "The app asks for a host under its own publisher's domain, and the answer carries \
             a name under this other domain: a DNS alias, or the name on the certificate. Who \
             runs that domain is not known to this report. It may be another company, and it \
             may be the publisher's own: publishers also serve their hosts under second \
             domains of theirs and through hosting services.",
        )
    } else if is_cloaked_host(category) {
        Some(
            "The app asks for a host under its own publisher's domain, and a server of this \
             other domain answers. To a firewall, a block list or anyone looking at the \
             names the app connects to, the connection looks like one to the publisher \
             itself. Publishers also serve their own sites this way, so the finding says who \
             answers, not why.",
        )
    } else if is_content_delivery(category) {
        Some(
            "A delivery network or hosting platform that answers for a host of the app's own. \
             It sees the addresses of the devices that connect. The network is known; whose \
             server is behind it is not. Mostly it is the publisher's own. It can also be \
             another company's, such as a tracking service that was given a name under the \
             publisher's domain.",
        )
    } else if is_device_inspection(category) {
        Some(
            "Code that can read something that identifies or describes this device. Its \
             presence shows what the app is able to do. It does not show that the code runs, \
             what it is used for, or that anything it reads leaves the device: many apps \
             ship such code for ordinary reasons.",
        )
    } else {
        None
    }
}

/// What blocking hosts may cost and cannot reach, after the list of hosts.
const BLOCK_COST: &str = ". Blocking can stop features that rely on the service, and does not \
                          reach what the app sends through its own servers.";

/// The same for a service that checks devices for fraud.
const BLOCK_COST_FRAUD: &str = ". Blocking can stop you from signing in or paying: a service \
                                that checks devices for fraud may refuse one it cannot check. \
                                It does not reach what the app sends through its own servers.";

/// The same for a host of the app's own that another domain answers for.
const BLOCK_COST_CLOAKED: &str = ". This is the name the app itself asks for: a block list \
                                  that names only the other domain does not match it, unless \
                                  the blocker follows DNS aliases. Blocking can stop features \
                                  that rely on the service, such as signing in.";

/// What blocking costs for `claim`. Only a claim that names a company is
/// blocked by hosts of the app's own.
fn block_cost(claim: &Claim) -> &'static str {
    if is_fraud_detection(&claim.category) {
        BLOCK_COST_FRAUD
    } else if is_cloaked_host(&claim.category) && claim.company.is_some() {
        BLOCK_COST_CLOAKED
    } else {
        BLOCK_COST
    }
}

/// What blocking a declared tracking domain may cost when who runs it is
/// not established.
const UNKNOWN_HOST: &str = " This domain may be a server of the app's own publisher: blocking it \
                            can break features of the app.";

fn is_update_feed(category: &str) -> bool {
    declared::category(declared::UPDATE_FEED) == Some(category)
}

/// The firewall a person on `platform` could use, in a phrase after "with".
const fn firewall(platform: Platform) -> &'static str {
    match platform {
        Platform::Android => "a firewall app that works without root, such as NetGuard",
        _ => "an outbound firewall such as LuLu (free) or Little Snitch",
    }
}

/// Writes the steps for one finding, as the items of a list.
pub(crate) fn finding_steps(
    page: &mut Markup,
    pack: &Pack,
    view: &View<'_>,
    finding: &Finding<'_>,
) {
    let claim = finding.claim;
    let Some(app) = view.app_of(&claim.subject) else { return };
    match (claim.edge, claim.object.kind) {
        (EdgeType::Access, ObjectKind::Permission)
            if app.subject.kind == SubjectKind::Extension =>
        {
            extension_steps(page, app, &[finding]);
        }
        (EdgeType::Access, _) | (_, ObjectKind::Permission) => access_step(page, app, finding),
        (EdgeType::Channel, _) => channel_steps(page, pack, view, app, finding),
    }
}

/// The steps for a channel, what a person can do first: the app's own
/// setting, a block list, then what its publisher says cannot be done or
/// that nothing is on record, another app, removing the app.
fn channel_steps(
    page: &mut Markup,
    pack: &Pack,
    view: &View<'_>,
    app: &App<'_>,
    finding: &Finding<'_>,
) {
    let claim = finding.claim;
    if is_update_feed(&claim.category) {
        step(page, |page| {
            page.raw(
                "Nothing to do: this is where the app fetches its own updates. Blocking it would \
                 stop updates, which often fix security problems.",
            );
        });
        return;
    }
    if is_content_delivery(&claim.category) {
        step(page, |page| {
            page.raw(
                "Nothing to do on this report's word: it does not show whose server is behind \
                 the network. Most hosts served this way are the publisher's own, and \
                 blocking the network would cut the app off from them.",
            );
        });
        return;
    }
    if is_device_inspection(&claim.category) {
        step(page, |page| {
            page.raw(
                "Code inside an app has no switch. What the app can reach with it is limited \
                 by what the operating system allows the app: see what this app may access, \
                 under \"What the apps may access\", and turn off what it does not need.",
            );
        });
        step(page, |page| {
            page.raw(
                "To learn what the code is used for, ask the app's publisher, or read its \
                 privacy policy: a scan of files cannot say.",
            );
        });
        return;
    }
    let Some(company) = finding.company else {
        let tracked = declares_tracking(view, claim);
        if is_cloaked_host(&claim.category) && !tracked {
            step(page, |page| {
                page.raw(
                    "Nothing to do on this report's word: who runs this domain is not known \
                     to it. It may be the publisher's own, or a hosting, help-desk or \
                     mailing service the publisher uses.",
                );
            });
            return;
        }
        if claim.object.kind == ObjectKind::Sdk {
            step(page, |page| {
                page.raw(
                    "Nothing to do: a component is a library with no service of its own behind it.",
                );
            });
            return;
        }
        if !tracked {
            step(page, |page| {
                page.raw("Nothing to do on this report's word: no company is named for this host.");
            });
            return;
        }
        block_step(page, pack, view, app, finding);
        uninstall_step(page, app);
        return;
    };
    if claim.party == Party::First {
        step(page, |page| {
            page.text(&company.name);
            page.raw(" publishes this app, so this is a service of the app's own publisher.");
        });
        if let InApp::Settings(fix, settings) = in_app(pack, app, &claim.category) {
            setting_steps(page, fix, &settings, finding.category.name);
        }
        return;
    }
    let own = in_app(pack, app, &claim.category);
    if let InApp::Settings(fix, settings) = &own {
        setting_steps(page, fix, settings, finding.category.name);
    }
    block_step(page, pack, view, app, finding);
    match own {
        InApp::Settings(..) => {}
        InApp::None(none) => step(page, |page| page.text(&none.says)),
        InApp::Unknown => step(page, |page| {
            page.raw("No setting of this app that turns it off is on record.");
        }),
    }
    if let Some(fix) = pack.app_fix(app.subject.platform, &app.subject.id) {
        for alternative in &fix.alternatives {
            step(page, |page| {
                page.raw("Or use ");
                page.text(&alternative.name);
                page.raw(" (");
                page.element("code", &[], &alternative.website);
                page.raw("): ");
                page.text(&alternative.about);
                page.raw(".");
            });
        }
    }
    uninstall_step(page, app);
}

/// The app's own settings for a category, each as a step.
fn setting_steps(page: &mut Markup, fix: &AppFix, settings: &[&Setting], category: &str) {
    for setting in settings {
        step(page, |page| {
            page.raw("Turn it off in ");
            page.text(&fix.name);
            page.raw(": ");
            page.text(&setting.steps);
            if !setting.steps.ends_with('.') {
                page.raw(".");
            }
            page.raw(" Its publisher documents this setting for ");
            page.text(&category.to_lowercase());
            page.raw("; a scan of the app's files cannot show that it stops this SDK.");
            if let Some(note) = &setting.note {
                page.raw(" ");
                page.text(note);
            }
        });
    }
}

/// The block list for a finding, when blocking is advice for it.
fn block_step(
    page: &mut Markup,
    pack: &Pack,
    view: &View<'_>,
    app: &App<'_>,
    finding: &Finding<'_>,
) {
    let claim = finding.claim;
    match block_hosts(pack, view, claim, finding.category.headline) {
        Some(hosts) if !hosts.is_empty() => block(
            page,
            &hosts,
            |page| page.text(app.title()),
            firewall(app.subject.platform),
            block_cost(claim),
            claim.party == Party::Unknown,
        ),
        Some(_) => step(page, |page| {
            page.raw("The rule pack names no host for ");
            page.text(&claim.object.name);
            page.raw(", so no block list can be given.");
        }),
        None if claim.party == Party::Unknown && finding.category.headline => step(page, |page| {
            page.raw(
                "No block list is suggested: who publishes this app is not established, and \
                 blocking an app's own servers breaks it.",
            );
        }),
        None => {}
    }
}

/// How many hosts a block step names in its sentence. A longer list is
/// under the step, opened on demand.
const HOSTS_IN_LINE: usize = 4;

/// The step that blocks `hosts` for the apps `apps` writes, with `tool`.
/// `cost` is what blocking may cost, and `unknown` whether who publishes
/// one of the apps is not established.
fn block(
    page: &mut Markup,
    hosts: &[&str],
    apps: impl FnOnce(&mut Markup),
    tool: &'static str,
    cost: &'static str,
    unknown: bool,
) {
    let listed = hosts.len() > HOSTS_IN_LINE;
    let codes = |page: &mut Markup| {
        for (at, host) in hosts.iter().enumerate() {
            if at > 0 {
                page.raw(", ");
            }
            page.element("code", &[], host);
        }
    };
    step(page, |page| {
        page.raw("Block ");
        if hosts.len() == 1 {
            page.raw("this host");
        } else if listed {
            page.raw("these ");
            page.number(hosts.len() as u64);
            page.raw(" hosts");
        } else {
            page.raw("these hosts");
        }
        page.raw(" for ");
        apps(page);
        page.raw(" with ");
        page.raw(tool);
        if !listed {
            page.raw(": ");
            codes(page);
        }
        page.raw(cost);
        if unknown {
            page.raw(UNKNOWN_HOST);
        }
        if listed {
            page.raw("\n<details class=\"hosts\">\n<summary>The ");
            page.number(hosts.len() as u64);
            page.raw(" hosts</summary>\n<p>");
            codes(page);
            page.raw("</p>\n</details>");
        }
    });
}

/// The step that removes an app, or the browser extension it is.
fn uninstall_step(page: &mut Markup, app: &App<'_>) {
    if is_extension(app) {
        removal_step(page, "it", app.browser, app.subject.platform);
        return;
    }
    step(page, |page| {
        page.raw("Or remove ");
        page.text(app.title());
        page.raw(" if you can do without it.");
    });
}

/// Where to turn off one permission of an app.
fn access_step(page: &mut Markup, app: &App<'_>, finding: &Finding<'_>) {
    let id = &finding.claim.object.id;
    step(page, |page| match place(app.subject.platform, id) {
        Place::Privacy(pane) => {
            page.raw("Open ");
            privacy_path(page, pane);
            page.raw(" and turn off ");
            page.text(app.title());
            page.raw(" if it does not need this. ");
            page.raw(pane_note(pane));
        }
        Place::Path(path) => {
            page.raw("Open ");
            page.element("strong", &[], path);
            page.raw(" and turn off ");
            page.text(app.title());
            page.raw(".");
        }
        Place::AppPermissions => {
            page.raw("Open ");
            android_app_path(page, app);
            page.raw(" and set ");
            page.text(&finding.claim.object.name);
            page.raw(" to Don't allow. Phone makers can name these menus differently.");
        }
        Place::Nowhere(why) => page.raw(why),
        Place::Steps(steps) => page.text(steps),
    });
}

fn privacy_path(page: &mut Markup, pane: &str) {
    page.open("strong", &[]);
    page.text("System Settings > Privacy & Security > ");
    page.text(pane);
    page.close();
}

fn android_app_path(page: &mut Markup, app: &App<'_>) {
    page.open("strong", &[]);
    page.text("Settings > Apps > ");
    page.text(app.title());
    page.text(" > Permissions");
    page.close();
}

/// What a person can do about the permissions of one browser extension.
fn extension_steps(page: &mut Markup, app: &App<'_>, findings: &[&Finding<'_>]) {
    let permissions: Vec<Permission> = findings
        .iter()
        .filter_map(|finding| Permission::from_id(&finding.claim.object.id))
        .collect();
    let sites =
        permissions.iter().any(|&p| matches!(p, Permission::AllSites | Permission::BroadSites));
    let others =
        permissions.iter().any(|&p| !matches!(p, Permission::AllSites | Permission::BroadSites));
    let page_name = extensions_page(app.browser, app.subject.platform);
    let firefox = page_name == "about:addons";
    let browser = app.browser.map_or("the browser", Browser::name);
    if sites {
        step(page, |page| {
            page.raw("Limit the sites it can read: open ");
            page.element("code", &[], page_name);
            page.raw(" in ");
            page.raw(browser);
            if firefox {
                page.raw(
                    ", choose the extension, then its Permissions tab, and turn off access to \
                     your data for all websites. Firefox has this switch for extensions built \
                     to the current format; for an older one, removing it is the way.",
                );
            } else {
                page.raw(
                    ", choose Details under the extension, and under Site access choose On click \
                     or On specific sites. It then reads a site only when you allow it.",
                );
            }
        });
    }
    if others {
        step(page, |page| {
            if firefox {
                page.raw(
                    "A permission it asks for as optional can be turned off in the same \
                     Permissions tab. The others stay as long as the extension is installed.",
                );
            } else {
                page.raw(if sites {
                    "The browser has no switch for its other permissions: they stay as long as \
                     the extension is installed."
                } else {
                    "The browser has no switch for these permissions: they stay as long as the \
                     extension is installed."
                });
            }
        });
    }
    removal_step(page, "it", app.browser, app.subject.platform);
}

/// The step that removes `what`, one or more extensions, on the extensions
/// page of the browser they are in.
fn removal_step(page: &mut Markup, what: &str, browser: Option<Browser>, platform: Platform) {
    let page_name = extensions_page(browser, platform);
    step(page, |page| {
        page.raw("Or remove ");
        page.text(what);
        page.raw(": open ");
        page.element("code", &[], page_name);
        page.raw(" in ");
        page.raw(browser.map_or("the browser", Browser::name));
        page.raw(if page_name == "about:addons" {
            ", open the menu of the extension and choose Remove."
        } else {
            " and choose Remove under the extension."
        });
        page.raw(" ");
        page.raw(REMOVE_WARNING);
    });
    if let Some(browser) = browser.filter(|&browser| !names_its_extensions_page(browser)) {
        step(page, |page| {
            page.raw("If ");
            page.raw(browser.name());
            page.raw(" does not open ");
            page.element("code", &[], page_name);
            page.raw(", its own menu lists the extensions it has installed.");
        });
    }
}

/// What follows every step that removes an extension (security review, M6).
/// Removing one deletes the data it keeps in the browser: for a wallet that
/// is the vault, and without the recovery phrase the funds in it are gone.
/// A wallet's or a password manager's access to every site is how it works,
/// so the report cannot tell one from an extension that does not need it.
pub(crate) const REMOVE_WARNING: &str = "Removing an extension deletes what it keeps in this \
    browser. For a wallet or a password manager, make sure you have its recovery phrase or an \
    export first.";

/// Whether the browser's own help names the page [`extensions_page`] gives
/// for it. Arc and Dia are built on Chromium, whose page that is, but their
/// help does not name it.
const fn names_its_extensions_page(browser: Browser) -> bool {
    !matches!(browser, Browser::Arc | Browser::Dia)
}

fn step(page: &mut Markup, body: impl FnOnce(&mut Markup)) {
    page.open("li", &[]);
    body(page);
    page.close();
    page.raw("\n");
}

/// One entry of the checklist.
enum Entry<'v, 'a> {
    /// A service of a company, or a declared tracking domain, with the apps
    /// it is in.
    Channel(&'v Found<'a>),
    /// A browser extension and what it may be allowed.
    Extension(usize, Vec<&'v Finding<'a>>),
    /// A pane of System Settings, with the apps that may ask for what it
    /// controls.
    Pane(&'static str, Vec<(usize, Vec<&'v Finding<'a>>)>),
    /// An Android app and the permissions a person can turn off.
    Android(usize, Vec<&'v Finding<'a>>),
}

impl<'a> Entry<'_, 'a> {
    /// Where an entry of one priority sorts: channels first, then
    /// extensions, then what apps may access.
    const fn rank(&self) -> u8 {
        match self {
            Self::Channel(_) => 0,
            Self::Extension(..) => 1,
            Self::Pane(..) => 2,
            Self::Android(..) => 3,
        }
    }

    fn reach(&self) -> usize {
        match self {
            Self::Channel(found) => found.apps.len(),
            Self::Pane(_, apps) => apps.len(),
            Self::Extension(..) | Self::Android(..) => 1,
        }
    }

    /// The finding the entry is anchored by, `t-` and the digest of its
    /// claim. Every claim is under one entry at most, so no two entries
    /// share an anchor.
    fn anchor(&self) -> Option<&'a Claim> {
        match self {
            Self::Channel(found) => found.apps.values().next().map(|found_in| found_in.claim),
            Self::Extension(_, findings) | Self::Android(_, findings) => {
                findings.first().map(|finding| finding.claim)
            }
            Self::Pane(_, apps) => {
                apps.iter().flat_map(|(_, findings)| findings).next().map(|finding| finding.claim)
            }
        }
    }
}

/// The checklist: every entry with its priority, in the order a reader
/// should act on them.
fn checklist<'v, 'a>(view: &'v View<'a>) -> Vec<(Priority, String, Entry<'v, 'a>)> {
    let mut entries: Vec<(Priority, String, Entry<'v, 'a>)> = Vec::new();
    for found in &view.found {
        let tracked = found.apps.values().any(|app| declares_tracking(view, app.claim));
        if found.edge != EdgeType::Channel || (found.company.is_none() && !tracked) {
            continue;
        }
        let outside = found.apps.values().any(|app| app.claim.party != Party::First);
        // An update feed, or a network that mostly carries the publisher's
        // own servers: there is nothing to act on.
        if !outside || is_update_feed(category_id(found)) || is_content_delivery(category_id(found))
        {
            continue;
        }
        // Text inside a library the app ships is the weakest evidence the
        // scan has (security review, S2): an entry that rests on nothing
        // else, in every app, ranks one step down.
        let only_low = found
            .apps
            .values()
            .filter(|app| app.claim.party != Party::First)
            .all(|app| app.claim.confidence == Confidence::Low);
        // A service that fingerprints devices, and another company behind
        // a name of the app's own publisher, are what a person would want
        // to know of before the rest that is beside the headline.
        let notable = is_fraud_detection(category_id(found)) || is_cloaked_host(category_id(found));
        let priority = if found.category.headline && !only_low {
            Priority::High
        } else if found.category.headline || tracked || (notable && !only_low) {
            Priority::Medium
        } else {
            Priority::Low
        };
        entries.push((priority, found.name.to_lowercase(), Entry::Channel(found)));
    }

    let mut panes: BTreeMap<&'static str, BTreeMap<usize, Vec<&'v Finding<'a>>>> = BTreeMap::new();
    let mut pane_priority: BTreeMap<&'static str, Priority> = BTreeMap::new();
    for group in &view.access {
        let Some(app) = view.apps.get(group.app) else { continue };
        match (app.subject.kind, app.subject.platform) {
            (SubjectKind::Extension, _) => {
                let wide = group.findings.iter().any(|finding| {
                    Permission::from_id(&finding.claim.object.id).is_some_and(is_wide)
                        && !finding.claim.notes.iter().any(|note| note == permission::NOTE_OPTIONAL)
                });
                let priority = if wide { Priority::High } else { Priority::Medium };
                let findings = group.findings.iter().collect();
                entries.push((
                    priority,
                    app.title().to_lowercase(),
                    Entry::Extension(group.app, findings),
                ));
            }
            (_, Platform::Android) => {
                let findings: Vec<&Finding<'a>> = group
                    .findings
                    .iter()
                    .filter(|finding| {
                        !matches!(android_place(&finding.claim.object.id), Place::Nowhere(_))
                    })
                    .collect();
                let Some(priority) =
                    findings.iter().map(|finding| access_priority(&finding.claim.object.id)).min()
                else {
                    continue;
                };
                entries.push((
                    priority,
                    app.title().to_lowercase(),
                    Entry::Android(group.app, findings),
                ));
            }
            _ => {
                for finding in &group.findings {
                    let id = &finding.claim.object.id;
                    let Place::Privacy(pane) = macos_place(id) else { continue };
                    panes.entry(pane).or_default().entry(group.app).or_default().push(finding);
                    // Electron's own wording is no purpose of the app's:
                    // it ranks the entry no higher than the rest it can do.
                    let asked = if view.states_only_electron_s_purpose(finding.claim) {
                        Priority::Low
                    } else {
                        access_priority(id)
                    };
                    let priority = pane_priority.entry(pane).or_insert(Priority::Low);
                    *priority = (*priority).min(asked);
                }
            }
        }
    }
    for (pane, apps) in panes {
        let priority = pane_priority.get(pane).copied().unwrap_or(Priority::Low);
        entries.push((
            priority,
            pane.to_lowercase(),
            Entry::Pane(pane, apps.into_iter().collect()),
        ));
    }
    entries.sort_by(|a, b| {
        (a.0, a.2.rank(), Reverse(a.2.reach()), &a.1).cmp(&(
            b.0,
            b.2.rank(),
            Reverse(b.2.reach()),
            &b.1,
        ))
    });
    entries
}

/// The category id the claims of a thing found were derived under.
fn category_id<'a>(found: &Found<'a>) -> &'a str {
    found.apps.values().next().map_or("", |app| app.claim.category.as_str())
}

/// What the checklist says when it has no entry.
pub(crate) const NOTHING_TO_DO: &str = "<p class=\"none\">Nothing here calls for action: no \
finding is a service of another company than the app's publisher, and no app or extension asks \
for a permission that can be turned off.</p>\n";

/// Writes the checklist section.
pub(crate) fn actions(page: &mut Markup, pack: &Pack, view: &View<'_>) {
    page.raw(
        "<p class=\"intro\">Every step for what was found, with what exposes the most first. \
         Nothing here is done for you: the scanner changes nothing on this device. Each entry \
         links to the findings it is about, which show the evidence.</p>\n",
    );
    let entries = checklist(view);
    if entries.is_empty() {
        page.raw(NOTHING_TO_DO);
        return;
    }
    page.raw(
        "<details class=\"more\">\n<summary>What High, Medium and Low mean</summary>\n\
         <ul class=\"priorities\">\n\
         <li><span class=\"prio p-high\">High</span> Code of a company that does advertising, \
         analytics, attribution, profiling or session replay, or an answer from its servers in \
         the app's cache, in an app that company does not publish; and a browser extension that \
         may read the pages you visit or what you do in the browser.</li>\n\
         <li><span class=\"prio p-medium\">Medium</span> What apps may reach of you and your \
         surroundings: camera, microphone, screen, location and personal data; a domain an \
         app declares for tracking; a fraud or bot-detection service of another company; and \
         another company that answers under a name of an app's own publisher.</li>\n\
         <li><span class=\"prio p-low\">Low</span> Other services of a company in an app, such \
         as crash reporting, and access to files, nearby devices and other apps.</li>\n\
         </ul>\n</details>\n",
    );
    let urgent = entries.iter().take_while(|(priority, ..)| *priority != Priority::Low).count();
    let (first, low) = entries.split_at(urgent);
    entry_list(page, pack, view, first);
    // Lower-priority entries open on demand, unless there is nothing else.
    if !first.is_empty() && !low.is_empty() {
        page.raw("<details class=\"more low\">\n<summary>");
        page.text(&plural(low.len() as u64, "lower-priority entry", "lower-priority entries"));
        page.raw(": ");
        let titles: Vec<&str> = low.iter().map(|(_, _, entry)| entry_title(view, entry)).collect();
        page.text(&list_words(&titles));
        page.raw("</summary>\n");
        entry_list(page, pack, view, low);
        page.raw("</details>\n");
    } else {
        entry_list(page, pack, view, low);
    }
    page.raw(
        "<p class=\"note\">The steps name menus as the publishers and the operating systems \
         name them. A setting can move between versions of an app, and what a setting covers is \
         what its publisher documents: a scan of files cannot show what an app sends once it is \
         turned off. Block lists name only hosts of advertising, analytics, attribution, \
         profiling, session replay and fraud or bot detection, domains an app declares for \
         tracking, and hosts of an app's own that another company answers for: blocking a \
         crash reporter or an app's own servers breaks more than it protects.</p>\n",
    );
}

/// What an entry is about, as its head names it.
fn entry_title<'a>(view: &View<'a>, entry: &Entry<'_, 'a>) -> &'a str {
    match entry {
        Entry::Channel(found) => found.name,
        Entry::Pane(pane, _) => pane,
        Entry::Extension(app, _) | Entry::Android(app, _) => {
            view.apps.get(*app).map_or("", App::title)
        }
    }
}

/// Writes entries of the checklist as one list, each under its anchor.
fn entry_list(
    page: &mut Markup,
    pack: &Pack,
    view: &View<'_>,
    entries: &[(Priority, String, Entry<'_, '_>)],
) {
    if entries.is_empty() {
        return;
    }
    page.raw("<ul class=\"checklist\">\n");
    for (priority, _, entry) in entries {
        match entry.anchor() {
            Some(claim) => page.open(
                "li",
                &[("class", Value::Fixed("todo")), ("id", Value::Anchor("t-", claim.id.digest()))],
            ),
            None => page.open_class("li", "todo"),
        }
        page.raw("\n");
        match entry {
            Entry::Channel(found) => channel_entry(page, pack, view, *priority, found),
            Entry::Extension(app, findings) => {
                extension_entry(page, view, *priority, *app, findings)
            }
            Entry::Pane(pane, apps) => pane_entry(page, view, *priority, pane, apps),
            Entry::Android(app, findings) => android_entry(page, view, *priority, *app, findings),
        }
        page.close();
        page.raw("\n");
    }
    page.raw("</ul>\n");
}

fn entry_head(page: &mut Markup, priority: Priority, title: &str, tag: Option<&str>) {
    page.open_class("p", "todo-head");
    page.classed("span", priority.class(), priority.name());
    page.raw(" ");
    page.element("strong", &[], title);
    if let Some(tag) = tag {
        page.raw(" ");
        page.classed("span", "tag", tag);
    }
    page.close();
    page.raw("\n");
}

/// A link to a finding, named by its app.
fn app_link(page: &mut Markup, app: &App<'_>, claim: &Claim) {
    page.element("a", &[("href", Value::Link("f-", claim.id.digest()))], app.title());
}

/// The apps of a channel entry that are not the company's own, each with
/// the finding that puts it there.
fn outside_apps<'v, 'a>(view: &'v View<'a>, found: &'v Found<'a>) -> Vec<(&'v App<'a>, &'a Claim)> {
    found
        .apps
        .iter()
        .filter(|(_, found_in)| found_in.claim.party != Party::First)
        .filter_map(|(&index, found_in)| Some((view.apps.get(index)?, found_in.claim)))
        .collect()
}

fn is_extension(app: &App<'_>) -> bool {
    app.subject.kind == SubjectKind::Extension
}

/// How many apps and how many extensions `of` are, in words.
pub(crate) fn how_many<'v, 'a: 'v>(of: impl Iterator<Item = &'v App<'a>>) -> String {
    let (extensions, apps): (Vec<_>, Vec<_>) = of.partition(|app| is_extension(app));
    let apps_said = plural(apps.len() as u64, "app", "apps");
    let extensions_said = plural(extensions.len() as u64, "extension", "extensions");
    match (apps.is_empty(), extensions.is_empty()) {
        (_, true) => apps_said,
        (true, false) => extensions_said,
        (false, false) => format!("{apps_said} and {extensions_said}"),
    }
}

/// How many app names [`how_found`] lists before it says how many more.
const NAMED_WEAK: usize = 3;

/// What a channel entry says when no app ships the code and all there is to
/// go by is an answer in the app's cache.
const ONLY_CACHED: &str = "Found only in the app's cache, not as code the app ships: a web page \
                           shown in the app may have asked for it.";

/// How a channel entry was found, where that is weaker than a name read
/// from a table: [`ONLY_CACHED`], or that its code rests on text alone
/// (security review, S2). A name read from a table an app declares is high
/// confidence, and text in its code or in a library it ships is not. The
/// sentence is there for each entry whose finding, in some app, is of
/// medium or low confidence, and names those apps when they are not all of
/// them. `None` when there is neither to say.
pub(crate) fn how_found(view: &View<'_>, found: &Found<'_>) -> Option<String> {
    let apps = outside_apps(view, found);
    if !apps.is_empty() && apps.iter().all(|(_, claim)| claim.rungs == [Grade::Contacts]) {
        return Some(String::from(ONLY_CACHED));
    }
    let weak: Vec<&(&App<'_>, &Claim)> =
        apps.iter().filter(|(_, claim)| claim.confidence < Confidence::High).collect();
    if weak.is_empty() {
        return None;
    }
    let low = weak.iter().filter(|(_, claim)| claim.confidence == Confidence::Low).count();
    let extensions = weak.iter().filter(|(app, _)| is_extension(app)).count();
    let owner = if extensions == 0 {
        "app"
    } else if extensions == weak.len() {
        "extension"
    } else {
        "app or extension"
    };
    let place = if low == 0 {
        format!("in the {owner}'s code")
    } else if low == weak.len() {
        format!("inside a library or a file the {owner} ships")
    } else {
        format!("in the {owner}'s code or in a library it ships")
    };
    let one_kind = weak.iter().all(|(_, claim)| claim.witnesses <= 1);
    let kinds = if one_kind { " (one kind of evidence)" } else { "" };
    let sentence = format!(
        "found as text {place}{kinds}, not as a name read from a table the {owner} declares."
    );
    if weak.len() == apps.len() {
        let mut first = String::from("F");
        first.push_str(sentence.get(1..).unwrap_or_default());
        return Some(first);
    }
    let names: Vec<&str> = weak.iter().map(|(app, _)| app.title()).collect();
    let named = if names.len() <= NAMED_WEAK + 1 {
        list_words(&names)
    } else {
        let shown = names.get(..NAMED_WEAK).unwrap_or(&names).join(", ");
        format!("{shown} and {} more", names.len() - NAMED_WEAK)
    };
    Some(format!("In {named}: {sentence}"))
}

fn channel_entry(
    page: &mut Markup,
    pack: &Pack,
    view: &View<'_>,
    priority: Priority,
    found: &Found<'_>,
) {
    entry_head(page, priority, found.name, Some(found.category.name));
    page.open_class("p", "meta");
    if let Some(company) = found.company {
        page.text(&company.name);
        page.raw(" · ");
    }
    page.text(&how_many(found.apps.keys().filter_map(|&index| view.apps.get(index))));
    page.close();
    page.raw("\n");
    if let Some(how) = how_found(view, found) {
        page.open_class("p", "note");
        page.text(&how);
        page.close();
        page.raw("\n");
    }
    page.raw("<ul class=\"steps\">\n");
    // What can be done comes first: each app's own setting, then the block
    // lists. Then what publishers say cannot be done, and the apps for
    // which nothing is on record.
    let mut silent: Vec<(&App<'_>, &Claim)> = Vec::new();
    let mut none_said: Vec<(&App<'_>, &Claim, &NoSetting)> = Vec::new();
    let mut blockable: Vec<(&App<'_>, &Claim)> = Vec::new();
    for (&index, found_in) in &found.apps {
        let Some(app) = view.apps.get(index) else { continue };
        let claim = found_in.claim;
        if claim.party == Party::First {
            continue;
        }
        match in_app(pack, app, &claim.category) {
            InApp::Settings(fix, settings) => {
                for setting in settings {
                    step(page, |page| {
                        page.raw("In ");
                        app_link(page, app, claim);
                        page.raw(", turn it off: ");
                        page.text(&setting.steps);
                        if !setting.steps.ends_with('.') {
                            page.raw(".");
                        }
                        page.raw(" ");
                        page.text(&fix.name);
                        page.raw(" documents this setting for ");
                        page.text(&found.category.name.to_lowercase());
                        page.raw(".");
                        if let Some(note) = &setting.note {
                            page.raw(" ");
                            page.text(note);
                        }
                    });
                }
            }
            InApp::None(none) => none_said.push((app, claim, none)),
            InApp::Unknown => silent.push((app, claim)),
        }
        if matches!(block_hosts(pack, view, claim, found.category.headline), Some(hosts) if !hosts.is_empty())
        {
            blockable.push((app, claim));
        }
    }
    // One step per firewall and list of hosts: the apps of one platform
    // share the hosts of an SDK, and each app has its own hosts that
    // another domain answers for.
    let hosts_of =
        |claim| block_hosts(pack, view, claim, found.category.headline).unwrap_or_default();
    let mut lists: Vec<(&'static str, Vec<&str>)> = Vec::new();
    for (app, claim) in &blockable {
        let list = (firewall(app.subject.platform), hosts_of(claim));
        if !lists.contains(&list) {
            lists.push(list);
        }
    }
    for (tool, hosts) in lists {
        let group: Vec<_> = blockable
            .iter()
            .filter(|(app, claim)| {
                firewall(app.subject.platform) == tool && hosts_of(claim) == hosts
            })
            .collect();
        let unknown = group.iter().any(|(_, claim)| claim.party == Party::Unknown);
        let apps = |page: &mut Markup| {
            for (at, (app, claim)) in group.iter().enumerate() {
                if at > 0 {
                    page.raw(", ");
                }
                app_link(page, app, claim);
            }
        };
        let cost = group.first().map_or(BLOCK_COST, |(_, claim)| block_cost(claim));
        block(page, &hosts, apps, tool, cost, unknown);
    }
    for (app, claim, none) in none_said {
        step(page, |page| {
            page.raw("In ");
            app_link(page, app, claim);
            page.raw(": ");
            page.text(&none.says);
        });
    }
    if !silent.is_empty() {
        step(page, |page| {
            page.raw("No setting that turns it off is on record for ");
            for (at, (app, claim)) in silent.iter().enumerate() {
                if at > 0 {
                    page.raw(", ");
                }
                app_link(page, app, claim);
            }
            page.raw(".");
        });
    }
    let third = found.apps.values().any(|app| app.claim.party == Party::Third);
    if blockable.is_empty() && third && found.category.headline && found.kind == ObjectKind::Sdk {
        step(page, |page| {
            page.raw("The rule pack names no host for ");
            page.text(found.name);
            page.raw(", so no block list can be given.");
        });
    }
    let (extensions, apps): (Vec<_>, Vec<_>) = outside_apps(view, found)
        .into_iter()
        .map(|(app, _)| app)
        .partition(|app| is_extension(app));
    if !apps.is_empty() {
        step(page, |page| page.raw("Or remove the apps you can do without."));
    }
    let browsers: BTreeSet<(Option<Browser>, Platform)> =
        extensions.iter().map(|app| (app.browser, app.subject.platform)).collect();
    for (browser, platform) in browsers {
        removal_step(page, "the extensions you can do without", browser, platform);
    }
    page.raw("</ul>\n");
}

fn extension_entry(
    page: &mut Markup,
    view: &View<'_>,
    priority: Priority,
    index: usize,
    findings: &[&Finding<'_>],
) {
    let Some(app) = view.apps.get(index) else { return };
    entry_head(page, priority, app.title(), Some("Browser extension"));
    page.open_class("p", "meta");
    if let Some(browser) = app.browser {
        page.raw("In ");
        page.raw(browser.name());
        page.raw(" · ");
    }
    page.raw("It may ");
    let mut said: Vec<&str> = Vec::new();
    for finding in findings {
        if let Some(permission) = Permission::from_id(&finding.claim.object.id) {
            said.push(permission.allows());
        }
    }
    page.text(&list_words(&said));
    page.raw(".");
    page.close();
    page.raw("\n<ul class=\"steps\">\n");
    extension_steps(page, app, findings);
    if let Some(first) = findings.first() {
        step(page, |page| {
            page.element(
                "a",
                &[("href", Value::Link("f-", first.claim.id.digest()))],
                "The findings",
            );
            page.raw(" show the manifest keys it asks in.");
        });
    }
    page.raw("</ul>\n");
}

fn pane_entry(
    page: &mut Markup,
    view: &View<'_>,
    priority: Priority,
    pane: &str,
    apps: &[(usize, Vec<&Finding<'_>>)],
) {
    let names: Vec<&str> = apps
        .iter()
        .flat_map(|(_, findings)| findings.iter())
        .filter_map(|finding| access::permission(&finding.claim.object.id).map(|p| p.name))
        .fold(Vec::new(), |mut names, name| {
            if !names.contains(&name) {
                names.push(name);
            }
            names
        });
    entry_head(page, priority, pane, None);
    page.open_class("p", "meta");
    page.text(&list_words(&names));
    page.raw(" · ");
    page.text(&plural(apps.len() as u64, "app may ask", "apps may ask"));
    page.close();
    page.raw("\n");
    let defaults = electron_s_purpose_only(view, apps);
    if defaults > 0 {
        page.open_class("p", "note");
        if defaults == apps.len() {
            page.raw(if defaults == 1 { "It states" } else { "Each states" });
        } else {
            page.number(defaults as u64);
            page.raw(if defaults == 1 { " of them states" } else { " of them state" });
        }
        page.raw(
            " only Electron's default purpose, such as \"This app needs access to the \
             camera\". Electron writes it into every app built with it unless the app states \
             its own, so it says nothing about what the app does with the permission, and \
             this entry is ranked by the other apps alone.",
        );
        page.close();
        page.raw("\n");
    }
    page.raw("<ul class=\"steps\">\n");
    step(page, |page| {
        page.raw("Open ");
        privacy_path(page, pane);
        page.raw(" and turn off the apps that do not need it: ");
        for (at, (index, findings)) in apps.iter().enumerate() {
            let (Some(app), Some(finding)) = (view.apps.get(*index), findings.first()) else {
                continue;
            };
            if at > 0 {
                page.raw(", ");
            }
            app_link(page, app, finding.claim);
        }
        page.raw(". ");
        page.raw(pane_note(pane));
    });
    page.raw("</ul>\n");
}

/// How many of the apps of a pane entry ask for what it controls in
/// Electron's own words only.
pub(crate) fn electron_s_purpose_only(
    view: &View<'_>,
    apps: &[(usize, Vec<&Finding<'_>>)],
) -> usize {
    apps.iter()
        .filter(|(_, findings)| {
            findings.iter().all(|finding| view.states_only_electron_s_purpose(finding.claim))
        })
        .count()
}

fn android_entry(
    page: &mut Markup,
    view: &View<'_>,
    priority: Priority,
    index: usize,
    findings: &[&Finding<'_>],
) {
    let Some(app) = view.apps.get(index) else { return };
    entry_head(page, priority, app.title(), Some("Android app"));
    page.raw("<ul class=\"steps\">\n");
    let mut on_page: Vec<&Finding<'_>> = Vec::new();
    for finding in findings {
        match android_place(&finding.claim.object.id) {
            Place::AppPermissions => on_page.push(finding),
            Place::Path(path) => step(page, |page| {
                page.raw("Open ");
                page.element("strong", &[], path);
                page.raw(" and turn off ");
                app_link(page, app, finding.claim);
                page.raw(".");
            }),
            Place::Privacy(_) | Place::Nowhere(_) | Place::Steps(_) => {}
        }
    }
    if !on_page.is_empty() {
        step(page, |page| {
            page.raw("Open ");
            android_app_path(page, app);
            page.raw(" and set what it does not need to Don't allow: ");
            for (at, finding) in on_page.iter().enumerate() {
                if at > 0 {
                    page.raw(", ");
                }
                page.element(
                    "a",
                    &[("href", Value::Link("f-", finding.claim.id.digest()))],
                    &finding.claim.object.name,
                );
            }
            page.raw(". Phone makers can name these menus differently.");
        });
    }
    page.raw("</ul>\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every permission an app can ask for has an answer on each platform,
    /// and a pane is only ever named for a permission macOS lists in one.
    #[test]
    fn every_permission_has_a_place() {
        for permission in access::PERMISSIONS {
            for platform in [Platform::Macos, Platform::Android] {
                match place(platform, permission.id) {
                    Place::Privacy(pane) => {
                        assert!(!pane.is_empty() && platform == Platform::Macos)
                    }
                    Place::Path(path) => {
                        assert!(path.starts_with("System Settings") || path.starts_with("Settings"))
                    }
                    Place::AppPermissions => assert_eq!(platform, Platform::Android),
                    Place::Nowhere(why) => assert!(why.ends_with('.')),
                    Place::Steps(steps) => {
                        assert!(steps.ends_with('.') && platform == Platform::Macos)
                    }
                }
            }
        }
    }

    #[test]
    fn the_capture_permissions_are_reviewed_before_files() {
        assert!(access_priority("camera") < access_priority("downloads-folder"));
        assert_eq!(access_priority("location"), Priority::Medium);
        assert_eq!(access_priority("bluetooth"), Priority::Low);
        assert_eq!(access_priority("no-such-permission"), Priority::Low);
    }

    #[test]
    fn each_browser_has_its_extensions_page() {
        assert_eq!(extensions_page(Some(Browser::Brave), Platform::Chromium), "brave://extensions");
        assert_eq!(extensions_page(Some(Browser::Firefox), Platform::Firefox), "about:addons");
        assert_eq!(extensions_page(None, Platform::Firefox), "about:addons");
        assert_eq!(extensions_page(None, Platform::Chromium), "chrome://extensions");
        assert_eq!(extensions_page(Some(Browser::Arc), Platform::Chromium), "chrome://extensions");
    }
}
