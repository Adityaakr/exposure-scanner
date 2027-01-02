# What is read, what is never read, and what it cannot see

How these promises are attacked and defended: the
[threat model](threat-model.md).

## What is read, and what is never read

| | What a scan reads | What it never reads or does |
|---|---|---|
| An app | Its files, each once and in bounded windows: the parts that name code, such as binary headers, class tables, manifests, archives and scripts. **Next release:** also the websites its code signature names (`com.apple.developer.associated-domains`), which the report keeps as `domains` in the facts of the app | It runs nothing, follows no symbolic link inside an app and extracts nothing to disk |
| Browser extensions | Each extension's `manifest.json`, and the message catalogue its name refers to. **Next release:** also its scripts, searched for the code of other companies; no line of one is kept | Your history, cookies, bookmarks, saved logins, preferences and pages |
| What an app set up outside its bundle (a scan with no path, or `--installed-items`) | Job files in the `LaunchAgents` and `LaunchDaemons` folders, helper tools, and Native Messaging manifests in the folders of browsers: only the keys that name a program, an app or an extension | A file that names no scanned app is passed over |
| An app's own HTTP cache (only with `--app-cache`) | Of each cached answer: the host, the shape of the path, the names of the query parameters, the DNS aliases, and the name and organization on the certificate. **Next release:** also whether each parameter was filled, and the day of the request | A page, a cookie or a header. No value of a parameter is kept: 0.3.0 does not look at one, and the **next release** looks only to see whether it is empty. With `--show-titles` it also shows page titles on your terminal, and nowhere else. A host that no rule names for a cache and that is not under a domain of the app's own, which its app id spells or (**next release**) its code signature names, is in no record. The **next release** says how many there were, never which |
| The network | Nothing: the binary has no network code | |
| What is written | The report, and a private results cache, both readable by their owner only | Nothing else, and nothing in any app |

A tool that reads the list of apps you use has to be safer than the apps it
reports on. These are enforced by mechanism and checked in CI, not left to
discipline.

| Guarantee | How it is enforced |
|---|---|
| **Local only.** Nothing leaves the machine. | There is no network code. `cargo deny` bans every crate that can open a socket; CI checks that the binary imports no socket function and runs a scan in a network namespace with no interfaces, under `strace`, and under a macOS sandbox that denies the network. |
| **Read only.** A scan changes no app and executes nothing. | Collectors only open files for reading. Symbolic links inside an app are never followed. Nothing is extracted to disk. Of a browser profile, only the extensions are opened: their manifests, their scripts (**next release**), and Firefox add-on archives; of a browser's folder, also the Native Messaging manifests, and whether an extension such a manifest names has a folder there. Of an app's HTTP cache, and only with `--app-cache`, the address and the stored description of each answer are read, never the answer. The one process `exposure` starts is macOS's opener for the report it has just written, after the scan, in a terminal, unless `--no-open`; elsewhere it starts none. |
| **Deterministic.** Same evidence, rule pack and scope, same bytes. | Derivation and rendering live in `no_std` crates that cannot read a clock, a file or the environment. Records hold paths inside an app, and for what an app keeps outside its bundle a path from your home folder or from the system's `Library` on; never the path of your home folder or of an app. The HTML report does not say when it was made, and holds no device name and no path you gave; the only dates in it are the days of requests found in an app's cache (**next release**). |
| **Minimal storage.** | Only two things are written: the report (the file you name, or `report.html` in a private folder), and the results cache. Both are readable by their owner only, in folders only the owner can open. The cache holds the same records the report shows, no paths and no file lists; it can be deleted at any time and is off with `--no-cache`. |
| **Rules are data.** | A rule is a literal and a boundary from a fixed list: no regular expressions, no scripts. The scanner only loads a pack whose signature verifies against a key built into the binary. |

## Limits: what a device-side scan cannot see

A report is only as complete as what a device can show. It cannot see:

- **What happens on servers.** What a company forwards to others from its own
  servers never touches the device.
- **What is inside encrypted traffic.** TLS hides the payload; the current
  build observes no traffic at all. With `--app-cache` it reads what an app's
  own HTTP cache stored about the answers it got: who answered, and in the
  **next release**, for a service whose rule explains its requests, which
  kinds of data the cached ones carried. A cache keeps only some requests, so
  none found does not prove that none was sent.
- **First-party proxying.** An app that sends data to a tracker through its
  own domain looks like a first-party host. One case leaves a trace: when the
  tracker's own server answers under the app's domain, the app's HTTP cache
  holds that server's other name and its certificate, and a scan with
  `--app-cache` reports a third party behind a first-party name. A proxy on
  the publisher's own server leaves nothing on the device.
- **SDKs without a rule.** Only what the rule pack has a rule for is
  recognised. A clean report does not mean an app is clean.
- **Use.** Shipping code is not running it.
- **What you granted.** Which permissions you allowed in System Settings
  lives in the system's permission store, outside the app's files.

What the findings about fraud detection, a third party behind a first-party
name, device inspection and items outside the bundle cannot show is listed in
[Hidden modules](hidden-modules.md#what-is-not-covered).
