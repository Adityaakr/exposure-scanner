# What a scan reads

This page lists, per platform, which files a scan opens, what each part is
evidence of, and what happens when something cannot be read. For how the
findings are graded and counted, see [Reading the report](report.md).

- [Choosing what to scan](#choosing-what-to-scan)
- [macOS app bundles](#macos-app-bundles)
- [Electron apps](#electron-apps)
- [Android packages](#android-packages)
- [Browser extensions](#browser-extensions)
- [What an app may access](#what-an-app-may-access)
- [What an app set up outside its bundle](#what-an-app-set-up-outside-its-bundle)
- [An app's own HTTP cache](#an-apps-own-http-cache)
- [What could not be read](#what-could-not-be-read)
- [The results cache](#the-results-cache)
- [The built-in rule pack](#the-built-in-rule-pack)
- [Measured on real apps](#measured-on-real-apps)

## Choosing what to scan

A `PATH` is a macOS `.app` bundle, an Android `.apk` file or app bundle
(`.aab`), a browser
extension (a Firefox `.xpi` file, or a Chromium `<id>/<version>` folder that
holds a `manifest.json`), or a folder. A folder is searched for all of them,
in itself and in its sub-folders, never inside a bundle. An app reached two
ways, such as directly and through a symbolic link, is scanned once.

Without a `PATH`, on macOS, the installed apps are scanned: those in
`/Applications` and in your own `~/Applications`. So are the extensions in
your own profiles of the browsers listed under
[Browser extensions](#browser-extensions), and
[what the apps found set up outside their bundles](#what-an-app-set-up-outside-its-bundle).
On another system there is no
folder this build knows to look in, and a scan without a `PATH` says so.

A `PATH` replaces the installed-app folders, it is not added to them: when
any `PATH` is given, only what the `PATH`s name is scanned. Two options add
to what is read about the apps that were found, and each is said on standard
error and in the report when it was used: `--installed-items`, for a scan
with a `PATH`, and `--app-cache`
([An app's own HTTP cache](#an-apps-own-http-cache)).

Apple's own apps on the sealed system volume, in `/System/Applications`, are
a documented omission: name that folder to scan it. Every scan without a
`PATH` states the omission in its scope line, the last line of the summary on
standard error. It is not a coverage record, which differs from the design
report (section 4.8), which asked for one. The scope line is fixed text, and it
never holds a path you gave. (An app or a package that states no id is named
in the report by its file or folder name.) The JSON report records which of the two scopes
the scan had, in its `scope` field, outside the evidence records. The HTML
report states the scope too, at the top of its coverage section.

```console
$ exposure scan --json report.json
exposure: scanned 16 apps and 8 browser extensions (11669 files, 6813657279 bytes): 136 claims, 4 coverage notes
exposure: headline: 0 companies at contacts or above, 0 companies at contains, 0 apps with a third-party channel
exposure: scope: the apps installed in /Applications and ~/Applications; /System/Applications (Apple's own apps on the sealed system volume) was not searched: name the folder to scan it; the extensions installed in your profiles of Arc, Brave, Google Chrome, Chromium, Dia, Microsoft Edge, Firefox and Vivaldi
exposure: not read: the HTTP cache each scanned app keeps in your home folder (--app-cache reads it)
exposure: cache: 16 apps unchanged since an earlier scan and not read again, 0 apps read
```

The `not read` line names what a scan of macOS apps can be asked to read and
this one was not, with the option that reads it: the apps' own HTTP cache
(`--app-cache`), and for a scan of given paths what the apps set up outside
their bundles (`--installed-items`). In the next release, which the output
above is older than, it also names what no option reads: the app behind a
bundle that looks like a launcher, and the HTTP caches that were looked for
and not found
([What could not be read](#what-could-not-be-read)). A scan with none of
these to name prints no such line. The HTML report says the same at the end
of its section on limits, and the table under `Not read`; only those two name
the apps that look like launchers, when there are at most five.

A path that does not exist, or that is not something to scan, is a mistake
in the command and is refused before anything is read. After that, nothing
one app does can cost the scan the others (see
[What could not be read](#what-could-not-be-read)).

## macOS app bundles

| Where | Witness | Finds |
|---|---|---|
| Folder names under `Contents/Frameworks` | `apple_framework` | An SDK shipped as a framework |
| Load commands of every Mach-O file | `macho_dylib` | A linked library, wherever it is installed |
| The `__objc_classname` section | `macho_objc_class` | An SDK linked statically into a binary: the Objective-C runtime needs these names, so stripping does not remove them |
| Bytes outside the sections of instructions | `macho_token` | Literals of a statically linked SDK, and the names of the system functions a binary imports, which is how [code that can inspect the device](#the-built-in-rule-pack) is found. Not searched in a browser engine or another runtime |
| Embedded-script sections such as `__BUN,__bun` | `content_literal` | SDK literals in the script of an app compiled into its runtime |
| `NSPrivacyTrackingDomains` of every `PrivacyInfo.xcprivacy` | `privacy_manifest` | Tracking domains the app or a library declares, each shown as a host |
| `SUFeedURL` of `Contents/Info.plist` | `update_feed` | The host the app fetches its updates from |
| Code signature of the main executable | (a fact, not a witness) | The Apple Team ID the signature names, and whether the app asks for the App Sandbox. **Next release:** also [the websites it names](#an-apps-own-http-cache). All are read, not verified |
| `*UsageDescription` keys of `Contents/Info.plist` | `usage_description` | A permission the app asks for, with the purpose it states ([access](#what-an-app-may-access)) |
| Entitlements in the code signature of the main executable | `entitlement` | A permission the app asks for ([access](#what-an-app-may-access)) |
| `Contents/Library/LoginItems`, `LaunchAgents`, `LaunchDaemons` and `LaunchServices`, and `SMPrivilegedExecutables` of `Contents/Info.plist` | `installed_item` | What the app ships to be started without being opened ([outside the bundle](#what-an-app-set-up-outside-its-bundle)) |

A declared address is cut down to its host; no URL is stored. A host is shown
as itself, under the company the rule pack lists its domain for, or as
unmapped. An encrypted binary, such as an iOS app installed on a Mac, is
reported as a coverage note and its ciphertext is not searched.

## Electron apps

An Electron app is a macOS bundle too, so everything above applies to it.
Its scripts are read as well: an SDK is found when it is installed as an npm
package listed in an asar archive or in the `Contents/Resources/app` folder,
or when it is bundled into the app's own code.

Only script files (`.js`, `.cjs`, `.mjs`) and compiled scripts (`.jsc`) are
searched, and what sits under a `node_modules` folder is labelled a
dependency. Pages, source maps and data files are not searched: a link in a
page names a company without the app talking to it, and libraries ship demo
pages and documentation.

A `.jsc` file is a V8 code cache: JavaScript that was compiled ahead, shipped
in place of its source or beside it. V8 stores the text of a script that is
plain ASCII or Latin-1 as the same bytes, so a host or a name in it is found
by the same search as in a script. The compiled code is not decoded. So each
such file also leaves a coverage note, `unrecognized`, `compiled_script`:
it was read, and what it does was not understood. Text V8 stores two bytes
to a character, which it does for a string with a character outside
Latin-1, is not found.

Some scripts list the hosts of companies the app has nothing of: a page
auditor ships a catalogue of third parties, an ad blocker its filters, a
window its content policy. What is found only in a list is not reported: no
company, and no [code that can inspect the device](#the-built-in-rule-pack). A
script is taken for a list, or for holding one, when it names eight or more
companies of the rule pack; for a host with 20 or more other domains within
two kilobytes of it; and when it names three or more fraud and bot-detection
companies by nothing but their bare hosts, without a path, or by patterns for
addresses such as `*://host/*`. The coverage note `unrecognized`,
`host_list` says how many such files there were. What the same script, when it
only holds a list, or another file also has outside the list is still reported.

The file table of an asar archive is not trusted: an entry that overlaps
another or reaches past the end of the archive is counted as a gap and not
read, and a header in a shape no archive writer produces is refused whole.

## Android packages

APKs, and app bundles (`.aab`), the form a developer uploads to Google Play.

```console
$ exposure scan tests/fixtures/android/Skeleton.apk --json report.json
exposure: scanned 1 app (1 file, 1818 bytes): 2 claims, 0 coverage notes
exposure: headline: 0 companies at contacts or above, 1 company at contains, 1 app with a third-party channel
exposure: scope: the paths given and nothing else; the installed-app folders were not searched
exposure: beside the headline: 1 SDK of 1 company in the Android apps, in categories the headline does not count
exposure: cache: 0 apps unchanged since an earlier scan and not read again, 1 app read

App
  Company
    What was found  Category         Grade, confidence

Skeleton 1.0.0 (Android app)
  PostHog Inc.
    PostHog         Analytics        contains, high
  Functional Software, Inc. (Sentry)
    Sentry          Crash reporting  contains, high

contains: the app ships the code; that does not show that it runs.
Confidence is how direct the evidence is: high, medium or low.

JSON report: report.json
```

An `.apk` file is read once, from start to end, for its SHA-256, which is its
identity. On the way the manifest and the DEX files are copied out and
parsed in memory, one at a time, so evidence only comes from bytes the hash
covers. Nothing is extracted to disk and nothing is executed. Four tables
are matched, each an independent witness:

| Witness | Table | Still there when |
|---|---|---|
| `manifest_component` | Component and `meta-data` names in `AndroidManifest.xml` | The code is fully obfuscated |
| `android_class_prefix` | Classes the `classes*.dex` files define, not merely refer to | Entry classes keep their names |
| `dex_string` | String constants of the `classes*.dex` files | The code is fully obfuscated |
| `apk_file` | Names of the archive's entries | The code is fully obfuscated |

The manifest's `uses-permission` elements are read too, for
[what the app may access](#what-an-app-may-access).

**The app's name.** Most manifests do not hold the name as text:
`android:label` points at a string resource. The scan looks that one string
up in the package's resource table, `resources.arsc`, in its default
configuration, which is the name before any translation, and the report
shows it in place of the package id (Bitwarden, not `com.x8bit.bitwarden`).
Nothing else of the table is decoded. A table that cannot be read for the
name is a coverage note; a label the table does not hold leaves the app
under its package id.

**App bundles.** A bundle keeps what an APK has at its root in one folder
per module, and its manifest and resource table as protocol buffers. The
scan tells the two apart by the archive's own directory, never by the name
of the file, and reads a bundle with the same four witnesses:

| APK | App bundle |
|---|---|
| `AndroidManifest.xml` | `base/manifest/AndroidManifest.xml` |
| `resources.arsc` | `base/resources.pb` |
| `classes.dex`, `classes2.dex`, ... | `<module>/dex/classes.dex`, ... |
| `lib/...`, `assets/...`, `res/...` | `<module>/lib/...`, `<module>/assets/...`, `<module>/res/...` |
| Any other file, such as `billing.properties` | `<module>/root/billing.properties` |

An `apk_file` token is matched against the name the entry would have in an
APK, and the record names the entry of the bundle. The code of every module
is read; the manifest of the base module only, and that of another module is
counted in a coverage note. Converted to a bundle with `aapt2`, the Play
build of Bitwarden and NewPipe give the same claims, from the same
witnesses, as their APKs.

A record names the table and the file a hit is in, so it can be checked with
`unzip -l`, `aapt2 dump xmltree` or `dexdump`. A hit in the string table
carries the rule's token and never the string, which could be a URL.

Limits, each reported in the output where it applies:

- Only the DEX files Android loads from a package are read (`classes.dex`,
  `classes2.dex`, ..., and in a bundle the same names under
  `<module>/dex/`).
- An entry over 256 MiB, or past 1 GiB in total, is set aside with its size.
- Archives with the 64-bit zip extension and DEX container files (version
  041) are reported as unsupported.
- Split packages are scanned one file at a time.
- A package that cannot be read to its end, or that changes while it is
  read, has no hash to report its content under: it is reported as skipped.

## Browser extensions

An extension sits inside every page you open, and it may only do what its
`manifest.json` asks the browser for: the browser grants nothing that is not
listed there. What it does with that is in its scripts. In the **next
release** both are read; 0.3.0 reads the manifest only:

| Browser | Where its extensions are | What is read |
|---|---|---|
| Arc, Brave, Google Chrome, Chromium, Dia, Microsoft Edge, Vivaldi | `~/Library/Application Support/<browser>/<profile>/Extensions/<id>/<version>/`, every profile, the highest version of each extension | `manifest.json`, and `_locales/<default_locale>/messages.json` when the name is a reference into it. **Next release:** every `.js`, `.cjs` and `.mjs` file below the folder |
| Firefox | `~/Library/Application Support/Firefox/Profiles/<profile>/extensions/<id>.xpi` | The archive, for its hash, and the same files inside it |

Your history, cookies, bookmarks, saved logins, preferences and pages are
never opened. Folders are listed to find the extensions; a link is never
followed. No special privilege is needed: a browser whose folders macOS will
not let the scan list (it protects some apps' data unless the terminal has
been given access) is reported as skipped, and the scan carries on.

Each powerful thing a manifest asks for becomes an `access` claim at the
grade `requested`, about the extension, to a permission from a fixed list
that is part of the scanner, not of the rule pack:

| Permission | The extension may |
|---|---|
| `extension/all-sites` | read and change data on every website you visit |
| `extension/broad-sites` | read and change data on a broad set of websites: every site under one domain ending, every site over plain http or on one port, or some pages of every site |
| `extension/history` | read and change your browsing history |
| `extension/tabs` | see the address and title of every tab you have open |
| `extension/web-navigation` | see the address of each page as you open it |
| `extension/web-request` | watch the network requests of the sites it can reach |
| `extension/cookies` | read and change the cookies of the sites it can reach |
| `extension/clipboard-read`, `extension/clipboard-write` | read what you copy; replace what is on your clipboard |
| `extension/downloads` | start downloads and see what you have downloaded |
| `extension/native-messaging` | exchange messages with a program installed on this computer |
| `extension/management` | see, switch on and switch off your other extensions |
| `extension/debugger` | attach the browser's debugger to a page, which can read and change everything in it |
| `extension/proxy` | route the browser's traffic through a proxy it chooses |

"Every website" is said only of a pattern that covers every page of every
site: `<all_urls>`, or a wildcard host on any port over `https` or both
schemes. The browser grants a site whole whatever path a permission's pattern
gives, so `https://*/` under `host_permissions` (or, in a version 2 manifest,
`permissions`) is every website; a script's `matches` must have the path `/*`.
A browser takes sites under `host_permissions` and `optional_host_permissions`
only from manifest version 3, and under `permissions` and
`optional_permissions` only before it, so what the other pair lists is not
reported; a manifest that states no version counts as version 2.
A wildcard pattern that covers less (only `http`, one port, part of each site
for a script, a script that `include_globs` narrows, or every site under a
suffix such as `*.com`) is a broad set; a pattern that names sites is not
reported. A script the browser puts into pages counts only if it runs code:
style sheets alone cannot read a page. What an extension lists under an
`optional_` key it holds only once it asks while it runs and you agree, so
such a claim carries the note `optional`. Whether the browser holds a
permission now is not read.

The words are what the browser allows, not what an extension does: "may
read and change data on every website you visit". A permission names no
company and counts in no headline number, and its claim's category is
`extension_permission`. Each claim cites records that name the manifest
key, how many of its entries ask for the permission, and the least of them,
so it can be checked by opening `manifest.json`.

### Scripts of browser extensions

**Next release.** The scripts of an extension are searched for the code of
other companies with the same matchers as those of an Electron app. None is
run, and no line of one is kept: a record holds the text of the rule that was
found, the first script it is in and how many scripts hold it. A finding has
the grade `contains`: the extension ships the code, which does not show that
it runs. Who publishes an extension is not proven by its files, so the party
is `unknown`, and a claim can count in the headline's companies and not in
its apps.

Many extensions exist to block the hosts a rule names, and they hold lists of
them. So two more controls apply than in an app:

- **A link to a script on the web proves nothing.** An extension cannot load
  code from the web
  ([Chrome](https://developer.chrome.com/docs/extensions/develop/migrate/remote-hosted-code),
  [Firefox](https://extensionworkshop.com/documentation/publish/add-on-policies/)).
  Every address in the rules that serves a service's script, such as Google's
  script loader, a CAPTCHA or `cdn.segment.com`, is there to be recognised in
  a page, blocked or let through. This holds too for a host that serves the
  script and also takes the data, such as `cdp.customer.io`. It is reported
  only beside another marker of the same rule.
- **A bare host needs a second marker.** A host with nothing after it is what
  an entry of a block list looks like, and so is a pattern for addresses, such
  as `*://host/*` or `||host/path^`. It is reported only when the extension
  also holds the host with a path, or a name from the SDK's own code.

As in an app, a script that lists the hosts of many companies is set aside, and
a coverage note says so.

Unlike an app's, these scripts are not searched for
[code that can inspect the device](#the-built-in-rule-pack). Those rules name
what Electron, Node and native code can do, which an extension cannot: a
bundled stand-in for a Node module has the same names. And a tool against
fingerprinting names the details of a page it overrides.

They were tried on 34 well-known extensions from Chrome's store and 17
blockers and privacy tools from Mozilla's. The code of nine analytics services
was found in twelve of them, and each finding was read by hand. No blocker was
said to ship an analytics or advertising service it blocks. What is missed for
it: an extension that holds nothing but the bare host or the address of the
script, and Matomo in a build that keeps only one of its names.

### What identifies an extension

An extension is a subject of the kind `extension` on the platform `chromium`
or `firefox`. Its id is the browser's: the folder name for the Chromium
family, the file name for Firefox. Its digest covers the files that were
read, scripts included (`bd1` for a folder, `sha256` for an add-on), so the same extension is
the same subject in every browser and on every machine. Its `artifact`
record holds its name, the publisher and the host of the home page its
manifest declares, and which browser it was found in.

```console
$ exposure scan tests/fixtures/browser/Extensions tests/fixtures/browser/addon@example.org.xpi
exposure: scanned 0 apps and 3 browser extensions (6 files, 1626 bytes): 9 claims, 0 coverage notes
exposure: headline: 0 companies at contacts or above, 0 companies at contains, 0 apps with a third-party channel
exposure: scope: the paths given and nothing else; the installed-app folders were not searched
exposure: cache: 0 apps unchanged since an earlier scan and not read again, 0 apps read

Example Proxy 0.9.1 (Firefox extension)
  Permissions: 5 (Browsing history, Every website, Network requests and 2 more)

Example Helper 2.1.0 (Chromium-family browser extension)
  Permissions: 4 (Clipboard, reading; Cookies; Every website; Open tabs)

No finding in 1 other browser extension.

Your report: ~/Library/Application Support/exposure/report.html
Open it with: open ~/'Library/Application Support/exposure/report.html'

Scanned 0 apps and 3 browser extensions.

What needs your attention first (2 of 2 things you can do):

  1. [High] Example Helper
       Browser extension. It may read and change data on every website you
       visit, read what you copy, read and change the cookies of the sites it
       can reach and see the address and title of every tab you have open.
       Limit the sites it can read, or remove it: open chrome://extensions in
       your browser. Removing an extension deletes what it keeps in this
       browser. For a wallet or a password manager, make sure you have its
       recovery phrase or an export first.

  2. [High] Example Proxy
       Browser extension. It may read and change data on every website you
       visit, read and change your browsing history, exchange messages with a
       program installed on this computer, route the browser's traffic through a
       proxy it chooses and watch the network requests of the sites it can
       reach.
       Limit the sites it can read, or remove it: open about:addons in your
       browser. Removing an extension deletes what it keeps in this browser. For
       a wallet or a password manager, make sure you have its recovery phrase or
       an export first.

The headline counts:
  0 companies whose code the scanned apps ship, in advertising, analytics and the like
  0 apps with code or an endpoint of a company other than their publisher

The report has every step and the evidence behind each finding. It lists apps
you use, so keep it private.
```

`tests/fixtures/browser/Extensions.report.json` is that report in full: two
Chromium extensions, one of which asks for nothing broad and so has no
claim, and one Firefox add-on.

## What an app may access

Besides what an app ships, a scan says what it may access: the camera, the
microphone, the screen's sound, location, contacts, files and folders, the
network, other apps. An app asks for these in its own files, and each place
it asks is a witness of its own:

| Where | Witness | Example key |
|---|---|---|
| `Contents/Info.plist` of a macOS bundle | `usage_description` | `NSCameraUsageDescription`, with the sentence macOS shows when it asks |
| Entitlements of the main executable's code signature | `entitlement` | `com.apple.security.device.camera` |
| `uses-permission` in an Android manifest | `android_permission` | `android.permission.CAMERA` |

Each becomes an access claim, separate from every channel, graded
`requested` (see [the access ladder](report.md#grades)).

Which keys mean which permission is a fixed list in `xs-model`
(`access.rs`), with its own categories: camera, microphone and screen;
location; personal data; calls and messages; files and folders; network;
nearby devices; control of other apps and the system; tracking identifiers;
authentication.

- An Android permission that reaches nothing of the user's, such as
  `WAKE_LOCK`, is not listed and is no finding.
- A usage description under a key the list does not know is a coverage note
  (`unrecognized`, `unrecognized_record`), not silence.
- Electron writes four usage descriptions into every app built with it,
  unless the app states its own purpose: "This app needs access to the
  camera", "... the microphone", "... Bluetooth" and "... audio capture". An
  app that keeps one asks because Electron does, which says nothing about
  what it does with the permission. Such a finding is still reported, but a
  checklist entry that rests on nothing else ranks `Low`, and an entry that
  rests on it in part says how many of its apps state only Electron's
  wording.
- An entitlement that holds a list, such as a sandbox exception for paths on
  your disk, is recorded with the number of its entries and never the
  entries. **Next release:** the one exception is the list of the app's
  websites, whose domains are kept ([An app's own HTTP
  cache](#an-apps-own-http-cache)).
- An Android permission the manifest limits with `android:maxSdkVersion`
  keeps that level as `max_sdk` in its record. When every witness of a claim
  stops at a level, the claim's `notes` say which devices it is limited to,
  such as "only on Android 9 and older (API level 28)".

Only the main executable speaks for the app; a helper's entitlements are the
helper's. Its signature also says whether the app runs in the App Sandbox,
recorded as `sandbox` in the app's facts. Outside the sandbox no
entitlement limits which of your files the app can read or whether it can
use the network, so the absence of those permissions says nothing about such
an app. A main executable whose signature could not be read leaves a
coverage note and `sandbox` unknown.

Not seen: what macOS grants in System Settings without the app declaring
it, such as Accessibility, Screen Recording and Full Disk Access, and which
permissions you actually allowed. Both live in the system's permission
store, outside the app's files, which macOS 27 closes to other apps
(design report, C10). A scan of files says what an app may ask for, not what
it was given.

## What an app set up outside its bundle

An app can arrange to be started without being opened, and can give browser
extensions a way to start one of its programs. The files that do this are
not in its bundle. A scan without a `PATH` reads them for the apps it found;
a scan with a `PATH` reads them only with `--installed-items`.

| Where | Finds | Permission |
|---|---|---|
| `~/Library/LaunchAgents`, `/Library/LaunchAgents` | A launchd job that starts a program at login | Background program at login |
| `/Library/LaunchDaemons` | A launchd job that starts a program at boot, as the system | Background program for the whole computer |
| `/Library/PrivilegedHelperTools` | A helper tool installed to run as the system | Helper tool with administrator rights |
| `NativeMessagingHosts` in a browser's folder under `~/Library/Application Support` and `/Library/Application Support`, and in `/Library/Google/Chrome` and `/Library/Microsoft/Edge` | A Native Messaging manifest: the extensions it lists may start the program it names and exchange messages with it | Link to browser extensions |
| In the bundle: `Contents/Library/LoginItems`, `LaunchAgents`, `LaunchDaemons`, `LaunchServices`; `SMPrivilegedExecutables` in `Info.plist` | What the app ships to be registered with the system the same way. Read with the bundle, in every scan | Opens at login, and the three above |

None of these files says which app put it there, and the scanner does not
guess. A file is reported for an app only when it names that app: the
program it starts is inside the app's bundle (a path with a `..` in it is
not taken for one), a job lists the app's id under
`AssociatedBundleIdentifiers`, or the app's own `Info.plist` names the helper
tool. A file that names no scanned app is passed over and never recorded.

Of a job file only `Label`, `Program`, `ProgramArguments` (its first entry,
the program) and `AssociatedBundleIdentifiers` are read; of a manifest,
`path`, `allowed_origins` and `allowed_extensions`. No other argument,
environment variable or description is read.

Each finding is an access claim graded `requested`: the file asks the system
to start something, and whether it ever did is not in the file. A record's
`where` is the file's place from the home folder on (`region`:
`home_folder`) or from the root of the disk on (`system_folder`), never the
path of the home folder. A folder of `Library/Application Support` that is
not a known browser's can have a name the person chose, so it is written as
`<folder>`, and what several such folders hold alike is one record with
their number as its count.

For a Native Messaging manifest there is one record per extension id it
lists, and each says in `state` what was found of the other side:

| `state` | Means |
|---|---|
| `browser_unused` | The browser whose folder holds the manifest has no data on this account. An app can write the file into the folder of a browser that is not installed |
| `extension_absent` | The browser is used, and no profile of it holds that extension |
| `extension_installed` | A profile of the browser holds that extension |

To tell, the scan looks whether the browser's folder holds a profile, and
whether a folder named after the extension exists in a profile's
`Extensions` folder. Nothing else of a profile is opened.

**Next release.** A job file can list any app's id under
`AssociatedBundleIdentifiers`, and any program can write a job file. When
that is all that ties a job to an app, `state` is `names_app` and the
confidence is `medium`: the file names the app, and may not be the app's own.

Not seen: a login item an app registers at run time with no file of its own
(macOS keeps those in a store of the system's), and what System Settings
shows under **Login Items & Extensions** as allowed or not.

## An app's own HTTP cache

Off unless `--app-cache` is given. An Electron or other Chromium-based app
keeps the answers it fetched in a cache in your home folder. Each entry
holds the address it was fetched from, the DNS aliases the app's network
stack followed to the server, and the certificate the server presented. It
is the app's own record of a connection it made on this device, which is
what the grade `contacts` means and what no file of a bundle can show.

| Where | |
|---|---|
| `~/Library/Application Support/<name>/Cache/Cache_Data` | The cache of the app's default session |
| `~/Library/Application Support/<name>/Partitions/<partition>/Cache/Cache_Data` | One per partition the app uses |
| `~/Library/Containers/<app id>/Data/Library/Application Support/<name>/...` | The same, for a sandboxed app |

`<name>` is a name the app declares: its app id, or the name or display
name in its `Info.plist`, letter case apart. That is how macOS apps name
their data folders, and Electron names its own after the app's name.
Nothing in a data folder says which app wrote it, so the match is kept
narrow:

- The name of an app's executable and the name of its bundle folder are not
  used. An app whose executable is called like another app would otherwise
  be given that app's cache.
- When scanned apps with different ids declare the name of one folder, it
  is read for none of them, and each gets a coverage note, `skipped`,
  `shared_name`.
- Two installs of one app, with the same id, keep the same data, and the
  folder is both's.

The cache a browser keeps per profile is elsewhere and is not looked at.

An app can name a partition after an account or an email address, so the
name is used to open the folder and for nothing else. Every record, coverage
note and report has the fixed text `<partition>` in its place, as in
`Library/Application Support/Notes/Partitions/<partition>/Cache/Cache_Data`.
What the partitions of one data folder hold is added up: a count is that of
all of them, and the report does not say how many there are or which one an
answer was in.

| Read of an entry | Witness | Finds |
|---|---|---|
| The host of the address, or a DNS alias stored with the answer | `cache_host` | A service a rule names: the app fetched from it. If the app shows web pages, one of them may have asked for it: the cache does not say which. So a rule names only hosts of scripts and beacons, never a site a person opens |
| The names of the query parameters of one request | `cache_param` | A beacon whose shape a vendor's script fixes, such as Sift's: the request is recognised by its parameter names, even on a host under the app's own domain |
| Which of those parameters stand before a value, and the day the cache recorded for the request | `carried`, in the proof of `cache_param` | [What the requests carried](#what-the-requests-carried), for a vendor whose rule explains its fields |
| The DNS aliases, for a host under the app's own domain | `cache_alias` or `cache_delivery` | Another domain answers for the app's host. A delivery network or hosting platform a rule names is reported as that; anything else as a third party behind a first-party name, or as another domain behind one when the rule pack lists no company for it |
| The name and organization the first certificate was issued to, for a host under the app's own domain | `cache_certificate` | The same, when the certificate is another party's and something else agrees with it |

A hosting platform puts many customers on one certificate and names it after
one of them, so that name alone does not say who answers. It counts when a
DNS alias of the host is under the same domain, or when a rule names it as a
host its service answers from and no alias leads to another domain. Any
other is passed over, so a party nobody lists that only its certificate
shows is not reported.

What is never read: the body of an answer, its headers and so its cookies,
and the other names a certificate lists (they are a vendor's other
customers). No value of a parameter is kept: the scan looks at one in
memory to see whether it is empty, and neither it, nor its length, nor a hash
of it is in a report, in the results cache or in a message. The one
exception is a page title you ask to see on your own screen, with
[`--show-titles`](#the-titles-themselves).
A path is kept as a shape, with numbers,
parts that hold a digit and long parts taken out:
`s-cdn.example.com/images/<n>.gif`. A short part made of letters stays,
and so would a user name such as `first-last` or `first.last`; a path is only
kept for a request that has the shape of a beacon. A host is
recorded only if a rule names it or it is under a domain of the app's own.
Of the other hosts the report says how many there were (**next release**) and
never which, because an app that shows web pages caches what its user looked
at.

One domain of the app's own is the one its app id spells backwards:
`com.example.notes` owns `example.com`. An app whose id spells no domain gets
none from it, and neither does one whose id spells a domain that
many developers' apps are named after, such as `com.github.someone.app`.

**Next release.** So are the domains its code signature names as its websites
(`com.apple.developer.associated-domains`): Slack's app id spells
`tinyspeck.com`, and its signature names `slack.com`. They are in `domains`
in the facts of the app's record. Left out are the domains of link and
sign-in services, such as `app.link`, and those the rule pack lists as a
company's. Another domain of the app's own that answers for a host is not
another party.

Not every company the rule pack knows can be found in a cache. These rules
name no host for one, and the hosts of their services are among those counted:

| Rules | Why |
|---|---|
| App Center, App Center Analytics, App Center Crashes, Meta Audience Network, Google Mobile Ads, Firebase Cloud Messaging, Google DataTransport, Google Play Billing | SDKs for phones and native apps. They keep nothing in this kind of cache |
| Aptabase | Its hosts take events by POST, which a cache does not keep, and serve the dashboard a person opens |
| Countly | No fixed host: an app sends to the server its developer names, and the script comes from there or from a public library host |
| Braze | Each customer has an endpoint of its own, and the host of its script also serves the manual a person opens |
| Google Clearcut | Its host serves other Google services too, and the cache reader compares hosts, not paths |
| Datadog RUM | The host of its script also serves Datadog's log SDK, which is another product, and its other hosts only take POST requests |

### What the requests carried

A rule can say what the fields of its vendor's request hold, on the word of
the vendor's own code ([`rules/README.md`](../rules/README.md#what-a-request-carries)).
Today the Sift rule does, read from Sift's public script. For such a vendor
the evidence record of its requests has an object `carried`:

| Field | Holds |
|---|---|
| `requests` | How many cached requests the counts are about |
| `kinds` | For each kind of data the rule explains, in how many requests its field was `filled` and in how many it was `empty`, which is there with nothing in it. In the rest there was no such field. A kind no request carried is listed too, with 0 |
| `first`, `last` | The days of the earliest and the latest request, in UTC, as the cache recorded them. Left out when it recorded none that can be trusted |
| `undated` | How many of the requests have no day that can be trusted: none is recorded, it is before September 2008, when Chromium was released, or after 2099, or it is later than the moment the answer came |
| `unexplained` | The most fields a single request had whose meaning the vendor's code does not show |

The table and the page say it in words: "Account ID: 46 of 46", "Page title:
0 of 46". What this shows, and what it does not:

- The requests in the cache carried that kind of data. It does not say what
  the company did with it, or that it was kept. The grade stays `contacts`.
- **A cache keeps only some of the requests an app made.** Chromium drops old
  entries to make room, and an app can clear its cache. A count of 0 says
  that no request in the cache carried a kind of data, and does not prove
  that none was sent.
- Some kinds are sent as a hash, such as Sift's session ID, and some fields
  are cut short. What the vendor's code puts in each is in the HTML report,
  in the last column of the table under the finding.
- A request is counted only if it has the vendor's shape (`cache_param`). One
  that reached the vendor in another form is found by its host and says
  nothing about its fields. Sift's script sends such a request when it gives
  up collecting the device's details.
- A request whose address is over 16 KiB is read to there and no further, so
  it is not counted here: what it lacks may be in the rest. The report says
  how many there were.

### The titles themselves

`--show-titles`, with `--app-cache`, prints the page titles that the requests
in the cache carried, each with how many requests had it:

```console
$ exposure scan /Applications/Notes.app --app-cache --show-titles
```

- They go to the terminal and nowhere else. They are in no report, not in the
  results cache and not in a message. When standard output is not a
  terminal, or a report goes there, the scan refuses before it reads
  anything, and `--table-only` cannot be given with it.
- A warning comes first: a title can hold the subject of a message or the
  name of a document, so check what is shown before you share a screenshot.
- Only titles are shown: no account ID, no address and no other value.
- Control characters, controls of the writing direction and invisible
  characters are taken out, so a title cannot drive the terminal. A title
  over 300 characters is cut. At most 1000 different titles are shown of the
  default session's cache, and as many of all partitions together.

### Who answers for an app's own host

**A third party behind a first-party name** is a claim about a host, in the
category `cloaked_host`. Its object is the domain that answers; each
evidence record names the app's host in `token` and the other name in
`example`, such as `b-0.hexagon-cdn.com (Sift Science, Inc.)`. The company
is the one the rule pack lists that domain under. When it lists none, the
claim has the note `party-not-listed`, and the report does not call it a
third party: it shows the finding as "Another domain behind a first-party
name" and says that a name under another domain answers for the host, that
who runs that domain is not known, and that it may be the publisher's own.

These records are not kept in [the results cache](#the-results-cache) and
are not part of an app's identity: the same build of an app is the same app
whatever is in the home folder of whoever scans it.

```console
$ exposure scan /Applications/Notes.app --app-cache --json report.json
...
exposure: looked for: the HTTP cache each scanned app keeps in your home folder, under ~/Library/Application Support or in the app's container, to read of each cached answer the host, the shape of the path, the names of the query parameters and whether each was filled, the day of the request, the DNS aliases and the names on the certificate; never a page, a cookie or a header, and no value of a parameter is kept; a host is kept only if a rule names it or it is under a domain of the app's own, and the others are counted
exposure: not read: what the scanned apps set up outside their bundles to be started without being opened (--installed-items reads it)
exposure: app caches: read 5 entries of 1 app
exposure: app caches: 1 other host in 1 cache that no rule names for a cache: counted, and not listed
...
```

The JSON report lists what was read besides the apps in `also_read`, and the
HTML report says it at the top of its coverage section.

## What could not be read

What could not be read is in the report as a coverage note, never passed off
as "nothing found":

| What cannot be read | What the report says |
|---|---|
| A file inside a bundle, or a bundle's folder | `skipped`, `unreadable`, under that bundle, with the place inside it |
| An `.apk` file: no permission, a read error, or the file changes while it is read | `skipped`, `unreadable`, under the name of the file |
| A file over 2 GiB; a zip entry over 256 MiB, or past 1 GiB inflated in one package | `skipped`, `over_budget`, with its size |
| A browser whose profile folder the system will not let the scan list (macOS protects some apps' data this way) | `skipped`, `no_privilege`, under the browser, such as `chrome`, with how many folders. The top of the report, the summary `exposure scan` prints and its lines on standard error say "Not checked: Google Chrome's extensions" with the Full Disk Access step, and the scope line leaves the browser out |
| A browser extension whose `manifest.json` is missing, is a link, or cannot be read; an add-on archive over 64 MiB | `skipped`, `unreadable` or `over_budget`, under the extension's id |
| A `manifest.json` that is not JSON, or a message catalogue the name points at that is missing | `unrecognized`, `parse_error`, or `skipped`, `unreadable`, under the extension, with the place inside it |
| Older version folders of a Chromium extension that an update left behind, next to the highest version, which is the one scanned | `skipped`, `superseded_version`, under the extension, with how many folders |
| **Next release.** A folder inside one that was searched for apps, when the scan may not look into it | `skipped`, `no_privilege` or `unreadable`, by collector `discovery`, with how many folders and never their names. The subject is of the kind `folders`, with the id `given` for folders you named, and `system` or `home`, at `Applications/*`, for the installed apps. The top of the report, the table and standard error say "Not checked: 1 folder in a folder that was given", and a scan with `--fail-on` says that no condition was checked against that part |
| **Next release.** A script of a browser extension over 256 MiB, or past 1 GiB of scripts in one extension (64 MiB and 512 MiB in an add-on archive, where a script counts as the larger of its packed and its unpacked size); the scripts of one with more than 100,000 files and folders; a script that cannot be read; a script that is a link | `skipped`, `over_budget`, `unreadable` or `link`, under the extension, with how many, and its place when there is one |
| **Next release.** The app behind a bundle that looks like a launcher: it has settings named `launcher` in `Contents/Resources`, a program named after updating, installing or bootstrapping in `Contents/Helpers` or `Contents/MacOS`, and neither a browser engine nor Electron scripts | `skipped`, `code_not_read`, at the settings file, by collector `macos.bundle`. "Not read" counts such apps ([who names them](#choosing-what-to-scan)). Discord's download is such a bundle: the app itself is fetched later and kept in another folder |
| An encrypted Mach-O binary | `skipped`, `encrypted_binary`; the ciphertext is not searched |
| A zip64 archive or a DEX container file | `skipped`, `unsupported_format` |
| The main executable `Info.plist` names, when there is no file at that place or only a link | `skipped`, `missing`, at that place |
| An `Info.plist` that names more than 64 helper tools under `SMPrivilegedExecutables` | `skipped`, `over_budget`, at `Contents/Info.plist`; the first 64 are kept |
| JavaScript compiled to a V8 code cache (`.jsc`) | `unrecognized`, `compiled_script`, with how many files: searched as bytes for the text it stores as plain characters, its compiled code not decoded |
| **Next release.** A script that lists the hosts of many companies | `unrecognized`, `host_list`, with how many files: read, and what was found only in the list set aside: a company, and code that can inspect the device alike |
| **Next release.** Compiled code whose text names eight or more companies: the string constants of an Android package, or the text of a Mach-O file | `unrecognized`, `names_many`, for the package as a whole or at the file: read, and nothing reported from that text alone, no company and no code that can inspect the device, because a list does that and so does an app that ships many SDKs |
| **Next release.** With `--app-cache`, answers from hosts that no rule names for a cache and that are not under a domain of the app's own | `unrecognized`, `unlisted_host`, under the app, with how many hosts. Their names are in no record: an app that shows web pages keeps answers from the sites its user looked at |
| **Next release.** With `--app-cache`, the app's data folder, a cache folder, the folder of partitions, or an entry of a cache that is a link | `skipped`, `link`, under the app, with how many: a link outside an app is never followed |
| **Next release.** A job file or a Native Messaging manifest that is a link and is named after a scanned app, or a helper tool the app names that is a link | `skipped`, `link`, under the app, at that place |
| **Next release.** One of the folders above, a browser's folder or its `NativeMessagingHosts`, or a profile or an extension in it, that is a link | `skipped`, `link`, said once for the scan like a folder that cannot be listed; whether the extension is installed is then not said |
| **Next release.** A job file or a Native Messaging manifest for a scanned app whose name holds what no record can carry, such as a line break | `skipped`, `unreadable`, under the app and at no place, with how many |
| A cache entry that is damaged; a cache entry whose fields after the certificate this build cannot read, so that its DNS aliases are not known (its host is still used, and its certificate when a rule names it); a cache folder, the app's data folder, or its container, that cannot be listed or entered (`Library/Application Support` itself is every app's, and is said once for the scan as in the row after next); a cache in Chromium's older block-file layout, or kept as databases as newer Chromium keeps it, which this build has no reader for | `unrecognized`, `parse_error`; `unrecognized`, `unsupported_format`, with how many entries; `skipped`, `unreadable` or `no_privilege`; `skipped`, `unsupported_format`; each under the app, by collector `macos.http_cache` |
| An app no HTTP cache was found for, in a scan with `--app-cache`: it keeps none where the scan looks, as an app that is not built on Chromium does not | `skipped`, `missing`, under the app, by collector `macos.http_cache`. The report does not show who that app contacted, and "Not read" says for how many apps this is so |
| A data folder that scanned apps with different ids declare the name of | `skipped`, `shared_name`, under each of those apps: what it holds could not be said to be one app's |
| A job file or a Native Messaging manifest that names a scanned app and cannot be parsed | `unrecognized`, `parse_error`, or `skipped`, `unreadable` or `over_budget`, under the app, by collector `macos.installed_items` |
| One of the folders above that cannot be listed or entered, or holds more than is looked at; folders of `Library/Application Support` like that, which macOS keeps a few of from every program; a browser's profiles like that, so that whether an extension is installed is not said | `skipped`, `no_privilege`, `unreadable` or `over_budget`, at the folder when it is that folder itself, or at the place they are in followed by `/*`, such as `Library/Application Support/*`, with how many folders inside it, none of them named: the report says "1 folder in" or "10 folders in" that place. Said once for the scan and not under an app: the subject is of the kind `folders`, with the id `home` for the user's own folders and `system` for the ones every user shares, and the report calls them "Your home folder" and "This computer's shared folders" |
| A damaged file, or a usage description under a key this build does not know | `unrecognized`, `parse_error` or `unrecognized_record` |

An `.apk` file is identified by its hash. One that was not read to its end
as one file has none, so its coverage note carries the digest `unread` and
the file's name, and no other record can be about it.

## The results cache

Reading is nearly all of a scan's time, and between two scans nearly no app
changes. So a scan keeps what it found in each app, and the next scan reads
only the apps whose files look different. On the laptop measured in
[Architecture](architecture.md#performance), a scan of the 16 installed apps
takes 1.4 s when it reads them and 0.10 s when none has changed. Browser
extensions are not kept: reading them is quick (34 of them, 449 MB, in 0.2 s),
so every scan reads them again.

**The report is the same with the cache and without it, byte for byte.** A
kept result is used only if all of this still holds:

| What | How it is told |
|---|---|
| The app is in the state it was read in | Every folder of a bundle is listed, which reads no content. The names and kinds of all entries must be the same, and for every regular file its size, its modification time, its change time and its inode. An `.apk` file answers for itself the same way. |
| It is the same app in the same place | An entry is kept under the hash of the app's path. |
| It is the same program | The SHA-256 of the `exposure` binary itself. A version number is not enough: two builds of one version can read an app differently. |
| It is the same rules | The hash of every layer of the rule pack. |

Anything else is a miss, and a miss is an ordinary read. The last line of
the summary says how many apps were read and how many were not.

**What is kept, and where.** One file per app, readable by its owner only,
in a folder created for its owner only:

| System | Folder |
|---|---|
| macOS | `~/Library/Caches/exposure` |
| elsewhere | `$XDG_CACHE_HOME/exposure`, or `~/.cache/exposure` without that variable |

A file holds the records about one app, the same records the report shows,
and two hashes: of the four things above, and of the file's own content. It
holds no path and no list of the app's files.

No scan removes anything from the cache. The entry of an app you removed
stays until you delete the folder; it is never used again, since no app is
in the state it was made from, and no report depends on it. Deleting the
folder is safe at any time: the next scan reads everything and fills it
again. Removing the entries of removed apps automatically is a follow-up.

`--no-cache` reads every app, uses nothing that is kept and keeps nothing.
A scan run as root, with `sudo` for example, uses no cache either and
creates nothing in one, so that it leaves no file in your cache folder that
you cannot replace; the summary says `cache: not used when run as root`. A
cache folder that belongs to another user is not used. A cache that cannot
be used, such as a folder that cannot be written, is said in the summary and
the scan runs without it.

**What is not kept, and not trusted:**

- A result for an app with a file that was written or changed within a few
  seconds before the scan. A change made in the same tick of the clock as
  the listing could leave such a file looking as it was listed, so the app
  is read again next time. This is the one place the scanner goes by a time:
  that of the file system the cache is on, compared with the times of the
  app's files. No report depends on it.
- A result with a part the file system refused. The refusal may be gone the
  next time, with no file looking different.
- A file in the cache that is damaged or was edited: its content hash, the
  hash of what it is valid for, and every record's own id are checked, and
  what fails is passed over. The app is read and the file replaced.
- A file in the cache that belongs to another user, or that another user
  may write.

The checks are against damage and against other users. They are not against
you: whoever can write your files can write the cache, as they can write the
report. And one thing the listing cannot show: if the right to read an app
is taken away without any of its files changing, a scan with the cache still
reports what the app held when it was read.

The cache amends the spec's trust rule 5, "store the minimum: by default
only the report file is kept": the warm-scan target cannot be met without
kept results (design report, section 10.4). Two things differ from the
design report's section 4.7. It asked for the list of an app's files to be
kept, with their sizes, times, inodes and hashes; the cache keeps one hash
of that list, which is all a comparison needs. And it asked for results to
be valid for a scanner version; they are valid for one build.

## The built-in rule pack

The signed pack in `rules/dist/` holds 103 rules. A scan looks for these and
for nothing else, so a clean report does not mean an app is clean.

| Category | SDKs |
|---|---|
| Analytics | Google Analytics (Firebase), Mixpanel, Amplitude, Twilio Segment, PostHog, Heap, Datadog RUM, New Relic, Microsoft App Center Analytics, Countly, TelemetryDeck, Aptabase, Statsig, Matomo, Facebook SDK (app events; the Meta Pixel in a cache), Google tag and Tag Manager (read from an app's HTTP cache only) |
| Advertising | Google Mobile Ads (AdMob), Meta Audience Network, AppLovin MAX, Unity Ads, Unity LevelPlay (ironSource); read from an app's HTTP cache only: Google Ads and Floodlight, Microsoft Advertising, LinkedIn Insight Tag |
| Attribution | AppsFlyer, Adjust, Branch, Kochava, Singular |
| Profiling | Braze, Customer.io |
| Session replay | LogRocket, Fullstory, Hotjar, Smartlook, UXCam; read from an app's HTTP cache only: Microsoft Clarity, Contentsquare |
| Crash reporting | Sentry, Bugsnag, Firebase Crashlytics, Rollbar, Raygun, App Center Crashes |
| Customer messaging | Intercom, OneSignal |
| Fraud and bot detection | Sift, Fingerprint, ThreatMetrix, HUMAN (PerimeterX), Arkose Labs, DataDome, Forter, Riskified, Sardine, SEON, Incognia, Castle, hCaptcha, reCAPTCHA, Cloudflare Turnstile |
| Other, not counted | Firebase Cloud Messaging, Firebase Installations, Google DataTransport, Google Clearcut, Google Play Billing, App Center |
| Content delivery (read from an app's HTTP cache only) | Amazon Web Services, Fastly, Cloudflare, Akamai, Microsoft Azure, Google Cloud, Vercel, Netlify, GitHub Pages, Heroku, Railway, Fly.io, Render, bunny.net, KeyCDN, Gcore, DigitalOcean Spaces, Imperva |
| Components (no company) | Sparkle, Squirrel, electron-updater, PLCrashReporter |
| Code that can inspect the device (no company) | Hardware identifier lookup; System information library; Running program listing; Open window listing; Installed app lookup; Virtual machine check; Input monitoring outside the app; Key state lookup; Screen capture; Network interface listing; Wi-Fi network lookup; Bluetooth device lookup; Local network discovery; Device detail readout in a page |

**Fraud and bot detection** is a category of its own and is not counted in
the headline: such a service is often there to protect an account, and it
works by collecting what tells one device from another. The report says
both.

**Content delivery** rules hold the names networks and hosting platforms
document for pointing a customer's host at them, such as `cloudfront.net`.
They are matched only against what an app's HTTP cache stored for a host
under the app's own domain, its DNS aliases and the name its certificate
was issued to, so that such a network is reported as what it is and not as a
hidden third party. Whose server is behind it the cache does not show.

**Code that can inspect the device** has one name for each ability, so that a
name never says more than the marker under it. It is found by what the code
calls: an npm package such as `node-machine-id`; a call in a script such as
`desktopCapturer.getSources(`; the name of a system function a binary or a
native module imports, such as `_CGEventTapCreate`. A marker that real apps
show to be in nearly every app for an unrelated reason is left out, and the
rule says which and why: `gethostuuid`, which SQLite calls, is one. Such a finding names no company and is
graded `contains`: the app is able to do this. Whether it does, when, and
whether anything leaves the device is not in a file. Some of these are in
every app of a kind: every window switcher lists windows, and many Node
programs list network interfaces. On Android, what an app can reach of the
device is reported through the permissions it declares, and no rule of this
kind searches a DEX file.
Each rule looks for an SDK in every place it can leave a mark, as far as the
SDK exists for that platform: its Android manifest entries, classes and
endpoint strings; its npm package and the literals that survive bundling;
its framework folder, Objective-C or Swift class names and endpoint strings
in a Mac binary; the tracking domains its privacy manifest declares. Every
token is taken from the SDK as its vendor publishes it, and the source is
cited in the rule (`rules/core/sdk/`). `exposure rules show` lists the pack.

## Measured on real apps

The collectors are tested against real apps that are pinned by hash and never
stored in this repository (`tests/fixtures/README.md`,
`tests/fixtures/real-apps.txt`).

- **Electron.** Logseq 2.0.2 reports Sentry and PostHog, both from
  `js/main.js` inside its archive and neither among the 280 npm packages the
  archive lists. Bitwarden desktop 2026.10.4 and Obsidian 1.15.1 name no
  company. What they report is the updaters they ship, which are components:
  Squirrel, which is part of Electron on macOS and so in every Electron app,
  and in Bitwarden also electron-updater.
- **macOS.** NetNewsWire 7.2.1's update feed, on `ranchero.com`, is first
  party. Maccy 2.8.0's, on `raw.githubusercontent.com`, is GitHub's and so
  Microsoft's: a third party, and not counted. App Center in AltTab 11.10.2
  is a third party to it, in categories that are not counted.
- **Android.** Bitwarden 2026.9.1's Play build reports five Google SDKs
  (Crashlytics, Installations, Cloud Messaging, DataTransport and Play
  Billing), each from two or three independent witnesses. Its F-Droid build
  and NewPipe 0.29.3 report no SDK.
- **Access.** On the Mac this was built on, the 16 installed apps gave 102
  access claims: 14 of them may access the camera and the microphone, 7 may
  control other apps, 5 are sandboxed. Each claim matched what `plutil` and
  `codesign -d --entitlements -` show for the same app.
