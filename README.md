# exposure-scanner

**See whose code is inside your apps.**

`exposure` reads the apps on your computer and tells you which companies'
code each one ships, what each app may access and what you can do about it,
with the evidence behind every finding. It runs on your own machine: it sends
nothing anywhere, and it neither changes nor runs what it scans.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.png">
  <img src="docs/images/report-light.png" width="720" alt="The top of an exposure report for the test apps of this repository: the section What needs your attention, with how many findings there are and the first entries of the checklist, each with its priority and the first step to take.">
</picture>

<sub>A real report, for the made-up test apps in this repository. The whole
of it is on the [sample page](https://adityaakr.github.io/exposure-scanner/sample/).</sub>

```console
$ brew tap Adityaakr/exposure-scanner https://github.com/Adityaakr/exposure-scanner
$ brew install adityaakr/exposure-scanner/exposure
$ exposure scan
```

On a Mac with [Homebrew](https://brew.sh), paste these three lines into
Terminal (it is in Applications > Utilities), one at a time. The first two
build `exposure` from its source, which takes a minute or two; from the next
release they download a ready-made binary instead, in seconds. The third
reads the apps in your Applications folders and the extensions in your
browsers, prints what it found and what needs your attention first, writes
the full report and opens it in your browser. There is no account and
nothing to set up. Without Homebrew, see [Install](#install).
[What it prints](#check-every-app-on-your-mac) is shown below.

**Using it from a script or in CI?** Go to
[JSON and CI gates](#get-json-for-scripts-and-fail-a-ci-build-on-a-new-tracker)
and [comparing two scans](#compare-two-scans).

**Asking an AI agent to run it for you?** Point it at [AGENTS.md](AGENTS.md).

[![ci](https://github.com/Adityaakr/exposure-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Adityaakr/exposure-scanner/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)

> [!IMPORTANT]
> **This project is under active development.** The current release is
> v0.2.0, from source only (see the [changelog](CHANGELOG.md)): Homebrew
> builds it for you with one command.
> Commands, the report format and its output may still change between
> versions. Suggestions, bug reports and contributions are welcome: open an
> [issue](https://github.com/Adityaakr/exposure-scanner/issues) or read
> [CONTRIBUTING.md](CONTRIBUTING.md) to get started.

> [!NOTE]
> **Next release.** This page describes `main`. What is marked like this is
> on `main` and not in v0.2.0, the version the two `brew` lines install:
>
> - the table of findings a scan prints, with `--table-only` and
>   `--no-table`, and the `not read` line;
> - `--app-cache`, with the grade `contacts` and the finding "Third party
>   behind a first-party name";
> - `--installed-items`, and what an app set up outside its bundle;
> - the rules for fraud and bot detection, for delivery networks and for
>   code that can inspect the device;
> - `exposure` with nothing after it, which says how to start;
> - ready-made binaries: v0.2.0 is source only, and the release after it is
>   the first that Homebrew and [`install.sh`](install.sh) install without
>   building ([Install](#install)).
>
> `brew install --HEAD adityaakr/exposure-scanner/exposure` builds `main`
> instead. Everything else works in v0.2.0. It has 48 rules where `main` has
> 89, so for the same app it can print fewer findings than this page shows,
> and it prints where the report is and what needs your attention first
> without the table before them.

## Contents

- [Ways to use it](#ways-to-use-it)
- [What it is](#what-it-is)
- [What it finds](#what-it-finds)
- [Reading the report](#reading-the-report)
- [What is read, and what is never read](#what-is-read-and-what-is-never-read)
- [Limits: what a device-side scan cannot see](#limits-what-a-device-side-scan-cannot-see)
- [Install](#install)
- [Command reference](#command-reference)
- [Platforms](#platforms)
- [How it works](#how-it-works)
- [Architecture](#architecture)
- [Rule packs](#rule-packs)
- [Testing](#testing)
- [Releases and verifying a build](#releases-and-verifying-a-build)
- [Licences and data sources](#licences-and-data-sources)
- [Contributing](#contributing)
- [Acknowledgements](#acknowledgements)

## Ways to use it

| You want to | Use | In v0.2.0 |
|---|---|---|
| [Check every app on your Mac](#check-every-app-on-your-mac) | `exposure scan` | Yes |
| [Check one app, before or after installing it](#check-one-app-before-or-after-installing-it) | `exposure scan` and the app's path | Yes; `--table-only` is in the next release |
| [See which companies an app contacted, and who answers under its own domain](#see-which-companies-an-app-contacted-and-who-answers-under-its-own-domain) | `--app-cache` | Next release |
| [See what an app set up outside itself](#see-what-an-app-set-up-outside-itself) | `--installed-items` | Next release |
| [Check browser extensions](#check-browser-extensions) | `exposure scan`, or an extension's path | Yes |
| [Scan an Android app](#scan-an-android-app) | `exposure scan` and the `.apk` or `.aab` file | Yes |
| [Get JSON for scripts, and fail a CI build on a new tracker](#get-json-for-scripts-and-fail-a-ci-build-on-a-new-tracker) | `--json`, `--fail-on` | Yes |
| [Compare two scans](#compare-two-scans) | `exposure diff` | Yes |

Each way below gives the exact command, what it printed when it was run for
this page, and what you get. No app in them is from a real person's
computer. Where an example needs an app, it is one of these:

- a public build that the tests pin by its hash: Logseq 2.0.2 for macOS, and
  Bitwarden 2026.9.1 for Android in its Google Play and F-Droid builds
  ([`tests/fixtures/README.md`](tests/fixtures/README.md) has where each
  comes from);
- the made-up apps in [`tests/fixtures`](tests/fixtures);
- *Notes*, a made-up app on a made-up account, which the test suite builds
  in a temporary folder
  ([`crates/xs-cli/tests/hidden.rs`](crates/xs-cli/tests/hidden.rs)).

In the output, `~` stands for the home folder, which `exposure` prints in
full. The commands were run from a script and not in a terminal, so the
output is plain text, and where a report went to the default place it says
`Open it with:`. In a terminal the table is coloured, the report opens by
itself, and that line reads `It is open in your browser.`

### Check every app on your Mac

```console
$ exposure scan
```

On macOS, with no path, a scan:

- reads the apps in `/Applications` and `~/Applications`, and the extensions
  in your browser profiles. Apple's own apps in `/System/Applications` are
  read only if you name that folder. **Next release.** It also reads what
  those apps set up outside their bundles to be started without being opened;
- prints what it found, then where the report is and what needs your
  attention first;
- writes the report to
  `~/Library/Application Support/exposure/report.html`, in a folder only you
  can read, replacing the report of the scan before, and opens it in your
  browser.

Nothing is sent anywhere and nothing on your Mac is changed: the report says
what you can do, and you decide. The next scan is quick, because an app that
has not changed is not read again.

What a scan prints has the same parts whatever it scans. Here they are for
the made-up test apps and the test browser extension of this repository,
scanned from a clone, where a scan of a Mac has your own:

```console
$ exposure scan tests/fixtures/macos tests/fixtures/browser
exposure: scanned 2 apps and 1 browser extension (9 files, 6116 bytes): 8 claims, 0 coverage notes
exposure: headline: 0 companies at contacts or above, 1 company at contains, 1 app with a third-party channel
exposure: scope: the paths given and nothing else; the installed-app folders were not searched
exposure: not read: what the scanned apps set up outside their bundles to be started without being opened (--installed-items reads it); the HTTP cache each scanned app keeps in your home folder (--app-cache reads it)
exposure: cache: 0 apps unchanged since an earlier scan and not read again, 2 apps read

App
  Company
    What was found  Category         Grade, confidence

ElectronSkeleton 1.0.0 (macOS app)
  PostHog Inc.
    PostHog         Analytics        contains, medium
  Functional Software, Inc. (Sentry)
    Sentry          Crash reporting  contains, high

Skeleton 1.0.0 (macOS app)
  Functional Software, Inc. (Sentry)
    Sentry          Crash reporting  contains, high

Example Proxy 0.9.1 (Firefox extension)
  Permissions: 5 (Browsing history, Every website, Network requests and 2 more)

contains: the app ships the code; that does not show that it runs.
Confidence is how direct the evidence is: high, medium or low.

Not read
  - what the scanned apps set up outside their bundles to be started without
    being opened (--installed-items reads it)
  - the HTTP cache each scanned app keeps in your home folder (--app-cache reads
    it)

Your report: ~/Library/Application Support/exposure/report.html
Open it with: open '~/Library/Application Support/exposure/report.html'

Scanned 2 apps and 1 browser extension.

What needs your attention first (2 of 3 things you can do):

  1. [High] PostHog
       Analytics by PostHog Inc., in ElectronSkeleton. Found as text in the
       app's code (one kind of evidence), not as a name read from a table the
       app declares.
       Block app.posthog.com, eu.i.posthog.com, i.posthog.com and
       us.i.posthog.com with an outbound firewall such as LuLu (free) or Little
       Snitch.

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

1 more entry in the report, under What you can do.

The headline counts:
  1 company whose code the scanned apps ship, in advertising, analytics and the like
  1 app with code or an endpoint of a company other than their publisher

The report has every step and the evidence behind each finding. It lists apps
you use, so keep it private.
```

- **The lines that start with `exposure:`** are progress lines, on standard
  error: how much was read, the headline counts, where the scan looked and
  what it did not read. They name no app.
- **Next release.** **The table** is what was found, app by app. Under each
  app are the companies whose code or servers were found in it, and for each
  thing found its category, its grade and its confidence ([Reading the
  report](#reading-the-report)). An app or extension with permissions has a
  line that counts and names them, and `Not read` says what the scan left out
  and which option reads it. On a Mac with many apps the table lists the five
  apps and extensions with the most to look at, and at most six findings of
  each, and says how many more are in the report; `exposure scan --table-only`
  prints all of them. It is coloured in a terminal and plain text in a pipe or
  a file, and `NO_COLOR` turns the colour off. `--no-table` leaves the table
  out.
- **`Your report:`** is where the full report is: one HTML file, with the
  evidence behind every finding.
- **What needs your attention first** is the start of the report's
  checklist: at most five entries, each with the first step you can take.
- **The headline counts** are three numbers and no score
  ([what they count](#reading-the-report)).

### Check one app, before or after installing it

Give the app's path. Before you install an app, that is the app inside the
disk image, or in the folder you downloaded it to; afterwards it is in
`/Applications`. A scan only reads the app's files. It never starts the app.
When a path is given, only that path is scanned.

```console
$ exposure scan Logseq.app
```

prints the same parts as above for that one app, and writes and opens the
report. **Next release.** To look without writing a report or opening
anything, add `--table-only`: it prints the whole table and nothing else. Here
the app is Logseq 2.0.2, in the current folder:

```console
$ exposure scan --table-only Logseq.app
App
  Company
    What was found     Category                  Grade, confidence

Logseq 2.0.2 (macOS app)
  PostHog Inc.
    PostHog            Analytics                 contains, medium
  Functional Software, Inc. (Sentry)
    Sentry             Crash reporting           contains, medium
  Code that can inspect the device
    Network interface and nearby device listing  contains, low
  No company named
    electron-updater   Component                 contains, high
    Squirrel           Component                 contains, high
  Permissions: 4 (Bluetooth, Camera, Microphone, System audio)

contains: the app ships the code; that does not show that it runs.
Confidence is how direct the evidence is: high, medium or low.

Not read
  - what the scanned apps set up outside their bundles to be started without
    being opened (--installed-items reads it)
  - the HTTP cache each scanned app keeps in your home folder (--app-cache reads
    it)
```

This build of Logseq ships PostHog's analytics code and Sentry's crash
reporting. The grade `contains` says the code is in the app, not that it
ran; `medium` says it was found as text in the app's code, and `low` that it
was found inside a dependency. The app may ask for four permissions, and the
two things a scan of a path reads only on request are listed as not read:
the next two ways ask for them.

### See which companies an app contacted, and who answers under its own domain

**Next release.** Electron apps, and other apps built on Chromium, keep an
HTTP cache in your home folder. With `--app-cache` a scan also reads who
answered each request that is stored there:

```console
$ exposure scan Applications/Notes.app --app-cache --html notes.html
exposure: scanned 1 app (3 files, 1221 bytes): 10 claims, 1 coverage note
exposure: headline: 0 companies at contacts or above, 0 companies at contains, 0 apps with a third-party channel
exposure: scope: the paths given and nothing else; the installed-app folders were not searched
exposure: also read: the HTTP cache each scanned app keeps in your home folder, under ~/Library/Application Support or in the app's container: of each cached answer the host, the shape of the path, the names of the query parameters, the DNS aliases and the names on the certificate, and never a page, a cookie, a header or the value of a parameter; a host is kept only if a rule names it or it is under the app's own domain
exposure: not read: what the scanned apps set up outside their bundles to be started without being opened (--installed-items reads it)
exposure: app caches: read 5 entries of 1 app
exposure: beside the headline: 2 companies with a recorded connection, in categories the headline does not count
exposure: cache: 0 apps unchanged since an earlier scan and not read again, 1 app read

App
  Company
    What was found       Category                  Grade, confidence

Notes 3.1.0 (macOS app)
  Sift Science, Inc.
    Sift                 Fraud and bot detection   contacts, high
  FingerprintJS, Inc.
    Fingerprint          Fraud and bot detection   contains, medium
  Amazon Web Services, Inc.
    Amazon Web Services  Content delivery          contacts, high
  Behind a first-party name
    s-cdn.example.com                              contacts, high
      Answered by Sift Science, Inc. under the name b-0.hexagon-cdn.com, with a
      certificate for b-0.hexagon-cdn.com (Sift Science, Inc.).
    status.example.com                             contacts, high
      Answered under the name hosted.example.org. Who runs example.org is not
      known to this report: it may be the publisher's own.
  Code that can inspect the device
    Hardware identifier lookup                     contains, high
    Installed app and running process listing      contains, medium
    Keyboard and mouse monitoring outside the app  contains, medium
    Network interface and nearby device listing    contains, medium
    Screen capture                                 contains, medium

contains: the app ships the code; that does not show that it runs.
contacts: the app's cache holds an answer from there; not what was sent.
Confidence is how direct the evidence is: high, medium or low.

Not read
  - what the scanned apps set up outside their bundles to be started without
    being opened (--installed-items reads it)
  - 1 coverage note: what the scan set aside or could not interpret, each in the
    report with its reason

Your report: notes.html
```

From this come findings at the grade `contacts`, which means a connection
was recorded, and the rows under **Behind a first-party name**: a host of
the app's own, the other name that answered for it, and who is behind that
name. In the report the same finding is called **Third party behind a
first-party name**:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/finding-dark.png">
  <img src="docs/images/finding-light.png" width="720" alt="One finding of a report with its proof open: hexagon-cdn.com, a third party behind a first-party name, at the grade contacts. The steps name the app's own host, s-cdn.example.com, and the two evidence records quote the certificate for b-0.hexagon-cdn.com (Sift Science, Inc.) and the DNS alias b-0.hexagon-cdn.com.">
</picture>

<sub>From `notes.html`, the report the command above wrote for the made-up
app.</sub>

Read it like this. The app asked for `s-cdn.example.com`, a host under its
publisher's own domain. The server that answered has another name,
`b-0.hexagon-cdn.com`, and a certificate issued to Sift Science, Inc., a
fraud-detection company. Both are quoted as the proof, and the step to take
names the app's own host, because that is the name a blocker has to match.
When the other name is under a domain no rule lists, the report says
**Another domain behind a first-party name** and names nobody: it may be the
publisher's own.

Of each cached answer the scan reads the host, the shape of the path, the
names of the query parameters, the DNS aliases, and the name and
organization on the certificate. It never reads a page, a cookie, a header
or the value of a parameter, and a host that no rule names and that is not
under the app's own domain is counted and forgotten. The option is off
unless you give it, because a cache says what you did with an app, which an
app's files do not. Details: [An app's own HTTP cache](docs/scanning.md#an-apps-own-http-cache).

### See what an app set up outside itself

**Next release.** An app can leave things outside its own folder that start
it, or part of it, without you opening it: a job that runs at login, a helper
tool, or a file in a browser's folder that lets browser extensions start one
of its programs. A scan with no path reads these for every app it finds. With
a path, ask for it with `--installed-items`:

```console
$ exposure scan Applications/Notes.app --installed-items --json notes.json
exposure: scanned 1 app (3 files, 1221 bytes): 8 claims, 2 coverage notes
exposure: headline: 0 companies at contacts or above, 0 companies at contains, 0 apps with a third-party channel
exposure: scope: the paths given and nothing else; the installed-app folders were not searched
exposure: also read: what the scanned apps set up outside their bundles to be started without being opened: the job files in ~/Library/LaunchAgents, /Library/LaunchAgents and /Library/LaunchDaemons, the helper tools in /Library/PrivilegedHelperTools, and the Native Messaging manifests in the folders of browsers, of each only the keys that name a program, an app or an extension
exposure: not read: the HTTP cache each scanned app keeps in your home folder (--app-cache reads it)
exposure: cache: 0 apps unchanged since an earlier scan and not read again, 1 app read

App
  Company
    What was found       Category                  Grade, confidence

Notes 3.1.0 (macOS app)
  FingerprintJS, Inc.
    Fingerprint          Fraud and bot detection   contains, medium
  Code that can inspect the device
    Hardware identifier lookup                     contains, high
    Installed app and running process listing      contains, medium
    Keyboard and mouse monitoring outside the app  contains, medium
    Network interface and nearby device listing    contains, medium
    Screen capture                                 contains, medium
  Permissions: 2 (Background program at login, Link to browser extensions)

contains: the app ships the code; that does not show that it runs.
Confidence is how direct the evidence is: high, medium or low.

Not read
  - the HTTP cache each scanned app keeps in your home folder (--app-cache reads
    it)
  - 2 coverage notes: what the scan set aside or could not interpret, each in
    the report with its reason

JSON report: notes.json
$ jq -r '.evidence[] | select(.collector == "macos.installed_items" and .kind == "edge") | .proof | [.token, .where, .example, .state // "-"] | @tsv' notes.json
NativeMessagingHosts	Library/Application Support/Google/Chrome/NativeMessagingHosts/com.example.notes.bridge.json	ponmlkjihgfedcbaponmlkjihgfedcba	extension_absent
NativeMessagingHosts	Library/Application Support/Google/Chrome/NativeMessagingHosts/com.example.notes.bridge.json	abcdefghijklmnopabcdefghijklmnop	extension_installed
LaunchAgents	Library/LaunchAgents/com.example.notes.agent.plist	Contents/Helpers/notes-agent	-
```

Each is a finding about what the app may do, such as "Background program at
login" or "Link to browser extensions": the table counts and names them on
the app's `Permissions` line, and the report has one entry for each. It
names no company. The second command prints the proof behind them: the kind of
folder, the file (from your home folder on), what the file names, and, for
an extension a browser file lets in, whether that extension is installed
(`-` for a job file, which lets in no extension). Of each file only the keys
that name a program, an app or an extension are read. Details: [What an app set up outside its bundle](docs/scanning.md#what-an-app-set-up-outside-its-bundle).

The folders these files are in belong to the Mac and not to the made-up
account, so this one command also looked at the real `/Library` of the
machine it ran on. Nothing there names Notes. One of the two coverage notes
comes from there: a folder under `/Library/Application Support` that macOS
does not let a scan look into, which the report says instead of passing it
off as empty.

### Check browser extensions

`exposure scan` with no path already reads the extensions in every profile
of Chrome, Edge, Brave, Arc, Dia, Vivaldi, Chromium and Firefox. To check
extensions by path, name a Firefox `.xpi` file, a Chromium
`<id>/<version>` folder, or a folder of them:

```console
$ exposure scan tests/fixtures/browser/Extensions tests/fixtures/browser/addon@example.org.xpi
exposure: scanned 0 apps and 3 browser extensions (4 files, 1436 bytes): 9 claims, 0 coverage notes
exposure: headline: 0 companies at contacts or above, 0 companies at contains, 0 apps with a third-party channel
exposure: scope: the paths given and nothing else; the installed-app folders were not searched
exposure: cache: 0 apps unchanged since an earlier scan and not read again, 0 apps read

Example Proxy 0.9.1 (Firefox extension)
  Permissions: 5 (Browsing history, Every website, Network requests and 2 more)

Example Helper 2.1.0 (Chromium-family browser extension)
  Permissions: 4 (Clipboard, reading; Cookies; Every website; Open tabs)

No finding in 1 other browser extension.

Your report: ~/Library/Application Support/exposure/report.html
Open it with: open '~/Library/Application Support/exposure/report.html'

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

Only each extension's `manifest.json` is read (and, when its name refers to
one, its message catalogue): never your history, cookies, bookmarks, saved
logins or pages. The report says what the browser allows an extension to do,
not what the extension does.

### Scan an Android app

An `.apk` file, or an app bundle (`.aab`, the form uploaded to Google Play),
is scanned by its path on any system. Nothing is installed and no phone is
needed. Here it is the Google Play build of Bitwarden 2026.9.1:

```console
$ exposure scan bitwarden-play.apk --json play.json
exposure: scanned 1 app (1 file, 138066716 bytes): 10 claims, 0 coverage notes
exposure: headline: 0 companies at contacts or above, 0 companies at contains, 0 apps with a third-party channel
exposure: scope: the paths given and nothing else; the installed-app folders were not searched
exposure: beside the headline: 5 SDKs of 1 company in the Android apps, in categories the headline does not count
exposure: cache: 0 apps unchanged since an earlier scan and not read again, 1 app read

App
  Company
    What was found               Category                  Grade, confidence

Bitwarden 2026.9.1 (Android app)
  Google LLC
    Firebase Cloud Messaging     Push messaging            contains, high
    Firebase Crashlytics         Crash reporting           contains, high
    Firebase Installations       Installation identifiers  contains, high
    Google DataTransport         Telemetry transport       contains, high
    Google Play Billing Library  Payments                  contains, high
  Permissions: 5 (Camera, Face or fingerprint unlock, Local network and 2 more)

contains: the app ships the code; that does not show that it runs.
Confidence is how direct the evidence is: high, medium or low.

JSON report: play.json
```

The five rows are the SDKs the package ships, all Google's, and the last
line of the app is what it may ask Android for. None of the five is in a
category the headline counts, which is what the `beside the headline` line
says. With `--json FILE` or `--html FILE` the report goes to that file and
nowhere else, and the line under the table says where it is.

### Get JSON for scripts, and fail a CI build on a new tracker

`--json FILE` writes the report a program reads: every finding, and every
evidence record it cites. `--fail-on CONDITION` makes the scan exit with
status 3 when a finding meets the condition, after the report is written, so
a CI job that scans the build it is about to ship fails when the build ships
what the condition names:

```console
$ exposure scan Logseq.app --no-table --json logseq.json --fail-on headline
exposure: scanned 1 app (20 files, 438244046 bytes): 9 claims, 0 coverage notes
exposure: headline: 0 companies at contacts or above, 1 company at contains, 1 app with a third-party channel
exposure: scope: the paths given and nothing else; the installed-app folders were not searched
exposure: not read: what the scanned apps set up outside their bundles to be started without being opened (--installed-items reads it); the HTTP cache each scanned app keeps in your home folder (--app-cache reads it)
exposure: cache: 0 apps unchanged since an earlier scan and not read again, 1 app read
exposure: fail-on headline: met by 1 finding in 1 app
exposure: fail-on: a condition was met, so the exit status is 3
$ echo $?
3
```

**Next release.** `--no-table` keeps the table of findings out of the build log.
v0.2.0 prints no table and does not know the option, so leave it out there.

A condition is `headline` (a finding that counts in the headline),
`category:ID` such as `category:analytics`, or `company:ID` such as
`company:google`; `exposure rules show` lists the ids. It can be given more
than once. The findings are plain JSON:

```console
$ jq -r '.claims[] | select(.type == "channel") | [.grade, .confidence, .object.name, .company // "-", .category] | @tsv' logseq.json
contains	low	Network interface and nearby device listing	-	device_inspection
contains	high	electron-updater	-	component
contains	medium	PostHog	posthog	analytics
contains	medium	Sentry	sentry	crash_reporting
contains	high	Squirrel	-	component
$ jq -c '.claims[] | select(.object.name == "PostHog") | {grade, confidence, company, category, headline, party}' logseq.json
{"grade":"contains","confidence":"medium","company":"posthog","category":"analytics","headline":true,"party":"third"}
$ exposure scan Logseq.app --json - 2>/dev/null | jq -c .headline
{"apps_third_party":1,"companies_contacts":0,"companies_contains":1}
$ exposure report logseq.json --html logseq.html
```

PostHog is analytics, so it counts in the headline. Sentry is crash
reporting: it is in the report and not in the counts. The last command
writes the HTML report again from the saved JSON, without reading the app
again, and prints nothing.

To fail a build only on what is **new** since the last release, compare two
reports with `exposure diff` and give it the same option: the next way.

### Compare two scans

`exposure diff OLD NEW` compares two JSON reports: two builds of one app, one
app before and after an update, or your Mac on two days. An app is followed
from one report to the other by its platform and app id, and each finding by
its claim `key`, so the comparison says what was added, what is gone and
what changed grade. Here `play.json` is the scan of Bitwarden's Google Play
build from above, and `fdroid.json` the scan of its F-Droid build:

```console
$ exposure scan bitwarden-fdroid.apk --no-table --json fdroid.json
exposure: scanned 1 app (1 file, 91578509 bytes): 5 claims, 0 coverage notes
exposure: headline: 0 companies at contacts or above, 0 companies at contains, 0 apps with a third-party channel
exposure: scope: the paths given and nothing else; the installed-app folders were not searched
exposure: cache: 0 apps unchanged since an earlier scan and not read again, 1 app read
$ exposure diff fdroid.json play.json --fail-on company:google
Bitwarden (Android, com.x8bit.bitwarden), 2026.9.1
  + Firebase Cloud Messaging (Push messaging, Google LLC): contains
  + Firebase Crashlytics (Crash reporting, Google LLC): contains
  + Firebase Installations (Installation identifiers, Google LLC): contains
  + Google DataTransport (Telemetry transport, Google LLC): contains
  + Google Play Billing Library (Payments, Google LLC): contains

5 findings added, 0 findings removed, 0 findings changed grade, in 1 of 1 app.
exposure: fail-on company:google: met by 5 new findings in 1 app
exposure: fail-on company:google:   Firebase Cloud Messaging (Push messaging, Google LLC) in Bitwarden (Android, com.x8bit.bitwarden): added
exposure: fail-on company:google:   Firebase Crashlytics (Crash reporting, Google LLC) in Bitwarden (Android, com.x8bit.bitwarden): added
exposure: fail-on company:google:   Firebase Installations (Installation identifiers, Google LLC) in Bitwarden (Android, com.x8bit.bitwarden): added
exposure: fail-on company:google:   Google DataTransport (Telemetry transport, Google LLC) in Bitwarden (Android, com.x8bit.bitwarden): added
exposure: fail-on company:google:   Google Play Billing Library (Payments, Google LLC) in Bitwarden (Android, com.x8bit.bitwarden): added
exposure: fail-on: a condition was met, so the exit status is 3
$ echo $?
3
```

With `--fail-on`, only the findings that newly meet the condition are
checked: those `NEW` adds, and those that meet it in `NEW` but did not in
`OLD`. `--json FILE` writes the comparison as a document as well
(`exposure-diff/1`); with `--json -` it is all that goes to standard output.
When the two reports were made with different rule packs, the summary says
that a difference may come from the rules rather than from the apps.

## What it is

Apps ship code from analytics, advertising, attribution and session-replay
companies. Each of those SDKs is a channel from the app to a company you may
never have heard of, and nothing on your computer lists them.

`exposure` is a command-line tool that reads the apps already on your disk,
recognises third-party SDKs by literal markers they cannot avoid leaving,
maps each one to the company that owns it, and writes a report in which every
statement links to a record you can check by hand.

- **Evidence, not guesses.** Each finding carries a grade that says how
  strong its evidence is, and cites the raw records it rests on: the marker,
  the file, the table, how often.
- **Local and inert.** A scan reads files. It executes nothing it scans,
  changes no app, and contains no network code at all. All it writes is the
  report and a private cache, so that the next scan reads only the apps that
  changed.
- **Reproducible.** The same apps and the same rule pack give the same
  report, byte for byte, on any machine and with any number of threads.

## What it finds

| Finding | Example | Where it comes from |
|---|---|---|
| **SDKs and the companies behind them**, per app | PostHog (analytics), in Logseq, owned by PostHog | Framework folders, linked libraries, Objective-C class names and binary literals on macOS; npm packages and bundled script literals in Electron apps; manifest entries, DEX classes and strings in Android packages |
| **Hosts an app declares** | An update feed on `ranchero.com`, first party to NetNewsWire | `SUFeedURL` in `Info.plist`; tracking domains in privacy manifests |
| **What each app may access** | Camera, microphone, location, contacts, files, other apps | Usage descriptions and entitlements on macOS; `uses-permission` on Android |
| **Browser extensions with powerful permissions** | May read and change data on every website you visit; may read your browsing history | `manifest.json` of every extension in your Chrome, Edge, Brave, Arc, Dia, Vivaldi, Chromium and Firefox profiles |
| **Fraud, bot-detection and device-fingerprinting services** | Sift, Fingerprint, DataDome, hCaptcha: services that collect what tells one device from another | The same markers as any SDK; with `--app-cache`, the hosts the app's own HTTP cache holds an answer from, and the DNS aliases stored with those answers |
| **A third party behind a first-party name** | `s-cdn.example.com`, a host under the app publisher's own domain, answered by a server of Sift Science, Inc. | With `--app-cache`: the DNS alias and the certificate the app's own HTTP cache stored for that host |
| **Code that can inspect the device** | Keyboard and mouse monitoring outside the app, screen capture, hardware identifiers, listing other apps and windows | The names of the system functions a binary or native module imports, npm packages, and names in Electron scripts. Reported as what the app is able to do, with no company |
| **What an app set up outside its bundle** | A job that starts one of its programs at login; a file in a browser's folder that lets two extensions start one | Job files in the `LaunchAgents` and `LaunchDaemons` folders, helper tools, login items, and Native Messaging manifests in the folders of browsers |

The built-in rule pack has 89 rules: 63 SDKs and services across analytics,
advertising, attribution, profiling, session replay, crash reporting, customer
messaging and fraud and bot detection; 18 delivery networks and hosting
platforms, so that an app's own server behind one is named as that; and 8
kinds of code that can inspect the device ([full
list](docs/scanning.md#the-built-in-rule-pack)). How the last four rows came
about, and what they cannot show: [Hidden modules](docs/hidden-modules.md).
**Next release.** The last four rows, and the rules for fraud and bot
detection, for delivery networks and for code that can inspect the device, are
not in v0.2.0, which has 48 rules.

## Reading the report

| In the report | What it tells you |
|---|---|
| Grade `contains` (in words: ships) | The app ships the code: a class, a package, a framework or an endpoint literal is in its files. It proves presence, not use |
| Grade `contacts` (contacted) | A connection was recorded: the HTTP cache the app keeps holds an answer from there. Reported only with `--app-cache`, in the next release. It shows that the service was reached, not what was sent |
| Grade `declares` | The app's own files name the endpoint, such as an update feed, or a tracking domain in a privacy manifest |
| Grade `requested` | For what an app may access, such as the camera, your files or a job at login: the app asks for it. Whether you allowed it is not read |
| Confidence | How direct the best evidence is: `high` for a name read from a table the app declares, `medium` for text found in the app's code or a binary, `low` for text inside a dependency or a resource |
| Proof | Every finding cites its evidence records: the marker that was found, the file or table it was found in, and how often. In the HTML report they are under each finding; in JSON, each id under `evidence` is a record in the same file |
| Coverage note | Something the scan could not read or did not understand, with the reason, such as `skipped`, `unreadable` or `unrecognized`, `compiled_script`. It is never passed off as "nothing found" |
| Headline | Three counts and no score. They count findings in five categories only, listed below |

Every finding is a **claim** with a **grade**. A claim takes the highest grade
its evidence supports, and new evidence can raise a grade but never lower it.

| Grade | In words | Means | Status |
|---|---|---|---|
| `declares` | declares | The app's own files name the endpoint, such as an update feed or a tracking domain in a privacy manifest | Reported now |
| `contains` | ships | The app ships the SDK's code: a class, package, framework or endpoint literal | Reported now |
| `contacts` | contacted | A connection was recorded: the HTTP cache an app keeps holds an answer from there | Reported now, with `--app-cache` (next release) |
| `confirmed` | confirmed | The receiver lists the sender, or a payload was inspected | Milestone 4 |

What an app may access has its own ladder: `requested` (the app asks for it;
reported now), `granted` and `used` (later milestones). The two ladders are
never joined: "ships an analytics SDK" and "may access the camera" never
become "sends pictures to an analytics company".

> [!NOTE]
> `contains` proves presence, not use. An app can ship code it never calls,
> or code of a service that has been retired. Only `contacts` shows that a
> service was reached, and it shows no more than that: not what was sent.

**The headline is three counts, and there is no score:** companies at
`contacts` or above, companies at `contains`, and apps with at least one
third-party channel.

| Counted | Not counted |
|---|---|
| Claims that name a company, in five categories: advertising, analytics, attribution, profiling, session replay | Crash reporting, push delivery, payments and billing, customer messaging, fraud and bot detection, delivery networks, a third party behind a first-party name, update feeds, declared tracking domains no rule names, components (libraries with no company, such as updaters), code that can inspect the device, unmapped hosts, and every access claim |

Each claim says whether it counts in its `headline` field, so the numbers can
be recounted from the claims. A host under no domain the rule pack lists is
**unmapped**: it is shown as itself, nobody is named as its owner, and it is
counted nowhere.

The HTML report opens with **What needs your attention**: the few entries of
its **What you can do** checklist that matter most, each in one sentence with
its first step. The whole checklist follows, and every finding has its steps
too: an app's own opt-out where its publisher documents one;
hosts to block with an outbound firewall such as LuLu or Little Snitch, given
only for the counted categories, declared tracking domains, fraud and bot
detection, and a third party behind a first-party name, for which the host
to block is the app's own; the
**System Settings > Privacy & Security** pane, or the Android
**Settings > Apps** page, of each permission; and how to narrow or remove a
browser extension. The scanner applies none of it. What holds for one app or
one SDK is data in `rules/core/fixes.toml` (see
[`rules/README.md`](rules/README.md#fixes)).

Details: [Reading the report](docs/report.md), including how the company, the
app's vendor and first or third party are decided.

## What is read, and what is never read

| | What a scan reads | What it never reads or does |
|---|---|---|
| An app | Its files, each once and in bounded windows: the parts that name code, such as binary headers, class tables, manifests, archives and scripts | It runs nothing, follows no symbolic link inside an app and extracts nothing to disk |
| Browser extensions | Each extension's `manifest.json`, and the message catalogue its name refers to | Your history, cookies, bookmarks, saved logins, preferences and pages |
| What an app set up outside its bundle (a scan with no path, or `--installed-items`) | Job files in the `LaunchAgents` and `LaunchDaemons` folders, helper tools, and Native Messaging manifests in the folders of browsers: only the keys that name a program, an app or an extension | A file that names no scanned app is passed over |
| An app's own HTTP cache (only with `--app-cache`) | Of each cached answer: the host, the shape of the path, the names of the query parameters, the DNS aliases, and the name and organization on the certificate | A page, a cookie, a header or the value of a parameter. A host that no rule names and that is not under the app's own domain is counted and forgotten |
| The network | Nothing: the binary has no network code | |
| What is written | The report, and a private results cache, both readable by their owner only | Nothing else, and nothing in any app |

**Next release.** The rows about what an app set up outside its bundle and
about an app's own HTTP cache; v0.2.0 reads neither. How each of these is
enforced:

A tool that reads the list of apps you use has to be safer than the apps it
reports on. These are enforced by mechanism and checked in CI, not left to
discipline.

| Guarantee | How it is enforced |
|---|---|
| **Local only.** Nothing leaves the machine. | There is no network code. `cargo deny` bans every crate that can open a socket; CI checks that the binary imports no socket function and runs a scan in a network namespace with no interfaces, under `strace`, and under a macOS sandbox that denies the network. |
| **Read only.** A scan changes no app and executes nothing. | Collectors only open files for reading. Symbolic links inside an app are never followed. Nothing is extracted to disk. Of a browser profile, only the extensions are opened: their manifests, and Firefox add-on archives; of a browser's folder, also the Native Messaging manifests, and whether an extension such a manifest names has a folder there. Of an app's HTTP cache, and only with `--app-cache`, the address and the stored description of each answer are read, never the answer. The one process `exposure` starts is macOS's opener for the report it has just written, after the scan, in a terminal, unless `--no-open`; elsewhere it starts none. |
| **Deterministic.** Same evidence, rule pack and scope, same bytes. | Derivation and rendering live in `no_std` crates that cannot read a clock, a file or the environment. Records hold paths inside an app, and for what an app keeps outside its bundle a path from your home folder or from the system's `Library` on; never the path of your home folder or of an app. The HTML report holds no date, no device name and no path you gave. |
| **Minimal storage.** | Only two things are written: the report (the file you name, or `report.html` in a private folder), and the results cache. Both are readable by their owner only, in folders only the owner can open. The cache holds the same records the report shows, no paths and no file lists; it can be deleted at any time and is off with `--no-cache`. |
| **Rules are data.** | A rule is a literal and a boundary from a fixed list: no regular expressions, no scripts. The scanner only loads a pack whose signature verifies against a key built into the binary. |

## Limits: what a device-side scan cannot see

A report is only as complete as what a device can show. It cannot see:

- **What happens on servers.** What a company forwards to others from its own
  servers never touches the device.
- **What is inside encrypted traffic.** TLS hides the payload; the current
  build observes no traffic at all. With `--app-cache` it reads what an app's
  own HTTP cache stored about the answers it got, which is who answered and
  never what was said.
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
[Hidden modules](docs/hidden-modules.md#what-is-not-covered).

## Install

`exposure` is one file of about 4 MB that needs nothing installed beside it.
There are three ways to get it. Only the first and the last work for
v0.2.0, the current release, which is source only; from the release after
it, the first two install a ready-made binary, with no compiler.

**With Homebrew**, on macOS (Apple silicon is the first supported platform)
or Linux:

```console
$ brew tap Adityaakr/exposure-scanner https://github.com/Adityaakr/exposure-scanner
$ brew install adityaakr/exposure-scanner/exposure
```

The repository is its own tap: the formula is
[`Formula/exposure.rb`](Formula/exposure.rb). For v0.2.0 it builds
`exposure` from the source of the release with `cargo install --locked`, so
the build takes a minute or two; Homebrew brings the Rust compiler for it.
On a Mac, Homebrew builds from source only with up-to-date Command Line
Tools (`xcode-select --install`, or Software Update).

- **Next release.** The same two lines then download the binary the release
  carries for your machine and are done in seconds, with no compiler and
  whatever the age of your Command Line Tools: macOS 11 or later on Apple
  silicon or Intel, and Linux on x86-64 or arm64. Homebrew still builds
  from source on a machine there is no binary for, and when you ask it to
  with `--build-from-source`.
- The full name, `adityaakr/exposure-scanner/exposure`, is what Homebrew 7
  asks for: it trusts the tap on that install. `brew install exposure` works
  once the tap is trusted, with `brew trust adityaakr/exposure-scanner`, and
  on older versions of Homebrew without that step.
- `brew upgrade` installs a new release once the formula names it.
  `brew install --HEAD adityaakr/exposure-scanner/exposure` builds the
  latest commit on `main` instead.

**Without Homebrew** (next release: v0.2.0 carries neither binaries nor
the installer), on macOS or Linux:

```console
$ curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/Adityaakr/exposure-scanner/releases/latest/download/install.sh
$ less install.sh
$ sh install.sh
```

[`install.sh`](install.sh) is short, so that you can read it before you run
it. It works out which binary your machine needs, downloads that archive
and the release's `SHA256SUMS` from this repository's releases over HTTPS,
stops unless the archive matches its SHA-256, and copies `exposure` to
`~/.local/bin` and the licences to `~/.local/share/doc/exposure`. It prints
each of those steps. It never asks for a password or uses `sudo`, changes
no shell profile, and writes nowhere else; if `~/.local/bin` is not on your
`PATH`, it tells you the line to add and leaves adding it to you.
`sh install.sh --version X.Y.Z` installs that release and `--to DIR` puts
the binary in another folder. To remove it, delete the file and the folder.

The same in one line, for those who would rather not read the script first:
`curl --proto '=https' --tlsv1.2 -fsSL https://github.com/Adityaakr/exposure-scanner/releases/latest/download/install.sh | sh`.
A script that arrives cut short does nothing, because nothing in it runs
before its last line. Know what the checksum does and does not tell you: it
comes from the same release as the binary, so it catches a damaged or
swapped download, not a release that was itself tampered with. For that,
[build the release again](#releases-and-verifying-a-build) and compare.

**By hand** (next release), which is all the installer does:

```console
$ curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/Adityaakr/exposure-scanner/releases/download/vX.Y.Z/exposure-X.Y.Z-aarch64-apple-darwin.tar.gz
$ curl --proto '=https' --tlsv1.2 -fsSLO https://github.com/Adityaakr/exposure-scanner/releases/download/vX.Y.Z/SHA256SUMS
$ shasum -a 256 --check --ignore-missing SHA256SUMS
exposure-X.Y.Z-aarch64-apple-darwin.tar.gz: OK
$ tar -xzf exposure-X.Y.Z-aarch64-apple-darwin.tar.gz
$ ./exposure-X.Y.Z-aarch64-apple-darwin/exposure --version
```

| Machine | Archive |
|---|---|
| macOS on Apple silicon | `exposure-X.Y.Z-aarch64-apple-darwin.tar.gz` |
| macOS on Intel | `exposure-X.Y.Z-x86_64-apple-darwin.tar.gz` |
| Linux on x86-64 | `exposure-X.Y.Z-x86_64-unknown-linux-musl.tar.gz` |
| Linux on arm64 | `exposure-X.Y.Z-aarch64-unknown-linux-musl.tar.gz` |

On Linux, `sha256sum --check --ignore-missing SHA256SUMS` does the check.
The archive holds `exposure` and the licences; put the binary anywhere on
your `PATH`. The Mac binaries are not signed with an Apple developer
identity or notarized. A file fetched with `curl`, as above, runs as it is;
one downloaded with a browser may be held back by macOS as coming from an
unidentified developer.

**With cargo**, from source:

1. On a Mac, install Apple's command-line tools, which hold the linker and
   `git`:

   ```console
   $ xcode-select --install
   ```

2. Install Rust 1.97 or later with [rustup](https://rustup.rs):

   ```console
   $ curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   $ source "$HOME/.cargo/env"
   ```

   If Rust is already installed, `rustup update stable` brings it up to date.

3. Install `exposure`:

   ```console
   $ cargo install --git https://github.com/Adityaakr/exposure-scanner --locked exposure
   ```

   `--locked` builds with the exact dependency versions the project tests.
   The build takes a minute or two, and puts `exposure` in `~/.cargo/bin`.
   To install the release tag rather than the latest commit, add
   `--tag v0.2.0`.

To build from a clone instead, `cargo build --release --package exposure`
gives `target/release/exposure`; the clone's
[`rust-toolchain.toml`](rust-toolchain.toml) pins the exact toolchain.

## Command reference

```
exposure scan [PATH...] [--html FILE] [--json FILE] [--no-open] [--threads N] [--no-cache]
              [--installed-items] [--app-cache] [--no-table | --table-only]
              [--fail-on CONDITION]...
                                                    scan apps, extensions, or folders of them
exposure report FILE [--html FILE] [--json FILE] [--fail-on CONDITION]...
                                                    derive the report again from saved evidence
exposure diff OLD NEW [--json FILE] [--fail-on CONDITION]...
                                                    compare two JSON reports, app by app
exposure rules show                                 list the built-in rule pack, its categories
                                                    and its companies
exposure rules verify PACK --sig SIGNATURE          check a signed pack file offline
exposure --help | --version
```

`exposure` with nothing after it prints a few lines on how to start: the
command that scans this Mac, what that command reads and writes, and where
the full help is. It reads nothing and ends with status 0 (next release:
v0.2.0 prints an error and the whole help, with status 2). An option with
no command before it is still a mistake, with status 2.

| Option | Effect |
|---|---|
| `PATH` | A macOS `.app` bundle, an Android `.apk` file or app bundle (`.aab`), a browser extension (a Firefox `.xpi` file, or a Chromium `<id>/<version>` folder), or a folder, searched for all of them (never inside a bundle). When any `PATH` is given, only the `PATH`s are scanned. |
| `--html FILE` | Write the report for reading: one self-contained page, grouped by company. |
| `--json FILE` | Write the report a program reads, which `exposure report` can render again. A `FILE` of `-` is standard output. Report files are created readable by their owner only, because the list of apps a person uses is sensitive in itself. |
| `--no-open` | Do not open the report in the browser. |
| `--no-table` | **Next release.** Do not print the findings table. |
| `--table-only` | **Next release.** Print the findings table and nothing else: the whole of it, every app and every finding, with no progress lines and no checklist. The report is not opened, and with neither `--html` nor `--json` none is written. |
| `--threads N` | Worker threads. Default: one per core. The report does not depend on it. |
| `--no-cache` | Read every app again, and neither use nor keep the results cache. |
| `--installed-items` | **Next release.** With a `PATH`: also read what the apps at the `PATH`s set up outside their bundles to be started without being opened, as a scan without a `PATH` does. |
| `--app-cache` | **Next release.** Also read the HTTP cache each scanned app keeps in your home folder, as Electron apps do. It shows which hosts the app has contacted on this Mac, and finds a host under the app's own domain that another company answers for. Off unless given: see below. |
| `--fail-on CONDITION` | Exit with status 3 when a finding meets `CONDITION`, after the reports are written: `headline` (a finding that counts in the headline), `category:ID` (such as `category:analytics`) or `company:ID` (such as `company:google`). `exposure rules show` lists the ids. Can be given more than once; any match fails. For `diff`, only the findings that newly meet it are checked: those `NEW` adds, and those that meet it in `NEW` but did not in `OLD`, such as a finding of the app's own vendor that moves from `declares` to `contains`. The summary on standard error names each such finding, its app and company, and why it is new: added, a grade change, now third-party, now counted in the headline, a new category or another company, so a finding the comparison does not list is still named. |

| Exit status | Means |
|---|---|
| 0 | Done, and no `--fail-on` condition was met |
| 1 | An error, such as a file that cannot be read or written, or a `--fail-on` id the rule pack does not have |
| 2 | A command line that is not understood |
| 3 | Done, and a `--fail-on` condition was met |

**With neither `--html` nor `--json`,** a scan writes the HTML report to
`report.html` in a folder only you can read (`~/Library/Application
Support/exposure` on macOS; `$XDG_DATA_HOME/exposure`, else
`~/.local/share/exposure`, elsewhere), replacing the one before. It prints the
report's path, the headline counts and the first five entries of the "What
you can do" checklist, and when it runs in a terminal it opens the report in
your default browser. For scripts, `--json -` puts the JSON report on
standard output instead, as `exposure report` does by default.

**Next release.** **Every scan prints its findings as a table** on standard
output, before it says where the report is: app by app, each company with what
was found of it, its category, its grade and its confidence; then the hosts of
the app's own that a name under another domain answers for, with that name and
who is behind it; the code that can inspect the device; how many permissions
the app asks for; and what the scan did not read. The table fits 80 columns
and lists the five apps and browser extensions with the most to look at, with
at most six findings of each, and says how many more the report has;
`--table-only` prints all of it and nothing else, and `--no-table` leaves it
out. It is coloured only when standard output is a terminal, and not when
`NO_COLOR` is set or `TERM` is `dumb`. When a report goes to standard output
the table is not printed, so a program that reads the report there reads
nothing else. [docs/report.md](docs/report.md#the-table-in-the-terminal)
describes every line of it.

The summary on standard error ends with a scope line that says where the scan
looked; it names no app and no path. Apple's own apps in
`/System/Applications` are not scanned unless you name that folder.

**Browser extensions.** Only each extension's `manifest.json` (and, when its
name refers to one, its message catalogue) is read: never your history,
cookies, bookmarks, saved logins or pages. Each powerful permission becomes
an access claim such as "may read and change data on every website you
visit", which names no company and is not counted in the headline.

**What an app set up outside its bundle.** **Next release.** A scan without a
`PATH` also reads the job files in `~/Library/LaunchAgents`,
`/Library/LaunchAgents` and `/Library/LaunchDaemons`, the helper tools in
`/Library/PrivilegedHelperTools`, and the Native Messaging manifests in the
folders of browsers. Of each file only the keys that name a program, an app or
an extension are read, and a file that names no scanned app is passed over.
What an app ships in its bundle to be registered the same way is read with the
bundle. Each becomes an access claim, such as "Background program at login" or
"Link to browser extensions", which names no company. For a manifest the
report lists the extensions it lets in, and says for each whether the browser
is used on this account and whether the extension is installed. With a `PATH`,
these folders are read only with `--installed-items`.

**An app's own HTTP cache (`--app-cache`).** **Next release.** Electron and
other Chromium-based apps keep an HTTP cache: the `Cache_Data` folders under
`~/Library/Application Support/<the app's name or id>`, and under
`~/Library/Containers` for a sandboxed app. A folder that two scanned apps
declare the name of is read for neither, and the report says so. With
`--app-cache` the scan reads, of each cached answer, the host, the shape of
the path (numbers and identifiers taken out), the names of the query
parameters, the DNS aliases and the name and organization on the certificate.
It never reads a page, a cookie, a header or the value of a parameter. A host
is kept in the report only if a rule names it or it is under the app's own
domain; every other host is counted and forgotten. From this come findings at
grade `contacts`, and the finding "Third party behind a first-party name". It
is off unless given, because a cache says what you did with an app, which an
app's files do not.

**The results cache.** A scan keeps what it found in each app, one file per
app, readable by its owner only, in `~/Library/Caches/exposure` on macOS (or
`$XDG_CACHE_HOME/exposure`, else `~/.cache/exposure`). An app whose files
look exactly as they did, scanned by the same build with the same rule pack,
is not read again: a scan of 16 installed apps drops from 1.4 s to 0.10 s.
The report is the same with the cache and without it, byte for byte. The
folder can be deleted at any time, and a scan run as root does not use it.

A path that does not exist is refused before anything is read. After that, an
app that cannot be read never stops the scan: it is reported as a coverage
note (`skipped`, `unreadable`, `over_budget`, ...), never as "nothing found".

**Android.** An app is shown under the name its label points at, read from
the package's resource table, rather than its package id. App bundles
(`.aab`), the form uploaded to Google Play, are scanned like the APKs they
stand for.

Details: [What a scan reads](docs/scanning.md).

## Platforms

| Platform | Status |
|---|---|
| macOS on Apple silicon | First supported platform. Installed apps are found automatically. Tested in CI on merges and nightly. |
| Linux | The CI platform for the portable core: every check runs there on every change. Scans the paths you name. |
| Android packages (`.apk`) and app bundles (`.aab`) | Scanned by path on any OS. |
| Browser extensions | Chromium-family browsers and Firefox: found automatically in your profiles on macOS, scanned by path elsewhere. |
| Phones, iOS exports, browser history | Milestone 2. |
| Windows | Not planned yet. |

The milestones, and what the first one holds part by part:
[Roadmap](docs/roadmap.md).

## How it works

```mermaid
flowchart LR
    A["Apps on disk<br/>.app bundles, Electron apps,<br/>.apk and .aab files, browser extensions"] --> COL
    subgraph COL["Collectors (read only)"]
        direction TB
        M["macOS: Mach-O, Info.plist,<br/>code signature, privacy manifests"]
        EL["Electron: asar archive,<br/>npm packages, scripts"]
        AN["Android: zip, DEX, manifest,<br/>resource table (APK and bundle)"]
        BX["Browser extensions:<br/>manifest.json"]
    end
    RP[("Signed rule pack<br/>89 rules, company map")] --> MT
    COL --> MT["Matchers<br/>literal tokens with boundaries"]
    MT --> EV[("Evidence set<br/>records keyed by SHA-256")]
    COL -- "permissions, declared hosts" --> EV
    CA[("Results cache<br/>private, deletable")] -. "unchanged apps<br/>are not read again" .-> EV
    EV --> RS["Resolver<br/>company, vendor, party, grade"]
    RP --> RS
    RS --> CL[("Claims")]
    CL --> REP["Report<br/>HTML and JSON"]
```

1. **Collect.** Collectors find the apps, read every file once in bounded
   windows, hash it, and parse the parts that name code: binary headers,
   class tables, manifests, archives. Each parser takes a byte slice and stops
   at fixed budgets. An app that has not changed since the last scan is not
   read again: its records come from a private results cache.
2. **Match.** Matchers compiled from the rule pack look for literal tokens,
   each with a boundary rule, and record every hit as an evidence record.
   Controls such as scope labels, a breadth guard and distinct-token minimums
   keep coincidental hits out.
3. **Resolve.** Pure functions turn evidence into claims: which company
   operates the SDK, who publishes the app, whether the channel is first or
   third party, and the highest grade the evidence supports.
4. **Report.** The claims and every record they cite are written as an HTML
   page grouped by company, a JSON document, or both. The page holds no
   script and loads nothing, so it stays inert whatever an app's names
   contain.

Everything before the evidence set touches the file system; everything after
it is a pure function. That split is enforced by the crate layout (see
[Architecture](#architecture)).

## Architecture

One Cargo workspace. Only `xs-collect` opens files; the crates that derive
and render are `no_std`, so they cannot reach a file, a clock or a socket.

```mermaid
flowchart TD
    cli["exposure (crates/xs-cli)<br/>the binary"]
    collect["xs-collect<br/>discovery, reading, scheduling, cache"]
    rules["xs-rules<br/>pack loader, signature check"]
    derive["xs-derive<br/>claims, grades, companies"]
    render["xs-render<br/>JSON document, HTML page,<br/>findings table in the terminal"]
    match["xs-match<br/>matchers, false-positive controls"]
    formats["xs-formats<br/>bounded parsers"]
    model["xs-model<br/>evidence and claim types"]
    cli --> collect & rules & derive & render & match
    collect --> formats & match
    derive --> model
    render --> model
    rules --> model
    match --> model
    collect --> model
```

| Crate | Role | Can use |
|---|---|---|
| `xs-model` | Evidence, claim and pack types; canonical JSON; record ids | `no_std` |
| `xs-formats` | Parsers over byte slices: Mach-O, code signature, property lists, asar, zip, DEX, binary Android XML, extension manifests, HTTP cache entries and certificate names, launchd job files, Native Messaging manifests | std, without file, network, clock or environment APIs |
| `xs-match` | Matchers compiled from a pack; controls against false positives | `no_std` |
| `xs-rules` | Pack loader and signature check; the source compiler behind a tooling-only feature | std, without file access |
| `xs-derive` | Evidence and pack in, claims out | `no_std` |
| `xs-render` | Claims and evidence in, report out: the JSON document, the HTML page and the findings table a scan prints in the terminal | `no_std` |
| `xs-collect` | Discovery, scheduling, reading and the results cache; the only crate that opens files | std |
| `exposure` | The command-line binary | std |
| `xtask` | Developer tooling; never shipped | anything |

A scan of 16 installed apps and 8 browser extensions (10,760 files, 6.85 GB)
takes 1.6 s on 8 threads of an Apple M5, with a peak of 41 MB of memory, and
0.11 s when the cache finds that no app has changed.

Details: [Architecture](docs/architecture.md): the pipeline, file reading,
scheduling, benchmarks, and how each property is enforced.

## Rule packs

A rule is data: lists of literal tokens per kind of witness, tied to one
company and one category. Every token cites a source that shows the literal
in the SDK's own code or its vendor's documentation.

```mermaid
flowchart LR
    S["rules/core/*.toml<br/>(edit these)"] -- "cargo xtask pack compile<br/>lints" --> P["rules/dist/core.pack.json<br/>(canonical JSON)"]
    P -- "cargo xtask pack sign<br/>maintainer key" --> G["core.pack.json.minisig"]
    P --> B["built into the exposure binary,<br/>signature checked on load"]
    G --> B
```

To add or change a rule, follow
[Adding or changing a rule](CONTRIBUTING.md#adding-or-changing-a-rule). The
rule format, the boundaries, the lints and advice on choosing tokens are
in [`rules/README.md`](rules/README.md).

## Testing

"It works" is defined by six properties from the project's specification,
each with an automated test:

- **Finds what is there.** Every token of every rule is planted the way its
  SDK leaves it and scanned through the real collectors:
  359 of 359 plants found for the 89 rules.
- **Does not cry wolf.** 30 real apps pinned by hash are negative controls:
  none may show a channel to another company than its publisher.
- **Deterministic.** The same evidence and rule pack give a byte-identical
  report.
- **Private.** No socket is opened during a scan.
- **Fast.** A cold scan under 60 s, a warm scan under 5 s, memory under
  200 MB.
- **Honest.** Every finding shows its grade and the raw record behind it.

The pass conditions, what each test does, the measured numbers, when each
runs and the commands: [Testing and the six properties](docs/testing.md).

## Releases and verifying a build

Releases are tagged commits of source; [CHANGELOG.md](CHANGELOG.md) lists
what each one changed. v0.2.0 and the releases before it are source only.

**Next release.** From the release after v0.2.0, a release also carries
ready-made binaries for macOS (Apple silicon and Intel) and Linux (x86-64
and arm64, linked statically), a `SHA256SUMS` file, the Homebrew formula
that installs them and the installer. A scanner that reads the list of your
apps is only as credible as the source you can read, so the source stays
the reference and a binary is something you can check against it:

- The [release workflow](.github/workflows/release.yml) builds each binary
  twice from a clean export of the tag, stops unless the two are the same
  byte for byte, runs it over the committed fixtures, and only then attaches
  it. No binary is built or uploaded by hand
  ([docs/releasing.md](docs/releasing.md)).
- `cargo xtask dist --rev vX.Y.Z --target TRIPLE --out DIR` does the same
  build on your machine and prints the SHA-256 of the binary, to compare
  with `shasum -a 256` of the one in the archive you downloaded. Expect
  the same only from the same kind of machine and toolchain as the release
  workflow uses: the toolchain [`rust-toolchain.toml`](rust-toolchain.toml)
  pins, Linux on x86-64 for the x86-64 Linux binary, Linux on arm64 for the
  arm64 one, and for the Mac binaries a Mac on Apple silicon with the same
  version of Apple's command-line tools, whose linker writes the version of
  its SDK into the binary. A binary built on another kind of machine is not
  the same bytes: the x86-64 Linux binary built on a Mac differed from the
  one built on Linux.
- Building from source yourself stays as easy as it was:
  [Install](#install).

Two clean builds of one commit give the same binary, byte for byte.
`cargo xtask repro [REV]` checks it: it exports the commit twice, to two
folders at different paths, builds each in release mode with its own target
folder, and compares the two `exposure` binaries. CI runs it nightly on macOS
and Linux. A build on another machine of the same kind, with the same
operating system and processor, gives the same bytes with the same
toolchain (the one [`rust-toolchain.toml`](rust-toolchain.toml) pins), target
and cargo home folder; `cargo xtask dist` takes the cargo home folder out of
the binary as well. A build made on one kind of machine for another does
not give the bytes of one made there. When Homebrew builds from source it uses its own Rust,
not the pinned one, so that binary is not byte for byte the one these
commands check.

The binary is kept small on purpose. `cargo xtask weight`, which CI runs on
every change, fails when the release binary is over 4.4 MB; today it is
3.5 MB on Apple silicon and at most 4.1 MB on the other machines a release
is built for. The size on each machine, and how many crates the binary is
built from, are in
[docs/testing.md](docs/testing.md#light-to-get-and-to-run).

The [threat model](docs/threat-model.md) says what the scanner protects,
against whom, and where the protection ends. If a report names your app or
your company and you believe a finding is wrong, use the
[dispute form](https://github.com/Adityaakr/exposure-scanner/issues/new?template=dispute.yml);
[docs/disputes.md](docs/disputes.md) says how a dispute is settled.

## Licences and data sources

| What | Licence |
|---|---|
| Code | [Apache-2.0](LICENSE) |
| The project's own rules and company map (`rules/core/`, `rules/dist/`) | [CC BY 4.0](LICENSES/CC-BY-4.0.txt) |
| Signatures converted from Exodus Privacy (`rules/exodus/`, not yet populated) | [ODbL 1.0](LICENSES/ODbL-1.0.txt), kept in a separate file and never merged with other layers |
| The Public Suffix List compiled into the binary | [MPL 2.0](https://mozilla.org/MPL/2.0/) |

Every rule and every company entry is written from the vendor's own source
code, documentation and company pages, and cites them. Entries are not copied
from DuckDuckGo Tracker Radar, Ghostery TrackerDB, Disconnect, the IAB Europe
vendor list or F-Droid's `suss.json`, whose licences do not allow it. See
[`NOTICE`](NOTICE).

## Contributing

Contributions of every size are welcome: a rule for an SDK the pack does not
know, a false positive on a real app, a parser bug, or a clearer sentence in
the docs. Read [CONTRIBUTING.md](CONTRIBUTING.md) for how to build, test and
submit a change, and open an
[issue](https://github.com/Adityaakr/exposure-scanner/issues) to discuss
anything larger first.

## Acknowledgements

- [Exodus Privacy](https://reports.exodus-privacy.eu.org/), whose tracker
  reports showed what static analysis of Android apps can establish, and
  whose caveat this project shares: a signature found in an app is not proof
  that the tracker is active.
- The [Public Suffix List](https://publicsuffix.org/), used to cut host names
  down to their registrable domain.
- The Rust crates this project is built on, among them
  [`aho-corasick`](https://crates.io/crates/aho-corasick),
  [`miniz_oxide`](https://crates.io/crates/miniz_oxide),
  [`plist`](https://crates.io/crates/plist),
  [`psl`](https://crates.io/crates/psl),
  [`minisign-verify`](https://crates.io/crates/minisign-verify),
  [`rayon`](https://crates.io/crates/rayon) and
  [`serde`](https://crates.io/crates/serde).
- The open-source apps used as test fixtures, among them Bitwarden, Logseq,
  NetNewsWire, Maccy, AltTab and NewPipe.
