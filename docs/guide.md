# Guide: every way to use exposure

The short version is in the [README](../README.md). Every option is in
[commands](commands.md).

| You want to | Use |
|---|---|
| [Check every app on your Mac](#check-every-app-on-your-mac) | `exposure scan` |
| [Check one app, before or after installing it](#check-one-app-before-or-after-installing-it) | `exposure scan` and the app's path |
| [See which companies an app contacted, and who answers under its own domain](#see-which-companies-an-app-contacted-and-who-answers-under-its-own-domain) | `--app-cache` |
| [See which kinds of data those requests carried](#see-which-kinds-of-data-the-requests-carried) | `--app-cache`; `--show-titles` for the page titles. **Next release** |
| [See what an app set up outside itself](#see-what-an-app-set-up-outside-itself) | `--installed-items` |
| [Check browser extensions](#check-browser-extensions) | `exposure scan`, or an extension's path |
| [Scan an Android app](#scan-an-android-app) | `exposure scan` and the `.apk` or `.aab` file |
| [Get JSON for scripts, and fail a CI build on a new tracker](#get-json-for-scripts-and-fail-a-ci-build-on-a-new-tracker) | `--json`, `--fail-on` |
| [Compare two scans](#compare-two-scans) | `exposure diff` |

Each way below gives the exact command, what it printed when it was run for
this page, and what you get. No app in them is from a real person's
computer. Where an example needs an app, it is one of these:

- a public build that the tests pin by its hash: Logseq 2.0.2 for macOS, and
  Bitwarden 2026.9.1 for Android in its Google Play and F-Droid builds
  ([`tests/fixtures/README.md`](../tests/fixtures/README.md) has where each
  comes from);
- the made-up apps in [`tests/fixtures`](../tests/fixtures);
- *Notes*, a made-up app on a made-up account, which the test suite builds
  in a temporary folder
  ([`crates/xs-cli/tests/hidden.rs`](../crates/xs-cli/tests/hidden.rs)).

In the output, `~` stands for the home folder, which `exposure` prints in
full. The commands were run from a script and not in a terminal, so the
output is plain text, and where a report went to the default place it says
`Open it with:`. In a terminal the table is coloured, the report opens by
itself, and that line reads `It is open in your browser.`

## Check every app on your Mac

```console
$ exposure scan
```

On macOS, with no path, a scan:

- reads the apps in `/Applications` and `~/Applications`, and the extensions
  in your browser profiles. Apple's own apps in `/System/Applications` are
  read only if you name that folder. It also reads what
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
exposure: scanned 2 apps and 1 browser extension (9 files, 6116 bytes): 8 claims, 1 coverage note
exposure: headline: 0 companies at contacts or above, 1 company at contains, 1 app with a third-party channel
exposure: scope: the paths given and nothing else; the installed-app folders were not searched
exposure: not read: what the scanned apps set up outside their bundles to be started without being opened (--installed-items reads it); the HTTP cache each scanned app keeps in your home folder (--app-cache reads it); the scripts of 1 browser extension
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
  - the scripts of 1 browser extension
  - 1 coverage note: what the scan set aside or could not interpret, each in the
    report with its reason

Your report: ~/Library/Application Support/exposure/report.html
Open it with: open ~/'Library/Application Support/exposure/report.html'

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
- **The table** is what was found, app by app. Under each
  app are the companies whose code or servers were found in it, and for each
  thing found its category, its grade and its confidence ([Reading the
  report](report.md)). An app or extension with permissions has a
  line that counts and names them, and `Not read` says what the scan left out
  and which option reads it, if one does. On a Mac with many apps the table lists the five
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
  ([what they count](report.md)).

## Check one app, before or after installing it

Give the app's path. Before you install an app, that is the app inside the
disk image, or in the folder you downloaded it to; afterwards it is in
`/Applications`. A scan only reads the app's files. It never starts the app.
When a path is given, only that path is scanned.

```console
$ exposure scan Logseq.app
```

prints the same parts as above for that one app, and writes and opens the
report. To look without writing a report or opening
anything, add `--table-only`: it prints the whole table and nothing else. Here
the app is Logseq 2.0.2, in the current folder:

```console
$ exposure scan --table-only Logseq.app
App
  Company
    What was found    Category         Grade, confidence

Logseq 2.0.2 (macOS app)
  PostHog Inc.
    PostHog           Analytics        contains, medium
  Functional Software, Inc. (Sentry)
    Sentry            Crash reporting  contains, medium
  Code that can inspect the device
    Network interface listing          contains, low
  No company named
    electron-updater  Component        contains, high
    Squirrel          Component        contains, high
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

## See which companies an app contacted, and who answers under its own domain

Electron apps, and other apps built on Chromium, keep an
HTTP cache in your home folder. With `--app-cache` a scan also reads who
answered each request that is stored there. This output is what `main`
prints. The lines under `Sift`, from `The 2 requests` to `none was sent`, are
in the **next release**: 0.3.0 does not print them, and words two other lines
a little differently.

```console
$ exposure scan Applications/Notes.app --app-cache --html notes.html
exposure: scanned 1 app (3 files, 1221 bytes): 10 claims, 2 coverage notes
exposure: headline: 0 companies at contacts or above, 0 companies at contains, 0 apps with a third-party channel
exposure: scope: the paths given and nothing else; the installed-app folders were not searched
exposure: looked for: the HTTP cache each scanned app keeps in your home folder, under ~/Library/Application Support or in the app's container, to read of each cached answer the host, the shape of the path, the names of the query parameters and whether each was filled, the day of the request, the DNS aliases and the names on the certificate; never a page, a cookie or a header, and no value of a parameter is kept; a host is kept only if a rule names it or it is under a domain of the app's own, and the others are counted
exposure: not read: what the scanned apps set up outside their bundles to be started without being opened (--installed-items reads it)
exposure: app caches: read 5 entries of 1 app
exposure: app caches: 1 other host in 1 cache that no rule names for a cache: counted, and not listed
exposure: beside the headline: 2 companies with a recorded connection, in categories the headline does not count
exposure: cache: 0 apps unchanged since an earlier scan and not read again, 1 app read

App
  Company
    What was found       Category                 Grade, confidence

Notes 3.1.0 (macOS app)
  Sift Science, Inc.
    Sift                 Fraud and bot detection  contacts, high
      The 2 requests of this kind in the cache carried:
        Account ID                  2 of 2
        Partner's user ID           0 of 2
        Session ID                  2 of 2
        Browser ID                  2 of 2
        Page title                  0 of 2 (sent empty in 2)
        Page address                2 of 2
        Page's host name            2 of 2
        Address of the page before  0 of 2
      And 12 of 15 kinds of data about the device and the browser: Browser name
      and version; Plugins and file types; Language; Time zone; Screen and
      window; Display and accessibility settings; Operating system; Processor
      and memory; Touch support; Graphics card; Drawing, sound and arithmetic
      tests; Storage and cookies allowed.
      First request: 2026-12-28. Last request: 2026-12-30 (days in UTC).
      Not explained by the rule: up to 2 fields of a request.
      A cache keeps only some of the requests an app made, so none found here
      does not prove that none was sent.
  FingerprintJS, Inc.
    Fingerprint          Fraud and bot detection  contains, medium
  Amazon Web Services, Inc.
    Amazon Web Services  Content delivery         contacts, high
  Behind a first-party name
    s-cdn.example.com                             contacts, high
      Answered by Sift Science, Inc. under the name b-0.hexagon-cdn.com, with a
      certificate for b-0.hexagon-cdn.com (Sift Science, Inc.).
    status.example.com                            contacts, high
      Answered under the name hosted.example.org. Who runs example.org is not
      known to this report: it may be the publisher's own.
  Code that can inspect the device
    Hardware identifier lookup                    contains, high
    Input monitoring outside the app              contains, medium
    Network interface listing                     contains, medium
    Open window listing                           contains, medium
    Screen capture                                contains, medium

contains: the app ships the code; that does not show that it runs.
contacts: the app's cache has an answer from there, which a web page shown in
  the app may have asked for; by itself not what was sent.
Confidence is how direct the evidence is: high, medium or low.

Not read
  - what the scanned apps set up outside their bundles to be started without
    being opened (--installed-items reads it)
  - 1 other host in 1 cache that no rule names for a cache: counted, and not
    listed
  - 2 coverage notes: what the scan set aside or could not interpret, each in
    the report with its reason

Your report: notes.html
```

From this come findings at the grade `contacts`, which means a connection
was recorded, and the rows under **Behind a first-party name**: a host of
the app's own, the other name that answered for it, and who is behind that
name. In the report the same finding is called **Third party behind a
first-party name**:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/finding-dark.webp">
  <img src="images/finding-light.webp" width="480" alt="The evidence of one finding. The app's own host is s-cdn.example.com. It answered with a certificate for b-0.hexagon-cdn.com, issued to Sift Science, Inc., in 2 cached answers.">
</picture>

<sub>The first record of its evidence, in the report of the made-up app.</sub>

Read it like this. The app asked for `s-cdn.example.com`, a host under its
publisher's own domain. The server that answered has another name,
`b-0.hexagon-cdn.com`, and a certificate issued to Sift Science, Inc., a
fraud-detection company. Both are quoted as the proof, and the step to take
names the app's own host, because that is the name a blocker has to match.
When the other name is under a domain no rule lists, the report says
**Another domain behind a first-party name** and names nobody: it may be the
publisher's own.

Of each cached answer the scan reads the host, the shape of the path, the
names of the query parameters and whether each was filled, the day of the
request, the DNS aliases, and the name and organization on the certificate.
It never reads a page, a cookie or a header. It looks at the value of a
parameter only to see whether it is empty, and keeps none (0.3.0 does not
look at it, nor at the day). A host that no rule names for a cache and that is
not under a domain of the app's own, which its app id spells or its code
signature names, is counted and never listed. The option is off
unless you give it, because a cache says what you did with an app, which an
app's files do not. Details: [An app's own HTTP cache](scanning.md#an-apps-own-http-cache).

## See which kinds of data the requests carried

**Next release.** For a service whose rule explains the fields of its
requests, `--app-cache` also says what the cached requests carried, as in the
lines under `Sift` above: in how many of them each kind of data was filled,
in how many its field was sent empty, and the days of the first and the last
request. What each field means is taken from the company's own public script,
which the rule cites; a field the script does not explain is counted and not
guessed at. Today one rule does this: Sift's.

Read it with two things in mind. The lines say what the requests carried,
not what the company does with it. And a cache keeps only some of the
requests an app made, so `0 of 2` does not prove that none was sent.

The report never has the values themselves, only the counts. To see the page
titles those requests carried, on your own screen:

```sh
exposure scan /Applications/YourApp.app --app-cache --show-titles
```

It prints a warning first, because a title can name a private chat or
document: check what is shown before you share a screenshot. It shows titles
and no other value, puts them in no report and no file, and refuses to run
when its output is not a terminal. Details: [What the requests
carried](scanning.md#what-the-requests-carried).

## See what an app set up outside itself

An app can leave things outside its own folder that start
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
    What was found  Category                 Grade, confidence

Notes 3.1.0 (macOS app)
  FingerprintJS, Inc.
    Fingerprint     Fraud and bot detection  contains, medium
  Code that can inspect the device
    Hardware identifier lookup               contains, high
    Input monitoring outside the app         contains, medium
    Network interface listing                contains, medium
    Open window listing                      contains, medium
    Screen capture                           contains, medium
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
that name a program, an app or an extension are read. Details: [What an app set up outside its bundle](scanning.md#what-an-app-set-up-outside-its-bundle).

The folders these files are in belong to the Mac and not to the made-up
account, so this one command also looked at the real `/Library` of the
machine it ran on. Nothing there names Notes. One of the two coverage notes
comes from there: a folder under `/Library/Application Support` that macOS
does not let a scan look into, which the report says instead of passing it
off as empty.

## Check browser extensions

`exposure scan` with no path already reads the extensions in every profile
of Chrome, Edge, Brave, Arc, Dia, Vivaldi, Chromium and Firefox. To check
extensions by path, name a Firefox `.xpi` file, a Chromium
`<id>/<version>` folder, or a folder of them:

```console
$ exposure scan tests/fixtures/browser/Extensions tests/fixtures/browser/addon@example.org.xpi
exposure: scanned 0 apps and 3 browser extensions (4 files, 1436 bytes): 9 claims, 3 coverage notes
exposure: headline: 0 companies at contacts or above, 0 companies at contains, 0 apps with a third-party channel
exposure: scope: the paths given and nothing else; the installed-app folders were not searched
exposure: not read: the scripts of 3 browser extensions
exposure: cache: 0 apps unchanged since an earlier scan and not read again, 0 apps read

Example Proxy 0.9.1 (Firefox extension)
  Permissions: 5 (Browsing history, Every website, Network requests and 2 more)

Example Helper 2.1.0 (Chromium-family browser extension)
  Permissions: 4 (Clipboard, reading; Cookies; Every website; Open tabs)

No finding in 1 other browser extension.

Not read
  - the scripts of 3 browser extensions
  - 3 coverage notes: what the scan set aside or could not interpret, each in
    the report with its reason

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

Only each extension's `manifest.json` is read (and, when its name refers to
one, its message catalogue): never your history, cookies, bookmarks, saved
logins or pages. The report says what the browser allows an extension to do,
not what the extension does.

## Scan an Android app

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

## Get JSON for scripts, and fail a CI build on a new tracker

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

`--no-table` keeps the table of findings out of the build log.

A condition is `headline` (a finding that counts in the headline),
`category:ID` such as `category:analytics`, or `company:ID` such as
`company:google`; `exposure rules show` lists the ids. It can be given more
than once. The findings are plain JSON:

```console
$ jq -r '.claims[] | select(.type == "channel") | [.grade, .confidence, .object.name, .company // "-", .category] | @tsv' logseq.json
contains	low	Network interface listing	-	device_inspection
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

## Compare two scans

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
that a difference may come from the rules rather than from the apps. In the
next release it also says when the two scans did not read the same things,
such as when only one of them had `--app-cache`, or when only one of them
could not look into a folder or read a browser's extensions, and which one.
It is a warning: the findings listed and the exit status stay the same. The
document has it as `same_reads`. A report from 0.3.0 or older does not say
which folders its scan could not look into, so those are not compared with it.

## What it finds

| Finding | Example | Where it comes from |
|---|---|---|
| **SDKs and the companies behind them**, per app | PostHog (analytics), in Logseq, owned by PostHog | Framework folders, linked libraries, Objective-C class names and binary literals on macOS; npm packages and bundled script literals in Electron apps; manifest entries, DEX classes and strings in Android packages |
| **Hosts an app declares** | An update feed on `ranchero.com`, first party to NetNewsWire | `SUFeedURL` in `Info.plist`; tracking domains in privacy manifests |
| **What each app may access** | Camera, microphone, location, contacts, files, other apps | Usage descriptions and entitlements on macOS; `uses-permission` on Android |
| **Browser extensions with powerful permissions** | May read and change data on every website you visit; may read your browsing history | `manifest.json` of every extension in your Chrome, Edge, Brave, Arc, Dia, Vivaldi, Chromium and Firefox profiles |
| **Fraud, bot-detection and device-fingerprinting services** | Sift, Fingerprint, DataDome, hCaptcha: services that collect what tells one device from another | The same markers as any SDK; with `--app-cache`, the hosts the app's own HTTP cache holds an answer from, and the DNS aliases stored with those answers |
| **A third party behind a first-party name** | `s-cdn.example.com`, a host under the app publisher's own domain, answered by a server of Sift Science, Inc. | With `--app-cache`: the DNS alias the app's own HTTP cache stored for that host, and the certificate when it agrees |
| **Code that can inspect the device** | Input monitoring outside the app, screen capture, hardware identifiers, listing running programs and open windows | The names of the system functions a binary or native module imports, npm packages, and names in Electron scripts. Reported as what the app is able to do, with no company |
| **What an app set up outside its bundle** | A job that starts one of its programs at login; a file in a browser's folder that lets two extensions start one | Job files in the `LaunchAgents` and `LaunchDaemons` folders, helper tools, login items, and Native Messaging manifests in the folders of browsers |

The built-in rule pack has 102 rules: 70 SDKs and services across analytics,
advertising, attribution, profiling, session replay, crash reporting, customer
messaging and fraud and bot detection; 18 delivery networks and hosting
platforms, so that one that answers for an app's host is named as that; and 14
kinds of code that can inspect the device ([full
list](scanning.md#the-built-in-rule-pack)). How the last four rows came
about, and what they cannot show: [Hidden modules](hidden-modules.md).
