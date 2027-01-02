# Changelog

All notable changes to `exposure` are listed here. The project follows
[Semantic Versioning](https://semver.org); while the version is 0.x, a minor
version can change commands, the report format or the evidence format.

## 0.4.0 (2027-01-02)

Fewer wrong names, more companies named, and a plain word on what was not
read. The scripts of browser extensions are searched. A list of companies'
hosts names nobody any more. `--app-cache` knows more services, and for one
whose own public script explains the fields of its requests it says which
kinds of data the cached ones carried, in counts and never in values.

Two parts are young. The services `--app-cache` newly names were tried on
made-up caches only. `exposure-live`, the separate live test, is an early
version that was tried on made-up apps only.

### Added

- **Which kinds of data cached requests carried** (`--app-cache`), for Sift
  first: "Account ID 46 of 46, Page title 0 of 46", in the table, the HTML
  report and the JSON report. It tells a field that was sent empty from one
  that was not there, gives the days of the first and the last request from
  the cache's own record, or says that they are unknown, and says how many
  fields are not explained. Each kind has a sentence on what the company's
  code puts there, and its rule cites the script. The grade stays `contacts`,
  and the report says that a cache keeps only some requests, so that none
  found does not prove that none was sent.
- **`--show-titles`**, with `--app-cache`: prints the page titles those
  requests carried on your own screen, after a warning that a title can be
  private. It shows no other value, strips what could drive a terminal, puts
  the titles in no report and no file, and is refused when standard output is
  not a terminal.
- `[[carried]]` in a rule: what the parameters of a vendor's request mean
  ([rules/README.md](rules/README.md)).
- `carried` in the proof of a JSON evidence record: optional, so the schema
  stays `exposure-report/1`.
- **`exposure-live`**, a program of its own beside the scanner, for a
  question no scan of files can answer: does what I give this app leave my
  Mac? It makes a small project with fake secrets, starts the one app you
  name behind a proxy made for the run, and reports which of the fake
  secrets were seen leaving, to which hosts, and how much was sent.
  `exposure-live compare` shows two runs side by side, such as one with the
  app's telemetry on and one with it off. It needs mitmproxy, which you
  install. It is an early version, tried on made-up apps only, and is built
  from source. Programs built with Go 1.26 or older refuse its certificate
  on a Mac: their hosts are listed as not readable, never as clean. What else
  it can never show is in [docs/live-test.md](docs/live-test.md).

  `exposure` itself is unchanged: it still starts nothing it scans, has no
  network code, and does not depend on the new program.
- **What a scan did not read, said where you look.** Three things used to pass
  without a word, or only as a row deep in the report. "Not read" or "Not
  checked" now names them in the terminal and in the HTML report, and each is
  a coverage note in the JSON report
  ([What could not be read](docs/scanning.md#what-could-not-be-read)):
  - a folder the scan was not allowed to look into, inside one it searched.
    It is counted and not named. With `--fail-on`, the scan also says that no
    condition was checked against that part;
  - the app behind a bundle that looks like a launcher, such as Discord's:
    the bundle fetches the app later and keeps it in another folder;
  - the HTTP cache of an app for which none was found.
- **`exposure diff` says when the two scans read different things**, such as
  only one with `--app-cache`, or only one that could not look into a folder
  or read a browser's extensions, and which one it was. A finding could look
  new only because it was not looked for before. The JSON comparison has
  `same_reads`, and for each side `scope` and `also_read`.

- **`--app-cache` names more than fraud services.** Until now only fraud
  and bot-detection services could be found in a cache. 32 more rules name the
  hosts their scripts and beacons use, and seven are new: Google tag and Tag
  Manager, Google Ads and Floodlight, Microsoft Advertising, Microsoft
  Clarity, LinkedIn Insight Tag, Contentsquare, and Google Clearcut, which is
  found in an app's code. An app that shows web pages keeps what those pages
  fetched too, and the report says so. Thirteen rules of companies name no host
  for a cache: SDKs for phones and native apps (App Center, Google Mobile Ads
  and others), a service that only receives POST requests (Aptabase), one with
  no fixed host (Countly), and three whose host also serves something else
  (Braze, Datadog RUM, Google Clearcut). docs/scanning.md lists them.
- **The scripts of browser extensions are read**, and the report names the
  companies whose code they hold. Until now only the manifest was, so an
  extension could ship an analytics service and the report had nothing on it.
  Extensions that block such services hold lists of their hosts: the address
  of any service's script on the web, a host that stands alone or in a pattern
  such as `*://host/*`, and a list of many hosts name nobody ([how](docs/scanning.md#scripts-of-browser-extensions)).
  The scripts are not searched for code that can inspect the device.
- **Matomo** has a rule, and Google Analytics, New Relic and Segment are found
  by more of what their code holds.
- **How many other hosts answered.** Hosts no rule names for a cache are counted, in the
  coverage note `unlisted_host`, and never listed.
- **The publisher's own domains from the app's code signature.** Slack's app
  id spells `tinyspeck.com`, and its signature names `slack.com`. A third
  party behind a host under either is now found. `domains` in the facts of a
  JSON artifact record holds them.

### Changed

- **What `--app-cache` reads.** It used to read the names of query parameters
  and never their values. It now also looks at each value, in memory, to see
  whether it is empty, and reads the day of the request. No value, and no
  length of one, is printed, logged, cached or written. Every place that
  described this says so now, the line a scan prints included.
- **Names of code that can inspect the device say one thing each.** "Network
  interface and nearby device listing" was also said of an app whose code is
  only able to list its own network addresses, "Installed app and running
  process listing" of one whose code is only able to list windows, and
  "Keyboard and mouse monitoring" of one whose code is only able to ask whether
  a key is down. There are now fourteen names in place of eight, one for each
  ability, and each rests on its own markers.
  `sdk/capability-network-scan` is gone. New ids, all `sdk/capability-...`:
  `bluetooth-lookup`, `installed-app-lookup`, `key-state`,
  `local-network-discovery`, `network-interfaces`, `wifi-lookup` and
  `window-list`. Three ids stay under a new name: `input-monitoring` ("Input
  monitoring outside the app"), `process-list` ("Running program listing") and
  `browser-fingerprint` ("Device detail readout in a page"). `exposure diff`
  goes by id: against a report of 0.3.0 a new id shows as added, and an old
  one as removed only when the app has nothing left under it.
- **A delivery network is no longer called the way to the app's own servers.**
  The cache shows the network and not whose server is behind it, which can be
  a tracking service under a name of the publisher's. The report says so.
- **A job file that only names an app** in `AssociatedBundleIdentifiers` is
  reported at medium confidence, with the state `names_app`: any program can
  write such a file.
- **Cloudflare Turnstile is found by the address of its script**, not by its
  host alone. Lists of what a page may load name the host, and so does the
  browser engine inside many apps. The bare host still counts when a file is
  checked for being such a list.
- Findings at low confidence no longer count in the headline.
- `Your report:` and the line about the results cache print `~` for the home
  folder.
- The release binaries are built with full link-time optimisation, which
  leaves out more code that was in them twice. They are 3.6 MB on Apple
  silicon and at most 4.2 MB elsewhere, and would be up to 0.3 MB more
  without it. The limit stays 4.4 MB.
- The core rule pack is version 13.

### Fixed

- **A list of companies' hosts names nobody.** An app that bundles a page
  auditor, whose script holds a catalogue of third parties, was said to ship
  the code of each company in it that the rules know. The same went for a list
  of fraud services in a content policy or an array. Such a script is now
  set aside, and a coverage note, `host_list`, says so. When the text in
  compiled code names that many companies, the note is `names_many`. Both
  say that code that can inspect the device is not reported from such text
  either.
- Apps with the Monaco editor were reported for reading hardware details,
  because the editor ships a list of what a browser offers.
- An app named after the site its code is kept on, such as
  `com.github.someone.app`, no longer counts all of `github.com` as its own.
- A job file whose name holds a line break or a mark that reorders text was
  passed over without a word. So was a data folder, a cache, a job file, a
  manifest or a browser's profile that is a link. Each is now a coverage note,
  and an extension behind such a link is no longer said to be absent.
- An error that quotes a file's name or content can no longer send codes to
  the terminal.
- Characters that show nothing, which can carry text for a program that reads
  the report, are taken out of names and of what an app states. A saved report
  that holds one is refused; scan the app again.
- The fuzz targets, which are never shipped, no longer build on a `serde_json`
  with known advisories, and CI checks them.

## 0.3.0 (2027-01-02)

What a scan misses when it only asks which SDKs an app ships: code that
inspects the device, services that score a device for fraud, and third
parties reached under the app publisher's own name. The study behind it, with
its sources and what is still not covered, is
[docs/hidden-modules.md](docs/hidden-modules.md).

And getting the scanner without building it: this is the first release with
ready-made binaries. Install with Homebrew, or with `install.sh` from the
release ([Install](https://github.com/Adityaakr/exposure-scanner#install)).

What a grade proves is unchanged. `contains` is code in an app's files: it
does not show that the code runs. `contacts`, which this release reports for
the first time, is an answer the app's own cache holds from a host: it shows
that the service was reached, and not what was sent, when or how often.

### Added

- **Ready-made binaries**, attached to the release for macOS on Apple
  silicon and on Intel, and for Linux on x86-64 and on arm64 (linked
  statically), with a `SHA256SUMS` file. The release workflow builds each
  one twice from a clean export of the tag, requires the two to be the same
  byte for byte, and runs it over the committed fixtures before it attaches
  it; `cargo xtask dist` does the same build on your own machine
  ([docs/releasing.md](docs/releasing.md)). Source builds work as before.
- **Homebrew installs the binary**: the formula lists the release's
  binaries as bottles, so `brew install` and `brew upgrade` take seconds
  and need neither a compiler nor up-to-date Command Line Tools. Homebrew
  builds from source, as before, where there is no binary for the machine.
- **`install.sh`**, for people without Homebrew: it downloads the binary
  for the machine from the release, checks it against `SHA256SUMS`, and
  puts it in `~/.local/bin`, without `sudo` and without touching a shell
  profile, saying what it did. The README also gives the same steps by
  hand.
- **`exposure` with nothing after it says how to start**: the command that
  scans this Mac, what it reads and writes, and where the help is. It reads
  nothing and ends with status 0. It used to be an error.
- **A scan prints its findings in the terminal**, as a table within 80
  columns, before it says where the report is: app by app, each company with
  what was found of it, its category, its grade and its confidence; the hosts
  of the app's own that a name under another domain answers for, with that
  name and who is behind it; the code that can inspect the device; how many
  permissions the app asks for; and what the scan did not read. It lists the
  five apps and browser extensions with the most to look at, at most six
  findings of each, and says how many more the report has. Colour is used
  only when standard output is a terminal, and not when `NO_COLOR` is set or
  `TERM` is `dumb`. `--table-only` prints the whole table and nothing else,
  and `--no-table` leaves it out.
- **Fraud, bot-detection and device-fingerprinting services**, as a category
  of their own (`fraud_detection`), beside the headline: Sift, Fingerprint,
  ThreatMetrix, HUMAN (PerimeterX), Arkose Labs, DataDome, Forter, Riskified,
  Sardine, SEON, Incognia, Castle, hCaptcha, reCAPTCHA and Cloudflare
  Turnstile, each under its parent company and each token with its source.
- **`--app-cache`**: also read the HTTP cache an Electron or other
  Chromium-based app keeps in the home folder. Off unless given. Of each
  cached answer the scan reads the host, the shape of the path, the names of
  the query parameters, the DNS aliases and the name and organization on the
  certificate; never a page, a cookie, a header or the value of a parameter.
  A host is kept only if a rule names it or it is under the app's own domain.
  The name of a partition, which can be an account name or an email address,
  is never kept: a report says `<partition>`. An app no cache was found for
  has a coverage note that says so.
  This is the first evidence graded `contacts`.
- **A third party behind a first-party name** (`cloaked_host`): a host under
  the app's own domain that a name under another domain answers for, by a DNS
  alias, or by its certificate when an alias or a rule agrees with it: a
  certificate shared by the customers of a hosting platform is named after any
  one of them, and that one is not named. The report names the app's host, the domain
  that answers, the company when the rule pack lists one, and the proof; when
  it lists none it does not call the domain a third party: it says that who
  runs it is not known and that it may be the publisher's own. Eighteen rules for
  delivery networks and hosting platforms (`content_delivery`) keep an app's
  own server behind one from being reported as hidden.
- **Code that can inspect the device** (`device_inspection`): hardware
  identifiers, system profiling, listing other apps and processes, virtual
  machine checks, keyboard and mouse monitoring outside the app, screen
  capture, network and nearby-device listing, and graphics and audio readout
  in a page. Found in Electron scripts, npm packages and the names of system
  functions that binaries and native modules import. Graded `contains`, with
  no company: what the app is able to do, not that it does it.
- **What an app set up outside its bundle**: launchd jobs in
  `~/Library/LaunchAgents`, `/Library/LaunchAgents` and
  `/Library/LaunchDaemons`, helper tools in `/Library/PrivilegedHelperTools`,
  and Native Messaging manifests in the folders of browsers, with the
  extension ids each lets in and whether that browser and that extension are
  there; and the login items, jobs and helper tools a bundle ships. A folder
  that is no known browser's is written as `<folder>`, since a person may have
  named it. Each is an
  access claim in the new category `background`. Read by a scan without a
  `PATH`, and for a `PATH` with `--installed-items`. A file is reported for an
  app only when it names that app. A folder there that the system keeps
  from the scan is a coverage note for the scan and not for an app: its
  subject is of the new kind `folders`, `home` or `system`.
- **Compiled JavaScript (`.jsc`) is searched.** A V8 code cache stores the
  text of a script as plain bytes, so hosts and names in it are found as in a
  script. Its compiled code is not decoded.
- A scan of macOS apps that did not read their HTTP cache, or what they set
  up outside their bundles, prints a `not read` line that names what was left
  unread and the option that reads it. The HTML report says the same under
  its limits.
- A cache entry whose fields after the certificate cannot be read is counted
  in a coverage note, since its DNS aliases are then not known. A cache that
  Chromium keeps as databases, which this version cannot read, is a coverage
  note too.
- The cache reader is tested against an entry Chrome for Testing 131 wrote
  for a made-up host, and reads the vary data of that version, a digest with
  no kind before it.
- The JSON report lists what a scan read besides the apps in `also_read`, and
  a Native Messaging record says in `state` whether the browser and the
  extension are installed. Both are optional fields of `exposure-report/1`.
- Fuzz targets for the HTTP cache and certificate readers, and for the job
  file and Native Messaging manifest readers.
- **[AGENTS.md](AGENTS.md)**, for an AI agent that a person asks to run the
  scanner or that works on this repository: which command answers which
  question, what each reads and never reads, the options, the exit statuses,
  the JSON report field by field with `jq` recipes and their output, how to
  sum a report up for a person, and the words to keep, such as that
  `contains` is code that is shipped and not code that runs. A test fails
  when the file names an option, a command, a category or a company the
  binary does not have, or leaves out an option or a command it has.

### Changed

- A scan given `--html FILE` or `--json FILE` printed nothing on standard
  output; it now prints the findings table and, under it, the paths of the
  reports it wrote. `--no-table` keeps standard output empty. A report sent
  to standard output is still the only thing there: the table is not printed
  beside it.
- The README starts with the install and the first scan, then shows each way
  to use the scanner with its command and what that command printed. The
  table of tests and the roadmap moved to [docs/testing.md](docs/testing.md)
  and [docs/roadmap.md](docs/roadmap.md).
- The coverage note for a `.jsc` file is now `unrecognized`,
  `compiled_script` (read, and not understood) where it was `skipped`.
- The rule pack is version 9, with 89 rules.
- Beside the three headline counts, the report and the terminal summary say
  how many companies a connection was recorded to in categories the counts
  leave out, and the report names them. The counts are defined as before.
- A report can hold new values where it held a fixed set: matchers
  (`cache_host`, `cache_param`, `cache_delivery`, `cache_alias`,
  `cache_certificate`, `installed_item`), collectors (`macos.http_cache`,
  `macos.installed_items`), regions, categories, permissions, kinds of
  subject (`folders`) and reasons of a coverage record (`shared_name`). The
  `where` of a coverage record about `folders` that ends in `/*` is not a
  path: the record counts folders inside the place before it. A program
  that reads reports should pass over a value it does not know.
- A scan without a `PATH` now opens files outside the apps it scans: the
  folders named above. `--help`, the README and the report say which.
- A mistake on the command line is answered with the mistake, the command
  lines and a pointer to `--help`, in place of the whole help, so that the
  mistake stays on the screen. The exit status is 2, as before.
- The binary is a third smaller: 3.5 MB on Apple silicon, from 5.1 MB. The
  Public Suffix List was compiled into it twice, and it carried the names
  of its own functions. Reports are the same, byte for byte.
  `cargo xtask weight`, which CI runs on every change, fails when the
  binary grows past 4.4 MB.

## 0.2.0 (2026-11-22)

Source only, as before; there are no prebuilt binaries. Install with
Homebrew, or with
`cargo install --git https://github.com/Adityaakr/exposure-scanner --locked --tag v0.2.0 exposure`.

### Added

- **Homebrew**: `brew tap Adityaakr/exposure-scanner https://github.com/Adityaakr/exposure-scanner`
  and `brew install adityaakr/exposure-scanner/exposure`. The repository is
  its own tap (`Formula/exposure.rb`), and the formula builds the latest
  release tag from source with `cargo install --locked`; `brew install
  --HEAD` builds `main`.
- **`--fail-on CONDITION`** for `scan` and `report`: exit status 3 when a
  finding counts in the headline (`headline`), is in a category
  (`category:analytics`) or names a company (`company:google`), after the
  reports are written. A condition the rule pack does not know is refused
  before anything is read. `exposure rules show` now lists the category and
  company ids.
- **`exposure diff OLD NEW`**: which findings a report adds, no longer has, or
  has at another grade, app by app, following an app by its platform and app
  id and a finding by its claim key. `--json FILE` writes the comparison as an
  `exposure-diff/1` document, and `--fail-on` checks the findings that newly
  meet a condition: those added, and those that meet it in NEW but did not in
  OLD.
- **Android app bundles (`.aab`)**: scanned like the APKs they stand for,
  with their protocol buffer manifest and resource table and the code of
  every module. The layout comes from the archive's directory, never from the
  file name.
- **Android app names**: the label an app's manifest points at is looked up
  in the resource table (`resources.arsc`, or `resources.pb` in a bundle), in
  its default configuration, so the report shows "Bitwarden" rather than
  `com.x8bit.bitwarden`.
- **Beside the headline, for Android**: the SDKs of companies in categories
  the headline does not count, such as the five Google SDKs of Bitwarden's
  Play build, in the terminal summary and the HTML report, so a scan whose
  counts are zero does not read as "nothing found".
- Fuzz targets for the resource table and the app bundle readers, and for
  the readers a macOS app reaches first: Mach-O, code signatures, property
  lists and asar archives.
- **A hostile-folder memory gate** in `cargo xtask bench`, on a folder of
  crafted packages that inflate to gigabytes, and a second one on the same
  packages with DEX files of zeros, which hold nothing to read: under 150 MB
  at one thread per core.
- **`cargo xtask difftest`**: builds a base commit (by default
  `origin/main`) and the working tree, scans the committed fixtures, a corpus
  it writes from the rule pack's own tokens (bundles with files on both sides
  of every read size, damaged and hostile packages) and any path given with
  both, and fails unless every report of the new build is the base build's,
  byte for byte: without the cache, on one thread, and with the cache empty
  and full. CI runs it on every change against the commit the change goes
  onto, with the pinned real apps and the negative-control apps, and on
  macOS. A change meant to change what is reported passes `--expect-changes`.

### Changed

- **The HTML report leads with what needs your attention**: how much was
  found, then the first entries of "What you can do" of high and medium
  priority, each in one sentence with its first step and a link to every
  step. The first step is one you can take: an app's own setting, then a
  block list, and only then what a publisher says cannot be done. The
  headline counts and the list of everything found are under it, opened on
  demand, as are the facts, steps and records of each finding, the
  lower-priority entries of the checklist, long block lists, the glossary and
  the coverage tables. They are `details` elements: no script, the content
  is in the file whether open or not, and printing opens them in browsers
  that support the `::details-content` pseudo-element (current Chrome, Edge,
  Safari and Firefox); an older browser prints them closed. No link leads
  into one that is closed. "What you can do" stands out as a panel of its
  own. The terminal summary of `exposure scan` prints the same entries
  before the headline counts. The JSON report is unchanged.
- **Electron's default usage descriptions rank low** in the "What you can do"
  checklist. A System Settings entry that rests only on "This app needs access
  to the camera" and Electron's other default wording is `Low`, and an entry
  that rests on it in part says how many of its apps state only that.
- The README no longer says the repository is private.
- **The attention entries say when a finding rests on text alone**: "Found as
  text in the app's code (one kind of evidence), not as a name read from a
  table the app declares", on the page and in the terminal, naming the apps it
  holds for when it does not hold for all of them. An advertising or analytics
  entry that rests only on text inside a library the app ships, in every app,
  ranks `Medium` instead of `High`.
- **Clearer coverage notes**: a main executable `Info.plist` names that is not
  there as a file is `missing`, no longer `unsupported_format`, and V8
  bytecode files are `compiled_script`, counted in files, with what not
  searching them means.
- **Android packages are read the way Android reads them**: the "encrypted"
  flag is ignored, and the manifest and resource table are read as stored
  under any compression method but DEFLATE, so a package that hides its
  manifest or code that way is no longer reported as `unidentified.apk`.
- **Memory is bounded by the scan's threads**, not by the packages it reads:
  a folder of small crafted packages that inflate to gigabytes no longer
  takes a scan's memory to gigabytes on macOS. See
  [the architecture](docs/architecture.md#performance).
- **A report is never written through a link**: a report file named by a
  symbolic link that does not lead to a device or stream, such as
  `/dev/stdout`, is refused, and a report is written beside its name and
  renamed into place, so a scan that stops leaves no half of a report. See
  [the threat model](docs/threat-model.md).
- Rule pack version 8.
- **Faster scans, with the same reports**, measured on an Apple M5 against
  the build before, on the same day and apps. The 16 installed apps and 8
  extensions (6.85 GB): 7.32 s on one thread against 9.04 s, 1.63 s on eight
  against 1.96 s, and 1.63 s for the first scan against 2.10 s. Electron
  apps, whose scripts are searched, gain most: three of them in 0.41 s
  against 0.70 s. The search is built as a DFA instead of a contiguous NFA,
  so it costs less than half as much. Files are started truly largest
  first. Small files are read on at most four threads at once on macOS,
  where more threads make them slower: a folder of 102,161 files, all but
  80 of them small, reads in 1.1 s on four threads against 2.2 to 2.5 s on
  ten, which spend several times the system time. They are read beside the
  large files rather than after them. A script costs one read call fewer,
  and a file one size query fewer. See
  [the architecture](docs/architecture.md#scheduling).
- **Less memory for Android packages**: a DEX file whose header alone
  decides what it holds, such as one of zeros made to inflate to 255 MiB,
  is checked to the end of its stream in a window of memory instead of
  inflated whole (24 such packages: 22 MB at ten threads against 1,091 MB),
  and a resource table that comes after its manifest is not kept for the
  app's name: 30 real packages take 228 MB at ten threads against 264 MB,
  and 27 MB at one against 35 MB.

### Fixed

- **Google Mobile Ads (AdMob) was reported for apps that only use Firebase
  Analytics.** The rule matched the whole `com.google.android.gms.ads.`
  package, which also holds `play-services-ads-identifier`, the advertising-ID
  library Firebase Analytics and many attribution SDKs depend on. It now names
  classes of the ads SDK itself (`AdRequest`, `AdView`, `MobileAds`,
  `admanager.`, `com.google.android.gms.internal.ads.`), besides its manifest
  entries and property files.
- **An app could hide its trackers by naming itself after a company.** An app
  id is now believed only for a macOS app and a company that lists no Team
  ID: an Android package called `com.google.*`, or a Mac app with Google's or
  Microsoft's app id and without their Team ID, has no known publisher. Its
  findings carry the note `claims-vendor:<company>`, the report says the app
  only claims the company, and its channels still count in the headline and
  in what needs attention.
- **Removing a browser extension now comes with a warning**: every "remove
  it" step adds that removing an extension deletes what it keeps in the
  browser, so for a wallet or a password manager the recovery phrase or an
  export comes first.
- **A browser the scan could not read is said where you look**: "Not checked:
  Google Chrome's extensions", with the Full Disk Access step and a note to
  turn it off again, at the top of the page, in the summary `exposure scan`
  prints and on standard error. Where the scan looked no longer names a
  browser none of whose extensions could be read.
- **App names keep their letters**: a left-to-right or right-to-left mark in a
  name, as WhatsApp's starts with, is dropped instead of shown as U+FFFD. The
  controls that can reorder text still are.

## 0.1.0 (2026-11-18)

The first release: milestone 1, "static truth". Source only; there are no
prebuilt binaries. Install with
`cargo install --git https://github.com/Adityaakr/exposure-scanner --locked --tag v0.1.0 exposure`.

### What it does

- **`exposure scan`, with nothing else, scans this Mac**: the apps in
  `/Applications` and `~/Applications` and the extensions in the profiles of
  Chromium-family browsers and Firefox. It writes the report to a private
  folder, prints the headline and the first entries of what to do, and opens
  the report in the browser (`--no-open` skips that). `--html FILE` and
  `--json FILE` (`-` for standard output) name the files instead.
- **Collectors for three kinds of app**, all read without running anything:
  macOS bundles (frameworks, Mach-O load commands, Objective-C class names and
  strings, code-signature Team ID and entitlements, privacy manifests, update
  feeds), Electron apps (asar archives and loose scripts, with the scope of
  every hit: the app's own code, a dependency, the browser engine) and Android
  packages (DEX classes and strings, the binary manifest, zip entries, within
  an inflate budget). Browser extensions are read from their manifests only.
- **What each app may access**: usage descriptions, entitlements and Android
  permissions, on a ladder of their own (`requested` now), never joined to
  the channels to companies.
- **A signed rule pack of 48 rules** for analytics, advertising, attribution,
  session-replay, profiling, crash-reporting, telemetry, customer-messaging,
  push, payments and component SDKs, each token
  citing the SDK's code or documentation, with an own company map. The
  scanner refuses a pack whose signature does not verify against the key
  built into it.
- **The report**: one HTML page that loads nothing and runs no script,
  grouped by company, with a grade, a confidence and the raw evidence record
  behind every finding; the three headline counts, and no score; what the
  scan covered and set aside; the limits of any scan of a device; and a
  prioritised "What you can do" checklist, with the app's own setting where
  its publisher documents one, hosts to block, the System Settings pane of
  each permission, and how to narrow or remove an extension. The JSON report
  carries the claims and the complete evidence set, and `exposure report`
  renders it again.
- **A results cache**, private and deletable, off with `--no-cache`: a scan
  reads only the apps that changed, and the report is the same bytes with it
  and without it.

### What is checked

- The properties of the specification, in CI: canary recall (every token
  of every rule planted and found: 231 of 231), a negative-control corpus
  of 30 real apps pinned by hash with no channel to another company (a
  subset on every change, all nightly), byte-identical reports across input
  order, threads and cache state, no socket opened (dependency bans, symbol
  audit, network namespace, `strace`, macOS sandbox), and honesty (a report
  that cites a missing record is refused).
- Speed: the absolute speed gates (cold scan under 60 s, warm scan under
  5 s, scaling at 8 threads) are verified on the reference laptop with
  `cargo xtask bench --strict`, not in CI. CI runs the benchmark on the
  fixtures for its memory (under 200 MB) and determinism gates.
- Fuzzing of every parser of hostile files, 60 s per target in CI.
- Reproducible builds: two clean builds of one commit give the same binary
  (`cargo xtask repro`, nightly on macOS and Linux).

### Documents

- [Threat model](docs/threat-model.md), [dispute process](docs/disputes.md)
  with an issue form for publishers and users, and the data licence notices
  in [`NOTICE`](NOTICE): code under Apache-2.0, the project's own rules and
  company map under CC BY 4.0, and a reserved place for converted Exodus
  Privacy signatures under ODbL 1.0.

### Known limits

- macOS on Apple silicon is the only platform where installed apps are found
  automatically. Android packages, and browser extensions, are scanned by
  path on any OS.
- A scan of files sees what an app ships and declares, not what it sends:
  only grades `declares` and `contains` are reported.
- The Exodus Privacy layer and the differential test against Exodus reports
  are not in this release; they are follow-ups.
- CI does not enforce the absolute speed gates; they are checked on the
  reference laptop before a release.
- The cache does not yet remove the entries of apps that were deleted; the
  folder can be deleted at any time.
