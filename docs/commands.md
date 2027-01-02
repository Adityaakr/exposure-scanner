# Commands

What each command does, step by step, is in the [guide](guide.md).

## Command reference

```
exposure scan [PATH...] [--html FILE] [--json FILE] [--no-open] [--threads N] [--no-cache]
              [--installed-items] [--app-cache [--show-titles]]
              [--no-table | --table-only]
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
the full help is. It reads nothing and ends with status 0. An option with
no command before it is a mistake, with status 2.

| Option | Effect |
|---|---|
| `PATH` | A macOS `.app` bundle, an Android `.apk` file or app bundle (`.aab`), a browser extension (a Firefox `.xpi` file, or a Chromium `<id>/<version>` folder), or a folder, searched for all of them (never inside a bundle). When any `PATH` is given, only the `PATH`s are scanned. |
| `--html FILE` | Write the report for reading: one self-contained page, grouped by company. |
| `--json FILE` | Write the report a program reads, which `exposure report` can render again. A `FILE` of `-` is standard output. Report files are created readable by their owner only, because the list of apps a person uses is sensitive in itself. |
| `--no-open` | Do not open the report in the browser. |
| `--no-table` | Do not print the findings table. |
| `--table-only` | Print the findings table and nothing else: the whole of it, every app and every finding, with no progress lines and no checklist. The report is not opened, and with neither `--html` nor `--json` none is written. |
| `--threads N` | Worker threads. Default: one per core. The report does not depend on it. |
| `--no-cache` | Read every app again, and neither use nor keep the results cache. |
| `--installed-items` | With a `PATH`: also read what the apps at the `PATH`s set up outside their bundles to be started without being opened, as a scan without a `PATH` does. |
| `--app-cache` | Also read the HTTP cache each scanned app keeps in your home folder, as Electron apps do. It shows which hosts the app has contacted on this Mac, and finds a host under the app's own domain that another company answers for. Off unless given: see below. |
| `--show-titles` | **Next release.** With `--app-cache`: also print the page titles that requests in the cache carried, on your screen and nowhere else, after a warning. No other value is shown, and no report or file has the titles. Refused when standard output is not a terminal, or when a report goes there. |
| `--fail-on CONDITION` | Exit with status 3 when a finding meets `CONDITION`, after the reports are written: `headline` (a finding that counts in the headline), `category:ID` (such as `category:analytics`) or `company:ID` (such as `company:google`). `exposure rules show` lists the ids. Can be given more than once; any match fails. For `diff`, only the findings that newly meet it are checked: those `NEW` adds, and those that meet it in `NEW` but did not in `OLD`, such as a finding of the app's own vendor that moves from `declares` to `contains`. The summary on standard error names each such finding, its app and company, and why it is new: added, a grade change, now third-party, now counted in the headline, a new category or another company, so a finding the comparison does not list is still named. **Next release:** when part of what was to be scanned could not be read, `scan` and `report` say that no condition was checked against that part; the exit status is the same. |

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

**Every scan prints its findings as a table** on standard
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
nothing else. [docs/report.md](report.md#the-table-in-the-terminal)
describes every line of it.

The summary on standard error ends with a scope line that says where the scan
looked; it names no app and no path. Apple's own apps in
`/System/Applications` are not scanned unless you name that folder.

**Browser extensions.** Each extension's `manifest.json` is read, and the
message catalogue its name refers to. **Next release:** also its scripts,
searched for the code of other companies; no line of one is kept. Never read:
your history, cookies, bookmarks, saved logins or pages. Each powerful permission becomes
an access claim such as "may read and change data on every website you
visit", which names no company and is not counted in the headline.

**What an app set up outside its bundle.** A scan without a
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

**An app's own HTTP cache (`--app-cache`).** Electron and
other Chromium-based apps keep an HTTP cache: the `Cache_Data` folders under
`~/Library/Application Support/<the app's name or id>`, and under
`~/Library/Containers` for a sandboxed app. A folder that two scanned apps
declare the name of is read for neither, and the report says so. With
`--app-cache` the scan reads, of each cached answer, the host, the shape of
the path (numbers and identifiers taken out), the names of the query
parameters, the DNS aliases and the name and organization on the certificate.
It never reads a page, a cookie or a header. **Next release:** it also reads
the day of the request, and looks at the value of a parameter, in memory,
only to see whether it is empty. It keeps none. A host
is kept in the report only if a rule names it or it is under a domain of the
app's own: the one its app id spells and, in the **next release**, those its
code signature names. The other hosts are counted: the report says how many
there were, and never which (**next release**). From this come findings at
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

Details: [What a scan reads](scanning.md).
