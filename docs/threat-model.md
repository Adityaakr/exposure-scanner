# Threat model

`exposure` reads every app a person has installed and writes down which
companies have a channel into them. That list is personal, and the files it
reads are written by the very companies it reports on. So the scanner has to
be safer than the apps it looks at, and this page says against what, how, and
where the protection ends.

[Architecture](architecture.md#how-each-property-is-enforced) lists each
mechanism and the test that checks it; this page is the reasoning behind
them.

## What is protected

| Asset | Why it matters |
|---|---|
| **The list of apps and extensions on the machine** | It tells what a person reads, uses, believes and is treated for. It is the most sensitive thing the scanner holds, and every report is made of it. |
| **The machine itself** | A scanner runs as the user, over files of unknown origin. It must not become a way to run their code, damage files or leak them. |
| **The truth of the report** | A person acts on it: removes apps, blocks hosts, files complaints. A report that is wrong, or that can be made wrong, does harm in both directions. |
| **The rule pack** | It decides what is found. Whoever controls it controls the report. |
| **What a person did with an app** | An app's HTTP cache holds the addresses it fetched, which for an app that shows pages is what its user looked at. A scan reads it only when asked (`--app-cache`), and a report must not become a copy of it. |

## Who could attack, and how

| Adversary | What they control | What they would want |
|---|---|---|
| **A hostile app** | Every byte of its own files: names, archives, binaries, property lists, manifests | Crash or stall the scan; run code; hide its SDKs; make the report name someone else; smuggle markup or terminal escapes into what the person reads |
| **A network observer** | Nothing on the machine | Learn which apps are installed by watching the scanner talk |
| **Another local user** | Their own files, and folders the user leaves writable | Read the user's report or cache; plant a cache entry that changes the report |
| **Whoever edits the rule pack in transit** | A pack file, or the repository a build comes from | Hide an SDK, or name a company that is not there |
| **The build chain** | A dependency, a compromised crate | Put network or execution code into the binary |
| **A reader of a shared report** | A report file passed on, or a terminal log | Learn the person's apps |

This page is about `exposure`, the scanner. `exposure-live` is another
program, which starts an app and records its traffic on purpose; what it does
to a Mac and what it keeps is in
[Live test](live-test.md#what-it-does-to-your-mac).

The person running the scanner is trusted: they can write anything into their
own report, cache and files, and nothing here tries to stop them.

## Mitigations

### Nothing leaves the machine

- No crate that can open a socket is in the dependency graph; `cargo deny`
  refuses one if it is added, and `cargo xtask guardrails` proves it does.
- The lint lists ban the socket, process, clock and environment APIs in the
  scanner's crates.
- CI checks the built binary: it imports no socket function, and a scan run
  in a network namespace with no interfaces, under `strace`, and under a
  macOS sandbox that denies the network prints the same report as one run
  without them. A control program that does open a socket must be caught by
  each check, or the check proves nothing.
- The HTML report loads nothing. Its content security policy is
  `default-src 'none'`, its one stylesheet is admitted by hash, and it holds
  no script, image, font or outside link. Opening it makes no request.

### A hostile app cannot take over the scan

- **Nothing is executed.** Collectors open files for reading. Symbolic links
  inside an app are never followed, and nothing is unpacked to disk: archives
  are read in memory, within budgets.
- **Parsers are bounded.** Every parser takes a byte slice, is safe Rust
  (`unsafe` is forbidden in the workspace), and stops at budgets of bytes,
  items and depth: a zip directory of at most 64 MiB, an entry that inflates
  to at most its budget and its declared size, at most 1 MiB of Mach-O load
  commands per architecture, no file over 2 GiB read for evidence. Limits are
  counts, never times, so a scan cannot be made to give a different answer by
  being slowed down. A budget bounds work, not time: a sparse file of 2 GiB
  takes 8 KB of disk and about a second to hash.
- **Memory is bounded by the scan's threads, not by what it reads.** The
  entries of a package are read into buffers each thread keeps and uses
  again, up to 32 MiB each; an entry larger than that, up to the 256 MiB
  budget, takes one of four buffers the whole scan shares, and waits while
  all four are in use. So a folder of crafted packages, each a megabyte that
  inflates to a gigabyte, costs a scan about 270 MB at one thread and about
  1.1 GB at ten, however many there are; before this bound, 25 MB of them
  took a scan at one thread to 15.7 GB on macOS, whose allocator keeps freed
  blocks. A DEX file whose header alone decides what it holds, because it
  is refused for its header or holds no string and defines no class, is not
  held at all: its stream is checked to its end in a window of memory, so
  the same folder with DEX files of zeros costs about 25 MB at ten threads.
  `cargo xtask bench` checks both on such folders.
- **The zip reader is no stricter than Android.** A package that Android
  reads and the scanner does not is a package that hides from the scan, and
  malware does exactly that (BadPack, SoumniBot, Konfety). So the
  "encrypted" flag, which Android ignores, is ignored, and the manifest and
  resource table are read the way Android's resource loader reads them,
  which takes any compression method but DEFLATE for stored. Where Android
  refuses an archive (a repeated name, a local header that names another
  entry, a DEX file under a method it does not know), so does the scanner.
- **Failures stay local.** An app that cannot be read is reported as a
  coverage note, and the scan goes on. A damaged file is never "nothing
  found".
- **Inputs are fuzzed.** The zip, DEX, Android manifest, Android resource
  table (binary and protocol buffer) and extension manifest parsers, the
  readers a macOS app reaches first (Mach-O, code signature, property lists,
  asar), the readers of what an app keeps and sets up outside its bundle (an
  HTTP cache entry and its certificate, a launchd job file, a Native
  Messaging manifest), and the Android collector as a whole run under libFuzzer with the
  address sanitizer in CI, briefly on every pull request and for longer every
  night, and every parser runs under property tests with
  arbitrary and damaged input. The macOS collector as a whole has no fuzz
  target yet: it reads files from disk, and has no entry point for bytes in
  memory.

### Reading outside an app stays narrow

Two readers open files that are not part of any app: the one for what apps
set up to be started without being opened, and, only with `--app-cache`,
the one for an app's HTTP cache. Both are bounded like every other reader
and fuzzed, and both are held to less than they could read:

- **Of a cache entry, the ends and not the middle.** The address it was
  fetched from and the stored description of the server are read; the body
  is never opened, and response headers and so cookies are stepped over. Of
  the value of a query parameter one thing is asked, in memory: whether it is
  empty. The value, its length and any hash of it are kept nowhere. A path is
  reduced to a shape before anything keeps it. One test plants a marker in
  every such place of a synthetic cache, in every field of the requests, and
  requires that it is in no report, not in the results cache, not in the
  terminal's output and not in an error. Another scans two caches whose
  values and their lengths all differ, and requires the same report to the
  byte.
- **Titles only on request, and only on a screen.** `--show-titles` prints
  the page titles that cached requests carried. They do not travel as
  evidence but by a way of their own that ends at the terminal, so no report
  or stored result can hold one; the option is refused when standard output
  is not a terminal. What could drive a terminal is taken out of a title
  first.
- **Only what concerns the app.** A host is recorded only if a rule names it
  or it is under a domain of the app's own: the one its app id spells, and
  those its code signature names. The report says how many other hosts there
  were and never which, so it does not list what a person looked at in an
  app.
- **Only the app's own folders.** A cache is looked for under the names
  the app declares: its id, and what its property list calls it. Not the
  name of its executable or of its bundle folder, which would give an app
  the data of another that is called the same. A folder that scanned apps
  with different ids declare the name of is read for none of them. A
  browser's own cache and profile data are not
  opened; of a browser's folder, a scan reads the Native Messaging manifests
  and whether a folder named after an extension exists.
- **Of a job file or a manifest, the keys that name a program, an app or an
  extension.** Arguments, environment variables and descriptions, where
  secrets sit, are not read. A file that names no scanned app is not
  recorded at all.
- **No path of the machine.** A record names a place from the home folder
  on, or from the root of the disk on, never the home folder itself.
- **No name of a folder a person may have chosen.** Of a browser's folder
  only a name that is the same on every Mac is written; any other folder
  that holds Native Messaging manifests is `<folder>`. A program path with a
  `..` in it is nobody's, so it cannot carry the name of a home folder into
  a report.
- **No name of a partition.** An app can name a partition of its cache after
  an account or an email address. The name opens the folder; everything that
  is kept or printed says `<partition>` instead. A test names one after an
  address and searches every report, the terminal and the results cache for
  it.
- **Not part of an app's identity, and not kept.** These records never enter
  the results cache and do not change an app's digest.

### What an app writes cannot reach the reader as code

- In the HTML report every value is escaped and placed as character data,
  never as an attribute; a test renders class names and app names full of
  markup and checks they stay inert.
- In the terminal, the findings table and the checklist a scan prints name
  apps as they name themselves. Every value is cleaned first: control
  characters, which start escape sequences, and the marks that reverse text
  direction are replaced, so an app named to clear the screen or forge a
  line does neither.
- Characters that show nothing, which can carry text for a program that reads
  the report, are taken out of names and of what an app states, and replaced
  in every other value. A saved report that holds one is refused.

### The report says only what the evidence shows

- A finding cites the records it rests on, and the renderers refuse a report
  in which a cited record is missing. The HTML report carries every record,
  so each finding can be checked against the bytes it came from.
- Grades only go up with evidence. `contains` says the code is present, and
  the report says on every page that presence is not use.
- An app cannot make the report blame a company the rule pack does not tie
  to its tokens, and a token only counts on its boundary: a host inside a
  longer host, or an identifier inside a longer one, does not hit. Several
  witnesses per SDK, `min_distinct` for weak kinds of witness, and the scope
  of each hit (the app's own code, a dependency, a browser engine) keep
  coincidences out. A canary test plants every rule's tokens and requires
  them found; a corpus of real apps that ship no other company's code
  requires nothing found.
- The same evidence and rules give the same bytes: no clock, no randomly
  seeded order, no path of the machine in the report. An app or a package
  that states no id is the exception: the name of its file or folder stands
  for it.

### The rule pack cannot be swapped

- The scanner loads only a compiled pack whose minisign signature verifies
  against a key built into the binary; the pack built into the binary is
  checked the same way on every start. The signing key never enters the
  repository.
- A rule is data: a literal and one boundary from a fixed list. There are no
  regular expressions and no scripts, so a pack cannot run code or stall the
  matcher.

### What is written is the user's alone

- A scan writes the report it is asked for, or `report.html` in a folder of
  the user's (`~/Library/Application Support/exposure` on macOS), and the
  results cache (`~/Library/Caches/exposure`). Report files are created
  readable by their owner only, and the two folders are made, or tightened,
  so that only the owner can open them.
- A report is never written through a link. A report file named by a
  symbolic link that does not lead to a device or stream is refused, and a
  report is written to a new file beside its name and renamed into place, so a link that another user leaves in a
  shared folder such as `/tmp` cannot make the scan truncate or change the
  mode of a file of the user's, and a scan that stops leaves no half of a
  report. A device or stream such as `/dev/null`, or a link to one such as
  `/dev/stdout`, is written to as it is.
- The cache holds the records a report shows and two hashes per app: no
  path, no file list. An entry is used only if it is a regular file of the
  user who runs the scan that nobody else may write, and only when its own
  hash, the app's state, the program's hash and the rule pack all match. A
  damaged or foreign entry is a miss, and a miss is an ordinary read: the
  report is byte for byte the same with the cache, without it, and with a
  damaged one. A scan run as root keeps no cache. `--no-cache` turns it off.
- The summary on standard error names no app and no path. Where a report or
  the results cache has to be named, the home folder is printed as `~`, since
  its name is mostly the person's own. An error names the path it is about, and
  what could drive a terminal is taken out of it first. What a scan
  prints on standard output does name apps: the findings table, and the
  checklist, which is printed only when the report goes to the default
  place. Both are for the person at the terminal. `--no-table` leaves the
  table out, and it is never printed when a report goes to standard output.

### The one process the scanner starts

After a scan that wrote its report to the default place, and only when it
runs in a terminal on macOS, `exposure` hands the report to the system's
opener, `/usr/bin/open`, so it shows in the browser. The opener is called by
its absolute path only, never looked up through `PATH`. On other systems no
process is started and the path of the report is printed: on Linux, the
standard library's process spawning would import `socketpair`, `sendmsg` and
`recvmsg`, and the binary imports no socket function at all.
That is the only process it ever starts: the path is the report it just
wrote, nothing that was scanned is ever run, and `--no-open` turns it off.
The ban on starting processes still holds everywhere else, and the
guardrails check that it bites.

### The build can be checked

- Dependencies are pinned by `Cargo.lock` and installed with `--locked`;
  `cargo deny` checks licences and advisories as well as bans.
- Two clean builds of one commit give the same binary, byte for byte
  (`cargo xtask repro`, run nightly on macOS and Linux), so a binary can be
  compared against one built from the published source.
- The binaries of a release are built by the release workflow from the
  tag, twice, and attached only when both builds agree; nobody uploads one
  by hand. `SHA256SUMS` in the same release catches a damaged or swapped
  download. It does not protect against a release that was itself replaced
  by someone with write access to the repository: building the tag again
  (`cargo xtask dist`), on the same kind of machine and with the same
  toolchain as the release workflow, and comparing does
  ([releasing](releasing.md#building-a-release-again)).

## What is not protected

- **The user's own account.** Anything running as the user can read the
  report and the cache, as it can read the user's mail. Delete the report
  folder and the cache when they are no longer needed; both are safe to
  remove at any time.
- **A report someone passes on.** It lists apps the person uses. The page
  says so at its top; share a single finding (the dispute form asks for one
  claim and its records) rather than a whole report.
- **Who made a report.** A record's id is the SHA-256 of its text, so a
  record that was edited no longer matches its id, and `exposure report`
  refuses it. That catches edits, not forgery: anyone can write a report of
  records that all match their ids, and nothing in a report shows who made
  it or that a scan did. To check a claim, scan the artifact it is about:
  its SHA-256 is in the claim's records, so anyone holding the same file
  gets the same evidence.
- **What a device cannot show.** What is sent, what servers share with each
  other, and data proxied through an app's own domain are out of reach of any
  scan of files; the report states these limits on every page. The one trace
  a scan can read, with `--app-cache`, is a third party's own server
  answering under the app's domain; a proxy on the publisher's server leaves
  none.
- **An SDK without a rule, or one hidden well.** Heavily obfuscated code or
  an encrypted binary can keep an SDK from being recognised, and so can
  JavaScript compiled to bytecode where it stores a name in another form
  than plain bytes; what was set aside or not understood is listed under
  coverage. A clean report does not show an app is clean.
- **Who wrote a file outside an app.** A job file or a Native Messaging
  manifest is reported for the app whose program it starts. Any program that
  runs as the user can write such a file, so the report says that the item
  is in place for the app and never that the app wrote it.
- **An app that writes its own cache.** The cache is the app's own file. An
  app could leave it empty, clear it, or write entries that name a host it
  never reached. A `contacts` finding says what the cache holds.
- **A report of a scan with `--app-cache`.** It names hosts the app reached
  under its own domain and the services a rule names. That is more about a
  person's use of an app than a report without it holds; it is one more
  reason to share a finding and not a report.
- **A compromised toolchain or maintainer key.** Reproducible builds let
  others check a binary against the source; they do not check the source.
  If the pack signing key is lost or leaked, a new key is made and the
  public key in the repository replaced, which needs a new build.
