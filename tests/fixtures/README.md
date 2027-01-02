# Test fixtures

Nothing here is a real program. Real artifacts are never stored in this
repository; the ones tests need are described under "Real apps" below.

## `macos/Skeleton.app`

A synthetic macOS application bundle, the fixture of the walking skeleton
(build plan, task 4): scanning it must yield exactly one claim, Sentry, from
the folder name `Contents/Frameworks/Sentry.framework`.

The two "binaries" are the 32-byte header of a 64-bit Mach-O file that has no
load commands, followed by a line of text. That is a well-formed file to the
collector, which classifies it, reads its (empty) load commands and hashes
it. The framework uses the symbolic links Xcode creates, so the fixture also
exercises the rule that links are never followed.

Mach-O files with content, such as class names, linked libraries, a code
signature or an encrypted part, are not stored either: tests build them in
memory with `xs_formats::macho_build`.

`macos/Skeleton.report.json` is the report a scan of it must reproduce byte
for byte.

## `macos/ElectronSkeleton.app`

A synthetic Electron app, the fixture of the Electron collector (build plan,
task 7). Its `Contents/Resources/app.asar` was written by the real packer,
not by this code base, so that the reader is tested against what the tool
actually produces:

```console
$ npx @electron/asar@4.3.2 pack app app.asar --unpack "*.node"
```

The archive holds:

| Path in the archive | What it is there for |
|---|---|
| `main.js` | The app's own script, with the two literals a bundler leaves of the Sentry and PostHog browser SDKs. Both must be found, as `app_code` |
| `main.js.map` | A source map that names both SDKs. Not searched |
| `renderer/index.html`, `renderer/app.js` | The app's own page and script, with nothing in them. The script is searched, the page is not |
| `node_modules/@sentry/electron/` | An installed package: found by name in the file table, and by the literal in its script, as `dependency` |
| `node_modules/lunr/index.html` | The demo page of a library, with a PostHog host in it. Not searched: only scripts are |
| `node_modules/keytar/build/Release/keytar.node` | Listed as unpacked; the file is in `app.asar.unpacked` beside the archive |

Scanning it must yield two claims: Sentry with two kinds of witness, and
PostHog with one. `macos/ElectronSkeleton.report.json` is the report a scan
must reproduce byte for byte.

## `android/Skeleton.apk`

A synthetic Android package, 1.8 kB, and the fixture of the Android
collector (build plan, task 8). Scanning it must yield exactly two claims, Sentry and PostHog, each from two kinds of
witness: `android/Skeleton.report.json` is the report, byte for byte. The
package holds decoys that must find nothing: the server-side PostHog SDK, a
host name that continues past a rule's token, an ad host no rule names, and
a resource that mentions Crashlytics. Its DEX files define classes and hold
strings and no code. The file is written by `fixture()` in
`crates/xs-cli/tests/android.rs`, and a test fails if the two disagree;
`EXPOSURE_BLESS=1 cargo test -p exposure` regenerates it and the committed
reports.

## `android/Skeleton.aab`

The same app as an app bundle, 1.2 kB: the form a developer uploads to
Google Play. Its manifest and resource table are the protocol buffers a
bundle holds (`base/manifest/AndroidManifest.xml`, `base/resources.pb`),
its code is in `base/dex/`, and its label points at a string resource, so a
scan names the app from the resource table. Scanning it must yield the
same two claims as the APK, from the same kinds of witness. It also seeds
the fuzz targets. The file is written by `bundle_fixture()` in
`crates/xs-cli/tests/android.rs`, and a test fails if the two disagree;
`EXPOSURE_BLESS=1 cargo test -p exposure` regenerates it.

## `report/Fixtures.report.html`

The HTML report of one scan of the three fixtures above (build plan, task
11), which that scan must reproduce byte for byte on Linux and macOS. It is
also a sample of the report that can be opened from the repository.
`EXPOSURE_BLESS=1 cargo test -p exposure` regenerates it, which a change to
the report's wording or stylesheet, or to the rule pack, calls for.

## `browser/`

Synthetic browser extensions, the fixture of the extension collector. Each
manifest is written to show one rule of the collector:

| Path | What it is there for |
|---|---|
| `Extensions/abcdefghijklmnopabcdefghijklmnop/2.1.0_0/` | A Chromium extension as a profile stores it. Its manifest has a comment, a name that is a reference into `_locales/en/messages.json`, `<all_urls>` under `host_permissions`, `tabs` and `cookies`, an optional `clipboardRead`, and a script for every `https` and `http` page. `background.js` and `content.js` hold a URL no rule names: they are searched, and nothing is found in them |
| `Extensions/ponmlkjihgfedcbaponmlkjihgfedcba/1.0_0/` | A Chromium extension that asks for nothing broad: named sites, interface names that are not on the list, and a style sheet for every page. It has an `artifact` record and no claim |
| `addon@example.org.xpi` | A Firefox add-on with a version 2 manifest: site patterns among its `permissions`, its publisher under `developer`, and an optional pattern for every `.com` site that is not reported next to the `<all_urls>` it holds. The file is written by `addon()` in `crates/xs-cli/tests/browser.rs`, and a test fails if the two disagree |

Scanning `Extensions` and the add-on must yield nine claims, every one an
`access` claim at `requested` that names no company:
`browser/Extensions.report.json` is the report, byte for byte.
`EXPOSURE_BLESS=1 cargo test -p exposure` regenerates the add-on and the
report.

## `outside/`

Files of the kinds a scan reads outside an app's bundle. Three are
synthetic: each is written by a function in
`crates/xs-cli/tests/hidden.rs`, and a test there fails if a file and its
writer disagree. `EXPOSURE_BLESS=1 cargo test -p exposure` regenerates them.

| Path | What it is |
|---|---|
| `beacon.cache-entry` | One entry of a Chromium HTTP cache, in the layout of its `Cache_Data` folder: a request to `s-cdn.example.com/images/482913.gif` whose query has parameter names of Sift's beacon, each with a made-up value and the page title `t` empty, made on 28 December 2026 by its own record, a response with a cookie among its headers, a DNS alias `b-0.hexagon-cdn.com`, and a certificate built in memory whose subject reads "Sift Science, Inc." and `b-0.hexagon-cdn.com`. The certificate is not a real one: it carries no key and no signature |
| `com.example.notes.agent.plist` | A launchd job file that starts a program inside `/Applications/Notes.app`, with an argument that holds a made-up token, which a scan must never read |
| `com.example.notes.bridge.json` | A Native Messaging manifest that lets two extension ids start a program inside the same app |

One more file here was not written by this repository's code, so that the
cache reader is tested against what a browser writes and not only against
its own writer:

| Path | What it is |
|---|---|
| `chrome-131.cache-entry` | One entry of the HTTP cache of Chrome for Testing 131.0.6778.204 (macOS, arm64), from a new, empty profile that was deleted afterwards. It holds one answer, from a test server on `127.0.0.1:8443`, to `https://static.cache-fixture.example.com:8443/images/482913.gif?fa=1920&fb=1080&fc=made-up`: a made-up body, the headers `Cache-Control: public, max-age=31536000` and `Vary: Accept-Encoding`, and a self-signed certificate made for the purpose, with the subject `O=Fixture Vendor, Inc., CN=static.cache-fixture.example.com` and the SHA-256 fingerprint `93476d8fcd282f97b98d68aff2772052d930f6e55f92fbfc8579f9c8edcbb3a3`. Its private key was deleted. The file names no person, no machine and no real site |

How it was made: `openssl req -x509 -newkey ec -pkeyopt
ec_paramgen_curve:prime256v1 -nodes -subj "/O=Fixture Vendor,
Inc./CN=static.cache-fixture.example.com" -addext
"subjectAltName=DNS:static.cache-fixture.example.com"` for the certificate;
a Python `http.server` with that certificate on `127.0.0.1:8443` that
answers a page holding the image, and the image, with the two headers
above; and the browser started as `--headless=new --user-data-dir=<a new
temporary folder> --host-resolver-rules="MAP
static.cache-fixture.example.com 127.0.0.1"
--ignore-certificate-errors-spki-list=<the SHA-256 of the certificate's
public key, in base64> https://static.cache-fixture.example.com:8443/page`,
stopped after ten seconds. The file is the entry for the image, copied from
`Default/Cache/Cache_Data` of the profile under its own name
`843ca296999f3a9e_0`.

What it can and cannot check: the host, the shape of the path, the names of
the query parameters, the moment of the request (1 January 2027, 10:25:23
UTC), the first certificate, and that the fields after the certificate, with
vary data in the form this version of Chromium writes, are read to where the aliases would be. It holds no DNS alias: a name mapped to
a local address has none, so the reading of the aliases themselves is
checked only against entries this repository's own writer makes.
`crates/xs-collect/tests/outside.rs` reads it. Chrome for Testing
153.0.8010.36, run the same way, kept its cache as databases
(`Cache_Data/sqldb0` and so on) and wrote no such file.

They seed the `http_cache` and `installed_items` fuzz targets
(`fuzz/run.sh`). The end-to-end test builds the same files into a temporary
home folder beside a synthetic app, scans it with `--app-cache` and
`--installed-items`, and requires the findings, and that no value, cookie or
unrelated host reaches a report or the terminal.

## Real apps

Real apps are pinned here by URL and SHA-256 and read from a cache folder
outside the repository, named by `EXPOSURE_FIXTURE_CACHE`. The apps are only
read; nothing in the cache is ever executed.

### Negative controls

`negative-apps.txt` pins the negative-control corpus (design report, section
7, property 2): real apps that ship no code of another company than their
publisher. `crates/xs-cli/tests/negative_corpus.rs` scans them and fails on
any channel to another company, at any grade and any confidence; the one
channel it allows is an app's own update feed, which may be hosted by
another company such as GitHub. Each line gives the hash, the name in the
cache, the address, the set (`every-change`, which CI scans on every change,
or `nightly`), and for a zip the app inside it:

```console
$ cargo xtask fixtures negatives --dir DIR --all   # downloads, checks hashes, unpacks zips
$ EXPOSURE_NEGATIVE_CACHE=DIR EXPOSURE_NEGATIVE_SET=all cargo test -p exposure --test negative_corpus
```

Without `EXPOSURE_NEGATIVE_SET=all` only the `every-change` set is scanned.
Only zips are pinned for macOS apps, since CI runs on Linux and cannot open
a disk image; an app published only as a `.dmg` stays out of the corpus.
An app that a dispute shows was wrongly named joins the corpus
([docs/disputes.md](../../docs/disputes.md)).

### Electron apps

The Electron collector is measured on three real apps (project spec, spike
results). The tests in `crates/xs-cli/tests/electron.rs` that need them are
skipped when the variable is not set, and fail when it is set and an app is
missing.

| App | Download | SHA-256 of the download | Place in the cache |
|---|---|---|---|
| Logseq 2.0.2, macOS arm64 | `https://github.com/logseq/logseq/releases/download/2.0.2/Logseq-darwin-arm64-2.0.2.zip` | `ffd6e086ba6f68a4748f80eaa8b38244a9cf78b05c076343d75e0230fe9440b4` | `logseq-2.0.2/Logseq.app` |
| Bitwarden desktop 2026.10.4, macOS universal | `https://github.com/bitwarden/clients/releases/download/desktop-v2026.10.4/Bitwarden-2026.10.4-universal-mac.zip` | `61ebef7a7cb75ed4e8facbe185ea23f94cc17f8d850177099a693b1578112d0a` | `bitwarden-desktop-2026.10.4/Bitwarden.app` |
| Obsidian 1.15.1, macOS | `https://github.com/obsidianmd/obsidian-releases/releases/download/v1.15.1/Obsidian-1.15.1.dmg` | `e05c7e3e2262b14c965bb246dcb74a30fc9098bd669e42957c4d9f788d04fdf4` | `obsidian-1.15.1/Obsidian.app` |

Check each download against its hash, then unpack it: `ditto -x -k` for a
zip, and for the disk image attach it read-only and copy the app out. The
scanner only reads the apps; nothing in them is run.

| App | Must report | Why |
|---|---|---|
| Logseq | Sentry and PostHog, both from `js/main.js` in `app.asar`, as `app_code` | Its `package.json` lists `@sentry/react` and `posthog-js`; both are bundled, and neither is among the 280 packages the archive lists |
| Bitwarden desktop | No company | No analytics package among its packages. The archive does hold an analytics snippet, in `node_modules/lunr/index.html`, the demo page of a search library |
| Obsidian | No company | Negative control. It ships two archives, `app.asar` and `obsidian.asar` |

They are also the measure of the rules for code that can inspect the device,
which names no company:

| App | Must report | Why |
|---|---|---|
| Logseq | Network interface listing, at low confidence, from `node_modules/fastify/lib/server.js` | A web server among its packages calls `os.networkInterfaces()` to say which addresses it listens on |
| Bitwarden desktop | Running program listing, from its native module `desktop_napi` and its autofill extension | The module imports `proc_listallpids`; the extension asks which apps are running |
| Obsidian | Nothing | Negative control |

Three markers were taken out of those rules because these apps showed them
to say nothing: the npm packages `is-docker`, `is-wsl` and
`is-inside-container`, which come with the package that opens a link; the
bare name `desktopCapturer`, which a list of Electron's modules holds and a
library that wraps them; and the system call `gethostuuid`, which SQLite
makes.

### macOS apps

`crates/xs-cli/tests/real_apps.rs` checks the macOS collector against three
of the apps in the spec's spike table. It runs only when
`EXPOSURE_FIXTURE_CACHE` names the cache folder, and passes without doing
anything otherwise. The test checks both hashes below before it scans.

| Folder in the cache | Archive | SHA-256 of the archive |
|---|---|---|
| `alttab-11.10.2/` | <https://github.com/lwouis/alt-tab-macos/releases/download/v11.10.2/AltTab-11.10.2.zip> | `5a2a821a83be1092df0f63d2403359ef2f7d52ad39cec36d930e4c7554cc045b` |
| `netnewswire-7.2.1/` | <https://github.com/Ranchero-Software/NetNewsWire/releases/download/mac-7.2.1/NetNewsWire7.2.1.zip> | `9459896e516ac6c34685b38111dc456a3d1a4e49c964e40bc8f8af8fdc3b17db` |
| `maccy-2.8.0/` | <https://github.com/p0deje/Maccy/releases/download/2.8.0/Maccy.app.zip> | `e684e1ce0c60d7cffd3a2b182dc37bd7e88c29967a64a431a2c71be65b1d27e0` |

Each folder holds the archive as downloaded and, in `app/`, the bundle
unpacked from it:

```console
$ cache=~/Library/Caches/exposure-fixtures
$ mkdir -p "$cache/alttab-11.10.2" && cd "$cache/alttab-11.10.2"
$ curl --fail --location --remote-name https://github.com/lwouis/alt-tab-macos/releases/download/v11.10.2/AltTab-11.10.2.zip
$ shasum -a 256 AltTab-11.10.2.zip          # compare with the table
$ unzip -q AltTab-11.10.2.zip -d app        # gives app/AltTab.app
$ EXPOSURE_FIXTURE_CACHE="$cache" cargo test --package exposure --test real_apps
```

### Android packages

The Android collector is measured on real packages too. `real-apps.txt` pins
them by SHA-256 and download address. `cargo xtask fixtures fetch --dir DIR`
downloads them into a folder outside the repository and refuses a file
whose hash is not the pinned one, and tests that scan them run when
`EXPOSURE_FIXTURE_CACHE` names that folder. CI does both, for
`crates/xs-cli/tests/android_real_apps.rs` alone: the macOS apps above are
not fetched there.
