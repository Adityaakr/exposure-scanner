# exposure-scanner

**See which companies' code is inside your apps, and what each app may access.**

It reads the apps on your computer, shows the proof for everything it finds,
and sends nothing anywhere.

[![ci](https://github.com/Adityaakr/exposure-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Adityaakr/exposure-scanner/actions/workflows/ci.yml)
[![nightly](https://github.com/Adityaakr/exposure-scanner/actions/workflows/nightly.yml/badge.svg)](https://github.com/Adityaakr/exposure-scanner/actions/workflows/nightly.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.webp">
  <img src="docs/images/report-light.webp" width="480" alt="The top of an exposure report: 14 findings in 5 of 6 apps scanned. The first entry is PostHog, analytics code found in two apps, and the second is a browser extension that may read and change data on every website. Each has a first step to take.">
</picture>

<sub>A real report, for the made-up test apps in this repository.
[Open the whole report](https://adityaakr.github.io/exposure-scanner/sample/).</sub>

## Install

```sh
brew tap Adityaakr/exposure-scanner https://github.com/Adityaakr/exposure-scanner
brew install adityaakr/exposure-scanner/exposure
```

No Homebrew? See [other ways to install](docs/install.md).

## What's new in v0.3.0

| New | What it means for you |
|---|---|
| **Ready-made downloads** | No compiler needed. There is a file for Apple silicon and Intel Macs, and for Linux |
| **Results in the terminal** | Every scan prints a short table of what it found, before it opens the report |
| **App cache scan** (`--app-cache`) | For Electron and similar apps: see which known services answered the app on this Mac |
| **Companies behind an app's own address** | `s-cdn.example.com` can be another company's server. The cache scan names the company, if it is on the list |
| **Fraud and device-check services** | Sift, Fingerprint, hCaptcha and 12 more are now recognised |
| **Code that can inspect your device** | See if an app's code is able to capture the screen, watch the keyboard or read a hardware id |
| **Background items** | See what an app set up to start by itself, and which browser extensions can start it |

The full list is in the [changelog](CHANGELOG.md). To update, run `brew upgrade`.

## How to use it

You need a Mac and the Terminal app. It is in **Applications > Utilities**.
Paste one line at a time and press Return.

**1. Install it.** Run the two lines under [Install](#install). They need
[Homebrew](https://brew.sh).

**2. Scan your Mac.** It reads your apps and browser extensions, then opens a
report in your browser.

```sh
exposure scan
```

**3. Read the result.** Each app has the companies found in it, what they do,
and how strong the proof is.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/terminal-dark.webp">
  <img src="docs/images/terminal-light.webp" width="480" alt="The table exposure prints in a terminal. ElectronSkeleton ships PostHog, analytics, graded contains with medium confidence, and Sentry, crash reporting, graded contains with high confidence. Skeleton ships Sentry.">
</picture>

<sub>What a scan of two made-up test apps prints.</sub>

The first app ships PostHog's analytics code. That does not show that the code
runs. [What the words mean](#what-the-grades-mean) is below.

**4. Scan one app.** Give its path. It also works before you install an app:
name the app inside the disk image.

```sh
exposure scan /Applications/Logseq.app
```

**5. Scan an app's cache.** This shows which known services answered the app.
It is off by default, because a cache says what you did with the app.

```sh
exposure scan /Applications/Logseq.app --app-cache
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/finding-dark.webp">
  <img src="docs/images/finding-light.webp" width="480" alt="The evidence of one finding. The app's own host is s-cdn.example.com. It answered with a certificate for b-0.hexagon-cdn.com, issued to Sift Science, Inc., in 2 cached answers.">
</picture>

<sub>The proof of one finding, from a made-up app: its own address answered with
another company's certificate.</sub>

**Next release:** for Sift, this scan also counts which kinds of data the
requests carried, such as an account ID or a page title. `--show-titles` shows
the titles too, on your own screen only.

**6. Compare two scans.** Save one now and one after an update, then see what
changed.

```sh
exposure scan --json before.json
exposure scan --json after.json
exposure diff before.json after.json
```

**7. Do something about a finding.** The report has steps under **What you can
do**. `exposure` never changes anything itself.

| You see | You can |
|---|---|
| An analytics or advertising company | Turn it off in the app's settings, if the app has a switch. Or block its addresses with a firewall such as LuLu |
| A fraud-check service | Leave it, or block it knowing that sign-in or payment may stop working |
| A permission you do not want | Open **System Settings > Privacy & Security** |
| A browser extension that can read every site | Limit its sites, or remove it, on the browser's extensions page |
| Something that starts by itself | Open **System Settings > General > Login Items & Extensions** |

### More you can do

| To | Run |
|---|---|
| Scan an Android app, on any system | `exposure scan app.apk` |
| Scan a folder of apps | `exposure scan ~/Downloads` |
| See what one app set up to start by itself | `exposure scan /Applications/Logseq.app --installed-items` |
| Print every finding and write no report | `exposure scan --table-only` |
| Get JSON for a script | `exposure scan --json report.json` |
| Fail a CI build that ships a tracker | `exposure scan app.apk --fail-on headline` |

Each one, with its real output: [the guide](docs/guide.md). Every option:
[commands](docs/commands.md).

Asking an AI agent to run it? Point it at [AGENTS.md](AGENTS.md).

## What the grades mean

| Grade | It shows | It does not show |
|---|---|---|
| `contains` | The company's code is in the app's files | That the code runs |
| `contacts` | The app's own cache holds an answer from that address | By itself, what was sent or how often |
| `declares` | The app's files name the address | That it was contacted |
| `requested` | The app asks for this permission, or this item is in place | That you allowed it, or that it ran |

After the grade comes how direct the proof is: `high`, `medium` or `low`.

There is no score. The top of a report has three counts, and only advertising,
analytics, attribution, profiling and session replay count.
[More about the report](docs/report.md).

## What it never reads or sends

- **It sends nothing.** There is no network code in it, and CI checks that.
- **It runs nothing and changes nothing.** It only reads the files of your apps.
- **It never reads** your browsing history, cookies, passwords or web pages.
- **From an app's cache**, and only if you ask: who answered, the shape of
  the address and the names of its fields. Never a page. No value is kept; the
  next release looks at one only to see whether it is empty.
- **It writes two things**: the report, and a small cache that makes the next
  scan fast. Only your user account can read them.

A report lists the apps you use, so keep it private.
[More about privacy](docs/privacy.md).

## What it cannot see

- **Whether code runs.** It reads files. It does not watch apps.
- **What is sent.** It sees no network traffic. A cache keeps only
  some requests, so none found does not prove that none was sent.
- **Companies not on its list.** It knows 63 SDKs and services, and some code
  hides its name. An empty result does not mean an app is clean.
- **What happens on a company's servers**, such as passing data on.
- **The permissions you allowed.** It sees only what an app asks for.
- **Most app caches.** It can read the kind Electron apps keep, and says when
  it found none.

[All limits](docs/privacy.md#limits-what-a-device-side-scan-cannot-see).

## Where it works

| System | What works |
|---|---|
| Mac | Everything. It finds your apps and browser extensions by itself |
| Linux | Scanning the files you name, such as Android apps |
| Windows | Not yet |

## Learn more

| Page | What is in it |
|---|---|
| [Guide](docs/guide.md) | Every way to use it, with real output |
| [Install](docs/install.md) | All ways to install, and how to check a download |
| [Commands](docs/commands.md) | Every option and exit status |
| [The report](docs/report.md) | How to read each part |
| [What a scan reads](docs/scanning.md) | File by file, and the list of SDKs |
| [Hidden modules](docs/hidden-modules.md) | How companies hide in apps, with sources |
| [Architecture](docs/architecture.md) | How it is built |
| [Testing](docs/testing.md) | What is tested, and when |
| [Threat model](docs/threat-model.md) | What it protects, and what it does not |
| [Roadmap](docs/roadmap.md) | What is done and what is next |

## Help out

The project is young, and commands may still change between versions.

- Found a bug or have an idea? Open an
  [issue](https://github.com/Adityaakr/exposure-scanner/issues).
- Think a finding is wrong? Use the
  [dispute form](https://github.com/Adityaakr/exposure-scanner/issues/new?template=dispute.yml).
- Want to add an SDK or fix something? Read [CONTRIBUTING.md](CONTRIBUTING.md).

The code is under [Apache-2.0](LICENSE), and the rules are under
[CC BY 4.0](LICENSES/CC-BY-4.0.txt).
[Data sources and thanks](docs/credits.md).
