# exposure-scanner

**See what is inside the apps on your Mac: whose code they hold, what that code
is able to do, and who answers behind an app's own address. With proof for each
finding, and nothing sent anywhere.**

[![ci](https://github.com/Adityaakr/exposure-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Adityaakr/exposure-scanner/actions/workflows/ci.yml)
[![nightly](https://github.com/Adityaakr/exposure-scanner/actions/workflows/nightly.yml/badge.svg)](https://github.com/Adityaakr/exposure-scanner/actions/workflows/nightly.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)

## Inside 22 apps you know

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/apps-you-know-narrow-dark.webp">
  <source media="(max-width: 600px)" srcset="docs/images/apps-you-know-narrow-light.webp">
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/apps-you-know-wide-dark.webp">
  <img src="docs/images/apps-you-know-wide-light.webp" width="979" alt="What is inside 22 apps people use every day. 17 of 22 can capture the screen, such as Zoom, Notion and Canva. 17 can list your running programs, such as Spotify, Signal and Cursor. 16 can list your open windows, such as Slack, Figma and Loom. 15 can read a hardware ID, such as VS Code, Miro and Dropbox. 13 hold another company's code, such as Segment in Arc and Braze in Canva. 12 can see input outside the app, such as Grammarly, Telegram and 1Password. Able to is not doing, and many of these apps need it. To look inside yours: exposure scan.">
</picture>

One command reads all your apps in seconds. This is from a build of the next
release; 0.3.0 groups some of these abilities under other names.

## What changed between two versions

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/what-changed-narrow-dark.webp">
  <source media="(max-width: 600px)" srcset="docs/images/what-changed-narrow-light.webp">
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/what-changed-wide-dark.webp">
  <img src="docs/images/what-changed-wide-light.webp" width="806" alt="Output of exposure diff for Notion 3.0.0 and 7.48.0. Seven findings added: open window listing, running program listing and screen capture, each contains. Sentry, crash reporting, contains. Statsig, analytics, OpenAI OpCo, contains. Automation of other apps and system audio, each requested. None removed.">
</picture>

Save a scan today and compare it after the next update. `requested` means the
app may ask for it, not that you allowed it.

## The company behind the address

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/hidden-company-narrow-dark.webp">
  <source media="(max-width: 600px)" srcset="docs/images/hidden-company-narrow-light.webp">
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hidden-company-wide-dark.webp">
  <img src="docs/images/hidden-company-wide-light.webp" width="796" alt="From exposure scan of Claude with its cache. The app asks for s-cdn.anthropic.com. That name leads to b-0.hexagon-cdn.com. The certificate belongs to Sift Science, Inc., which answers. To look it up yourself: dig +short s-cdn.anthropic.com CNAME. 29 answers from it in the cache of one Mac. Sift checks for fraud: that can protect an account, and it works by collecting what tells one device from another. This shows who answers, not why.">
</picture>

It ends in `anthropic.com`, so a block list with only Sift's names does not
match it. The [public record of the certificate](https://crt.sh/?id=29084785139)
names Sift too.

## What telemetry has room for

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/telemetry-narrow-dark.webp">
  <source media="(max-width: 600px)" srcset="docs/images/telemetry-narrow-light.webp">
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/telemetry-wide-dark.webp">
  <img src="docs/images/telemetry-wide-light.webp" width="825" alt="What the telemetry of Antigravity 2.43.1 is able to carry. Its record of one step of the agent, CortexTrajectoryStep, holds the step where it reads a file, CortexStepViewFile, with absolute_path_uri, which file, and content, what the file says. Apart from that record, the program also holds a log address, play.googleapis.com/log. The record has a place for the text of a file the agent reads, a .env included. Read from the program, not by exposure scan. It does not show that a file was sent, or where the record goes. A collaborator on Google's repository: with telemetry off, content is removed, events are still sent. A user's test: file text was then not in them, but in requests to the model, as an agent needs. Next release: a live test, exposure-live.">
</picture>

This shows a place for a file's text, not that it was filled or sent. A
collaborator on Google's repository says such content
[is removed before upload](https://github.com/google-antigravity/antigravity-cli/issues/2476#issuecomment-7629585354)
when telemetry is off, and that the events are still sent. In [a user's test](https://github.com/google-antigravity/antigravity-cli/issues/3016)
with it off, text from files the agent read was not in the telemetry, but it was in
the requests to the model, which an agent needs to work on a file.

**[All the findings, each with its proof](docs/findings.md)**: the 22 apps one by
one, what Claude's requests to Sift carried, and an Android app.

More than a script: 89 rules that each cite a source, every app at once, a grade
and a file for each finding, and a comparison over time.

## What other tools miss

| You look with | It shows you | `exposure` adds |
|---|---|---|
| A network monitor or firewall | The server an app connects to, while it connects. Little Snitch, for one, [does not open encrypted traffic](https://help.obdev.at/littlesnitch6/adv-server-names) | The company behind an app's own address, code that has not connected yet, and the kinds of data in cached requests |
| A block list | The addresses on the list. Another company under the publisher's own address is missed until the list knows that address ([CNAME cloaking](https://adguard.com/en/blog/cname-tracking.html)) | The name that address leads to, and who holds the certificate |
| The App Store's privacy label | Kinds of data and what they are for, [as the developer states them](https://developer.apple.com/app-store/app-privacy-details/) | The names of the companies, and the file that proves each one |
| The App Privacy Report of an iPhone | [Domains contacted in the past 7 days](https://support.apple.com/en-us/102188) | What is in the app's files, for Mac and Android apps |

It works the other way too. A network monitor sees live traffic, and `exposure`
does not. They go well together.

## Install

```sh
brew tap Adityaakr/exposure-scanner https://github.com/Adityaakr/exposure-scanner
brew install adityaakr/exposure-scanner/exposure
```

No Homebrew? See [other ways to install](docs/install.md).

## Use it

You need a Mac and the Terminal app, in **Applications > Utilities**. Paste one
line and press Return.

**Scan every app and browser extension.** A report opens in your browser.

```sh
exposure scan
```

**Scan one app.** This also works before you install it: name the app inside
the disk image.

```sh
exposure scan /Applications/Slack.app
```

**Scan an app and its cache.** This is how the finding about Claude was made.
It is off by default, because a cache says what you did with the app.

```sh
exposure scan /Applications/Claude.app --app-cache
```

**See what an update changed.**

```sh
exposure scan --json before.json
exposure scan --json after.json
exposure diff before.json after.json
```

**Scan an Android app**, on a Mac or on Linux.

```sh
exposure scan app.apk
```

There is more in [the guide](docs/guide.md), with real output, and every option
is in [commands](docs/commands.md). Asking an AI agent to run it? Point it at
[AGENTS.md](AGENTS.md).

### What you can do about a finding

`exposure` never changes anything itself. The report has steps for each app.

| You see | You can |
|---|---|
| An analytics or advertising company | Turn it off in the app's settings, if the app has a switch. Or block its addresses with a firewall such as LuLu |
| A fraud-check service | Leave it, or block it knowing that sign-in or payment may stop working |
| A permission you do not want | Open **System Settings > Privacy & Security** |
| A browser extension that can read every site | Limit its sites, or remove it, on the browser's extensions page |
| Something that starts by itself | Open **System Settings > General > Login Items & Extensions** |

## What's new in v0.3.0

- **Ready-made downloads** for Mac and Linux. No compiler needed.
- **Results in the terminal**, before the report opens.
- **App cache scan**, `--app-cache`: which known services answered an app.
- **Companies behind an app's own address**, like the one above.
- **15 fraud and bot-detection services**, such as Sift and hCaptcha.
- **Code that can inspect your device**, such as screen capture.
- **Background items**, `--installed-items`: what an app set up to start by
  itself.

To update, run `brew upgrade`. The [changelog](CHANGELOG.md) has the full list,
and what is coming in the next release.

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
- **Live traffic.** From a cache it sees only the requests the cache kept, so
  none found does not prove that none was sent. To watch one app as it sends,
  the next release has a separate program, [the live test](docs/live-test.md).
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
| [Findings](docs/findings.md) | What is inside 22 known apps, with proof |
| [Guide](docs/guide.md) | Every way to use it, with real output |
| [Install](docs/install.md) | All ways to install, and how to check a download |
| [Commands](docs/commands.md) | Every option and exit status |
| [The report](docs/report.md) | How to read each part |
| [What a scan reads](docs/scanning.md) | File by file, and the list of SDKs |
| [Hidden modules](docs/hidden-modules.md) | How companies hide in apps, with sources |
| [Live test](docs/live-test.md) | Next release: see whether fake secrets you give one app leave your Mac |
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
