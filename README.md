# exposure-scanner

**See which companies are inside the apps you use, and who answers when an app
contacts its own address. With proof for each finding, and nothing sent
anywhere.**

[![ci](https://github.com/Adityaakr/exposure-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Adityaakr/exposure-scanner/actions/workflows/ci.yml)
[![nightly](https://github.com/Adityaakr/exposure-scanner/actions/workflows/nightly.yml/badge.svg)](https://github.com/Adityaakr/exposure-scanner/actions/workflows/nightly.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)

This is a real scan of the Claude app for Mac:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/claude-dark.webp">
  <img src="docs/images/claude-light.webp" width="579" alt="Terminal output of a scan of Claude 7.37095.0. Datadog RUM, analytics, contains, medium. hCaptcha, fraud and bot detection, contacts, high. Sift, fraud and bot detection, contacts, high. Cloudflare Turnstile, fraud and bot detection, contains, medium. Sentry, crash reporting, contains, medium. Intercom, customer messaging, contains, medium. Behind a first-party name: s-cdn.anthropic.com, contacts, high. Code that can inspect the device: hardware identifier lookup, input monitoring outside the app, network interface listing, open window listing, running program listing and screen capture, each contains, medium.">
</picture>

Six companies besides Anthropic. `contacts` means the app's own cache on this
Mac holds an answer from that company's server. `contains` means the company's
code is in the app's files, which does not show that it runs.

<sub>Claude 7.37095.0, scanned on 2 January 2027, on one Mac. Cut at the dashed
lines; [the whole output](docs/images/claude.txt). v0.3.0 finds the same
companies. The names under "Code that can inspect the device" are from the next
release.</sub>

## Anthropic's address, Sift's server

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/claude-address-dark.webp">
  <img src="docs/images/claude-address-light.webp" width="677" alt="Terminal output. Behind a first-party name: s-cdn.anthropic.com, contacts, high. Answered by Sift Science, Inc. under the name b-0.hexagon-cdn.com, with a certificate for b-0.hexagon-cdn.com, Sift Science, Inc.">
</picture>

`s-cdn.anthropic.com` looks like Anthropic's own server. The server that
answered is Sift's, a fraud-check company, and the certificate is issued to
Sift. A block list with only Sift's own names does not match this address,
because it ends in `anthropic.com`.

A fraud check can protect your account. It works by collecting what tells one
device from another.

Check it yourself. This asks public DNS where the address leads:

```console
$ dig +short s-cdn.anthropic.com CNAME
b-0.hexagon-cdn.com.
```

The [public record of the certificate](https://crt.sh/?id=29084785139) names
Sift Science, Inc. and lists `s-cdn.anthropic.com`. Both were checked on
2 January 2027. They show who answers, not why Anthropic uses Sift.

## What the requests carried

**Next release.** With the same command, `exposure` will also count which kinds
of data the cached requests carried:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/claude-carried-dark.webp">
  <img src="docs/images/claude-carried-light.webp" width="579" alt="Terminal output. Sift, fraud and bot detection, contacts, high. The 28 requests of this kind in the cache carried: account ID in 4 of 28, partner's user ID in 0, address of the page before in 10, and in 28 of 28 each: session ID, browser ID, page title, page address, page's host name, browser name and version, plugins and file types, language, time zone, screen and window, display and accessibility settings, operating system, processor and memory, touch support, graphics card, drawing, sound and arithmetic tests, storage and cookies allowed, privacy settings, browser state, signs of automation or disguise, the app's own key at the service, and about the request itself.">
</picture>

These 28 requests to Sift are from 9 September to 28 November 2026. All 28 had
a page title filled in. Four had an account ID.

`exposure` only checks whether a field was filled in, and keeps no value. So
this does not say what the titles were. A cache also keeps only some requests,
and this is the cache of one Mac.

To try it today, build it from `main`. This takes a minute or two:

```sh
brew uninstall exposure
brew install --HEAD adityaakr/exposure-scanner/exposure
```

To go back to the release, run the two lines again without `--HEAD`.

## What other tools miss

| You look with | It shows you | `exposure` adds |
|---|---|---|
| A network monitor or firewall | The server an app connects to, while it connects. Little Snitch, for one, [does not open encrypted traffic](https://help.obdev.at/littlesnitch6/adv-server-names) | The company behind an app's own address, code that has not connected yet, and the kinds of data in cached requests |
| A block list | The addresses on the list. Another company under the publisher's own address is missed until the list knows that address ([CNAME cloaking](https://adguard.com/en/blog/cname-tracking.html)) | The name that address leads to, and who holds the certificate |
| The App Store's privacy label | Kinds of data and what they are for, [as the developer states them](https://developer.apple.com/app-store/app-privacy-details/) | The names of the companies, and the file that proves each one |
| The App Privacy Report of an iPhone | [Domains contacted in the past 7 days](https://support.apple.com/en-us/102188) | What is in the app's files, for Mac and Android apps |

It works the other way too. A network monitor sees live traffic, and `exposure`
does not. They go well together.

## Found in other apps

| App | What its files hold | Proof |
|---|---|---|
| **Dia** 1.63.0 | Segment, analytics | The class `SEGAnalytics` and `api.segment.io` in the app's main program. [Output](docs/images/dia.txt) |
| **Cursor** 3.36.17 | Statsig and Datadog RUM, both analytics | `api.statsigcdn.com` and `browser-rum-sdk` in its scripts. [Output](docs/images/cursor.txt) |
| **Slack** 4.53.304 | Sentry, crash reporting, and code able to capture the screen | `sentry.javascript.` and the macOS screen capture calls. [Output](docs/images/slack.txt) |

Files only, scanned on 2 January 2027. All of this is `contains`: the code is
there, and a scan does not show that it runs. Slack has screen sharing, so
screen capture code is no surprise.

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

**Scan an app and its cache.** This is how the findings about Claude were made.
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
