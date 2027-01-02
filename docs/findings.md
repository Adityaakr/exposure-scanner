# What is inside apps you know

What `exposure` found in 22 apps for Mac and one for Android on 2 January 2027,
and the proof for each finding.

- [How it was done](#how-it-was-done)
- [Other companies' code](#other-companies-code)
- [What the code is able to do](#what-the-code-is-able-to-do)
- [The proof](#the-proof)
- [What we left out, and why](#what-we-left-out-and-why)
- [Claude: what 28 requests carried](#claude-what-28-requests-carried)
- [Antigravity: abilities and telemetry](#antigravity-abilities-and-telemetry)
- [Telegram for Android](#telegram-for-android)

## How it was done

Claude, Cursor, Dia and Slack were scanned where they are installed on one Mac.
The others were downloaded from their publishers, scanned and deleted, and never
opened. Only the files were read, except for Claude, where the app's cache was read
too.

[findings.json](images/findings.json) has the version of every app, and the
text and the file behind every finding here. Each downloaded app has its address and
the SHA-256 of the download; the four installed ones have the digest of the scanned
copy. The scans were made with a build of the next release. Version 0.3.0 finds the
same companies, and groups some of the abilities under other names. The whole output
for four of the apps: [Claude](images/claude.txt), [Cursor](images/cursor.txt),
[Dia](images/dia.txt), [Slack](images/slack.txt).

Everything here is `contains`, unless it says otherwise: the code is in the app's
files. That does not show that it runs, and "none found" does not mean that there
is none.

## Other companies' code

| App | Code of other companies |
|---|---|
| 1Password 8.12.50 | None found |
| Antigravity 2.43.1 | None found |
| Arc 1.178.2 | Segment (analytics), Sentry (crash reports) |
| Canva 1.130.1 | Braze (profiling), Sentry (crash reports) |
| Claude 7.37095.0 | Datadog RUM (analytics), hCaptcha (fraud checks), Intercom (customer messages), Sentry (crash reports) |
| Cursor 3.36.17 | Datadog RUM (analytics), Sentry (crash reports), Statsig (analytics) |
| Dia 1.63.0 | Segment (analytics), Sentry (crash reports) |
| Dropbox 283.4.6250 | Sentry (crash reports) |
| Figma 126.13.7 | None found |
| Firefox 162.0.2 | None found |
| Grammarly 1.219.1 | Sentry (crash reports) |
| Loom 2.0.88 | Segment (analytics), Sentry (crash reports) |
| Miro 0.11.215 | Sentry (crash reports) |
| Notion 7.48.0 | Sentry (crash reports), Statsig (analytics) |
| Obsidian 1.16.2 | None found |
| Raycast 2.18.1.0 | Sentry (crash reports) |
| Signal 8.39.3 | None found |
| Slack 4.53.304 | Sentry (crash reports) |
| Spotify 1.3.14.3042 | Branch (attribution) |
| Telegram 13.5.0 | None found |
| VS Code 1.151.1 | None found |
| Zoom 7.3.0 (93366) | None found |

This build has rules for 77 SDKs and services of a company, and names only those.
An app's own publisher is not listed. In Claude's cache there were also answers
from [Sift](#claude-what-28-requests-carried) and hCaptcha (`contacts`).

## What the code is able to do

Able to is not doing. Many of these apps need it: a call shares a screen, a
shortcut has to work outside its app, and an updater looks for the running program.

| App | Screen | Programs | Windows | Hardware ID | Input | Wi-Fi |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| 1Password | ● | ● | ● |  | ● |  |
| Antigravity | ● | ● | ● | ● | ● |  |
| Arc | ● | ● | ● | ● | ● | ● |
| Canva | ● |  |  |  |  |  |
| Claude | ● | ● | ● | ● | ● |  |
| Cursor |  | ● | ● | ● |  |  |
| Dia | ● | ● | ● | ● | ● | ● |
| Dropbox |  | ● | ● | ● |  |  |
| Figma | ● |  | ● | ● |  |  |
| Firefox | ● | ● | ● | ● | ● |  |
| Grammarly | ● | ● | ● | ● | ● |  |
| Loom | ● | ● | ● | ● | ● |  |
| Miro | ● |  |  | ● |  |  |
| Notion | ● | ● | ● |  |  |  |
| Obsidian |  |  |  |  |  |  |
| Raycast | ● | ● | ● | ● | ● |  |
| Signal | ● | ● |  |  |  |  |
| Slack | ● |  | ● |  | ● |  |
| Spotify |  | ● |  | ● |  |  |
| Telegram | ● | ● | ● |  | ● |  |
| VS Code |  | ● |  | ● |  |  |
| Zoom | ● | ● | ● | ● | ● | ● |

- **Screen**: capture it.
- **Programs** and **Windows**: list what is running, and what is open. For
  Telegram, the code that lists programs is in its updater, Sparkle.
- **Hardware ID**: read a serial number or an ID of the Mac.
- **Input**: see keys or mouse events meant for other apps.
- **Wi-Fi**: look up networks nearby.

## The proof

Every finding has the exact text that was found and the file it is in. Some of
them:

| App | Finding | The text | The file |
|---|---|---|---|
| Loom | Segment | `api.segment.io` | `Contents/MacOS/Loom` |
| Canva | Braze | `ab.storage.deviceId` | `app.asar`, `6910556c16d4a7a0.vendor.js` |
| Notion | Statsig | `statsigapi.net/v1` | `app.asar`, `.webpack/main/index.js` |
| Cursor | Datadog RUM | `browser-rum-sdk` | `esm-BVGGovWm.js` |
| Spotify | Branch | the class `BranchUniversalObject` | `Contents/MacOS/Spotify` |
| Raycast | Hardware ID | `IOPlatformSerialNumber` | `Contents/MacOS/Raycast` |
| Zoom | Wi-Fi networks | `scanForNetworksWithName:error:` | `zSIPCallUI` |
| Grammarly | Which keys are down | `CGEventSourceKeyState` | `ProjectLlamaContent` |
| 1Password | Open windows | `CGWindowListCopyWindowInfo` | `1Password-BrowserSupport` |

## What we left out, and why

A scan finds text. Each finding of `medium` confidence was then looked up in the
app's own file, and these do not hold up:

| The scan says | In | What the file shows |
|---|---|---|
| Cloudflare Turnstile, `medium` | Arc, Canva, Claude, Dia | The address is one entry in a list: of hosts the app allows, or of captcha services that Chromium counts. Turnstile's own code is not there. Since these scans the rule was narrowed to the address of Turnstile's script, and the bare address is no longer a finding |
| Input monitoring and local network discovery, `medium` | Dropbox | Both are in PyObjC, a library that offers Python nearly every call of macOS |
| Hotjar, Intercom, Mixpanel, New Relic, OneSignal, Rollbar, Segment, `low` | Antigravity | Names in the lists of Lighthouse, a page tester inside the bundled `chrome-devtools-mcp` |

So every other `low` finding is left out here as well. If you think that one of
the rest is wrong, use the
[dispute form](https://github.com/Adityaakr/exposure-scanner/issues/new?template=dispute.yml).

## Claude: what 28 requests carried

`exposure scan /Applications/Claude.app --app-cache` found 28 requests to Sift, a
fraud-check company, in the app's cache on one Mac. They are from 9 September to
28 November 2026. **Next release**: it counts how many had each field filled in.

| Kind of data | Filled in |
|---|---|
| Account ID | 4 of 28 |
| Address of the page before | 10 of 28 |
| Partner's user ID | 0 of 28 |
| Session ID, browser ID | 28 of 28 |
| Page title, page address, page's host name | 28 of 28 |
| Operating system, processor and memory, graphics card, screen, touch support | 28 of 28 |
| Browser, plugins, language, time zone, storage, privacy and display settings | 28 of 28 |
| Drawing, sound and arithmetic tests, browser state, signs of automation or disguise | 28 of 28 |

The cache holds 29 answers from Sift's address, `b-0.hexagon-cdn.com`. That counts
every answer. The 28 are the requests whose fields the rule explains.

No value is kept, so this does not say what the titles were. A cache keeps only
some requests. A fraud check can protect an account, and it works by collecting
what tells one device from another. [The whole output](images/claude.txt), and the
[public records](images/claude-check.txt) about the address.

## Antigravity: abilities and telemetry

Antigravity 2.43.1, from Google's download site, was read from its disk image and
never installed or opened. An agent that works on your desktop needs code like
this:

| Its code is able to | The text | The file |
|---|---|---|
| Capture the screen | `SCShareableContent` | `agy-desktop-helper` |
| See input outside the app | `CGEventTapCreate` | `agy-desktop-helper` |
| See which keys are down | `CGEventSourceKeyState` | `agy-desktop-helper` |
| List running programs | `runningApplications` | `agy-desktop-helper` |
| List open windows | `CGWindowListCopyWindowInfo` | `hub_window_space.node` |
| Read a hardware ID | `IOPlatformUUID` | `language_server` |
| Look up Bluetooth devices | `scanForPeripheralsWithServices:options:` | `cable_ble_scanner` |

### What its telemetry has room for

This part is not output of `exposure scan`. The program `language_server` holds the
formats of the messages it can write, and we read those:

1. Its telemetry has a record for each step of the agent, `CortexTrajectoryStep`,
   and the record holds the whole step.
2. One kind of step is reading a file, `CortexStepViewFile`. It has the fields
   `absolute_path_uri` and `content`.
3. The format marks both fields as user content, `ST_USER_CONTENT`.

The step that the record in 1 holds is the same message that has the step in 2 as
one of its kinds. The formats give full type names: the field `step` of `devtools.jetski.telemetry.extensions.CortexTrajectoryStep`
has the type `gemini_coder.Step`, and its file imports
`third_party/gemini_coder/proto/trajectory.proto`. That file defines
`gemini_coder.Step`, whose field 14, `view_file`, has the type
`exa.cortex_pb.CortexStepViewFile`.

So the telemetry has a place for the text of a file the agent reads, a `.env`
included. **This does not show that the place is filled, or that a file was sent.**
The program also holds the address `https://play.googleapis.com/log`. Nothing we
read in it shows that this record goes there. What others say:

- A collaborator on Google's repository: with telemetry off, user content
  ["is removed from the telemetry events before upload"](https://github.com/google-antigravity/antigravity-cli/issues/2476#issuecomment-7629585354).
  The events themselves are still sent, to `play.googleapis.com/log`. The comment is
  about Antigravity's command-line program.
- [A user's test](https://github.com/google-antigravity/antigravity-cli/issues/3016)
  of the same version, on Linux and with telemetry off: marked text from files was in none of the
  172 telemetry events. It was in the requests to the model, which is how the model
  gets to read a file.

We found no such test with telemetry on. To find out what leaves your own Mac, the
next release has [the live test](live-test.md): it plants fake secrets and looks
for them in what an app sends. We have not run it on Antigravity.

## Telegram for Android

Telegram 13.5.0, the package from telegram.org, holds code from Google:

| Finding | Kind | The text | The file |
|---|---|---|---|
| Google Analytics | Analytics | `com.google.android.gms.measurement.AppMeasurementService` | `AndroidManifest.xml` |
| reCAPTCHA | Fraud and bot detection | `www.recaptcha.net` | `classes.dex` |
| Firebase Cloud Messaging | Push messages | `com.google.firebase.messaging.FirebaseMessagingService` | `AndroidManifest.xml` |
| Firebase Installations | Installation identifiers | `com.google.firebase.installations.` | `classes.dex` |
| Google DataTransport | Telemetry transport | `com.google.android.datatransport.` | `classes.dex` |
| Google Play Billing Library | Payments | `com.android.billingclient.` | `classes.dex` |

It may ask for 16 permissions. None of these six was found in Telegram for Mac.

To see what is in your own apps, [install it](install.md) and run `exposure scan`.
