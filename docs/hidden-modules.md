# Hidden modules: what was studied, and what was built

A scan used to answer one question: which SDKs of which companies does an
app ship. This note is about the parts of an app that question misses: code
that inspects the device, services that score a device for fraud or tell a
person from a bot, and third parties that are reached under the app
publisher's own name. It records how such parts are shipped, how other
tools find them, what the scanner now does about each, and what it still
cannot do. Sources are listed at the end, each with the claim it supports.

The starting point was two kinds of report. One was press coverage of
desktop apps that shipped a module which scanned the device, or wrote a file
into the folders of browsers, without saying so. The other was a cached
request on a person's Mac: the host was under the app publisher's own
domain, and the certificate the server answered with was issued to a
fraud-detection company. No rule is keyed on a name from the press: a rule
needs a public signature that can be cited, and the press reports gave none.

## How these parts are shipped and disguised

**As an SDK inside the app.** Fraud, bot-detection and fingerprinting
vendors publish SDKs like any analytics vendor: an Android library with its
own package prefix, an iOS framework, an npm package, a script with the
vendor's host in it. These leave the same markers the scanner already reads,
and the vendors document them [V1 to V14].

**As a script fetched when the app runs.** A web view or an Electron window
loads the vendor's script from the network. Nothing of it is in the app's
files. What remains on the device is the HTTP cache the app keeps: the
address that was asked for, and what the cache stored about the server that
answered.

**Behind the publisher's own name.** This is the disguise that matters most,
and vendors document it as a feature. Fingerprint documents a custom
subdomain of the customer's own site for its agent [V2]. DataDome documents
a first-party tag served from an alias of its domain [V5]. HUMAN documents a
first-party configuration with paths under the customer's domain [V4].
Riskified documents a custom domain for its beacon script [V7]. hCaptcha
sells a first-party proxy under the customer's domain [V12]. SEON's SDK has
an option to move its DNS check to another of its domains, which its type
definitions describe as a way "to avoid adblockers" [V9]. F5 (Shape) lets
the customer choose the path its script is served from [V14]. Sift's
certificate for `b-0.hexagon-cdn.com` lists the hostnames of its customers
as alternative names, so the same server answers under each customer's
domain [V1].

There are two ways to do it. A DNS alias (CNAME) points the publisher's
host at the vendor's: the connection goes to the vendor's server, and only
the name is the publisher's. A reverse proxy keeps the connection on the
publisher's server, which forwards it: nothing on the device shows that,
and no scan of a device can.

**As the app's own code.** A publisher can write the inspection itself, or
ship a native module that does it. There is no vendor marker then. What is
left is the name of what the code calls: the operating system's function
for listing windows, for watching keys pressed in other apps, for capturing
the screen, for reading the serial number [D1 to D9].

**As compiled code.** An Electron app can ship JavaScript that V8 has
already compiled, as a code cache (`.jsc`), in place of the source or beside
it [C1, C2]. A search for text in scripts passes over it.

**Outside the app.** An app can set itself up to be started without being
opened, with a launchd job or a login item [O1, O2], and can place a Native
Messaging manifest in a browser's folder that names the extensions allowed
to start one of its programs [O3, O4]. Neither is inside the bundle a scan
of the app reads.

## How other tools find them

**Exodus Privacy** reads an Android package without running it. It lists
the class names in the DEX files and matches them against a signature per
tracker, which "is basically a Java package name", and it keeps a network
signature beside it. It states its limit in the same place: "Finding a
tracker signature into an application does not prove that the tracker is
effectively used by the application" [T1]. The scanner's grades say the
same thing, and its `android_class_prefix` matcher is the same technique.

**Content blockers** faced the first-party disguise in browsers. AdGuard
publishes a list of trackers reached through CNAME records, built from what
its DNS service observes, because "regular extensions cannot dynamically
resolve hostnames" in most browsers [T2]. uBlock Origin resolves the alias
itself in Firefox, which has an API for it [T3]. Brave checks a request
against its lists twice, once under the name asked for and once under the
canonical name [T4]. All three need either a DNS lookup or a list somebody
built from lookups.

**Apple's privacy manifests** make an app declare some of this. A
`PrivacyInfo.xcprivacy` file lists the domains used for tracking and the
reasons for calling certain APIs that can serve fingerprinting, such as the
system boot time and the disk space [T5, T6]. The scanner already reads the
tracking domains. The declaration is the app's own word, and covers a short
list of APIs.

**Chromium keeps the alias.** The network stack of Chromium, which Electron
apps are built on, stores with every cached response "any DNS aliases for
the remote endpoint", and the certificate chain the server presented [T7,
T8]. So the lookup a content blocker has to make was already made by the
app, and its result is on disk.

## What was built, and why this way

The scanner reads files, executes nothing, sends nothing, and says what it
could not read. Every part below keeps to that.

| Part | What is read | What it proves | Grade |
|---|---|---|---|
| Fraud, bot-detection and fingerprinting vendors, as a category of their own | The same markers as for any SDK: class prefixes, frameworks, npm packages, hosts in scripts and binaries | The vendor's code is in the app | `contains` |
| The same vendors, seen at work | The host of a cached answer or a DNS alias stored with it, and for a beacon whose shape the vendor's script fixes, the names of its query parameters and whether each was filled | The app fetched from the vendor on this device, and which kinds of data the requests in the cache carried where the rule explains the fields | `contacts` |
| A third party behind a first-party name | For a cached answer from a host under the app's own domain: the DNS aliases, and the name and organization on the certificate when an alias or a rule agrees with it | Another domain answers for the app's host. The report names the host, the domain, and the company when the rule pack lists one | `contacts` |
| A delivery network in front of a host of the app's own | The same aliases and certificate name, matched against the names networks and hosting platforms document for this | The app's host is answered through that network. Whose server is behind it is not shown, and the report says so | `contacts` |
| Code that can inspect the device | npm packages, names in scripts, and the names of system functions in binaries and native modules | The app is able to do this. Not that it does, why, or that anything leaves the device | `contains`, with no company |
| Compiled JavaScript | The bytes of a `.jsc` file, searched like a script | What the file stores as plain text. The compiled code is not decoded, and the file is listed as read and not understood | as found |
| What an app set up outside its bundle | Job files, helper tools, login items and Native Messaging manifests that name the app | The item is in place; for a manifest, which extensions it lets in and whether the browser and the extension are there | `requested` |

Decisions that follow from the study:

- **No DNS lookup, also not as an option.** The value of a lookup is the
  alias, and Chromium has stored it. Reading the cache gives the alias the
  app itself followed, at the time it was used, and keeps the scanner
  without network code. A lookup would also tell a DNS resolver which apps a
  person has.
- **Reading an app's cache is off unless asked for** (`--app-cache`). An
  app's files say what the app is. Its cache says what the person did with
  it. The reader keeps to hosts, the shape of paths, the names of query
  parameters and whether each was filled, the day of a request, aliases and
  certificate names; it never reads a page, a cookie or a header, and keeps
  no value; and it records a host only if a rule names it or it is under a
  domain of the app's own, and counts the others. It is still a different kind of reading, so the person
  chooses it. Showing page titles is a further choice (`--show-titles`), on
  a terminal only.
- **What an app set up outside its bundle is read by the default scan**,
  and for a scan of named paths only with `--installed-items`. These are
  files the app wrote about itself, in folders made for the purpose. Only
  the keys that name a program, an app or an extension are read.
- **A capability has no company and is not counted.** Code that lists
  windows is in every window switcher. The finding says what the code can
  do and where it was found, and that a file cannot show more.
- **An unknown party is reported as unknown.** When the domain that answers
  is in no list, the report says that a name under another domain answers,
  that it does not know who runs it, and that it may be the publisher's
  own. Most such cases are hosting and help-desk platforms.
- **Lists are not copied.** AdGuard's list is MIT licensed; EasyList and
  EasyPrivacy are GPL or CC BY-SA [T2, T9]. The pack's entries are written
  from the vendors' own documentation and public artifacts, each with its
  source.

## What is not covered

- **A vendor with no public signature.** F5 (Shape) documents a script path
  the customer chooses and no fixed host [V14]. Akamai's Bot Manager
  documentation is behind a login. Neither has a rule.
- **A reverse proxy on the publisher's own server.** Nothing on the device
  tells it from the publisher's own service.
- **An app whose cache is not Chromium's, or is kept elsewhere.** The
  reader knows the cache an Electron app keeps, in the place Electron keeps
  it. The cache of a native app and of a browser are not read.
- **Whose a cache is.** Nothing in a data folder names the app that wrote
  it. It is found by the names an app declares, its id and the names in its
  property list, and a folder that scanned apps with different ids declare
  the name of is read for none of them. Two apps with the same name, of
  which only one is scanned, cannot be told apart.
- **An app's own domain is the one its app id spells**, and those its code
  signature names. An app called `com.example.notes` owns `example.com` for
  this purpose. A publisher that serves from a domain neither of them names
  is not recognised as first party. An
  id that spells a domain many developers' apps are named after, such as
  `com.github.someone.app`, gives the app no domain.
- **A certificate alone, unless a rule names it.** Hosting platforms put many
  customers on one certificate and name it after one of them. On 2027-01-02
  the status page of one company answered with a certificate named after
  another's, with 29 names on it. Such a name is not taken for who answers.
  The cost: a party no rule lists, with no alias, is not seen.
- **The other names on a certificate** are not read, only the name and the
  organization it was issued to: the other names are a vendor's other
  customers.
- **Android.** Device inspection on Android is reported through the
  permissions an app asks for, which the platform makes it declare. Method
  names in DEX files were tried and dropped: a method name cannot be told
  from the same name in another class, and several are in nearly every app
  through its libraries.
- **Whether code runs.** As before, `contains` is presence.

## Sources

How the parts are shipped, per vendor:

- [V1] Sift: the script and its beacon,
  <https://cdn.sift.com/s.js>; the certificate for `b-0.hexagon-cdn.com`,
  issued to Sift Science, Inc., <https://crt.sh/?id=28866981591> and
  <https://crt.sh/?q=b-0.hexagon-cdn.com>
- [V2] Fingerprint: <https://docs.fingerprint.com/docs/custom-subdomain-setup.md>,
  <https://docs.fingerprint.com/docs/js-agent-csp.md>
- [V3] ThreatMetrix (LexisNexis Risk Solutions):
  <https://lexisnexisrisk.com/en-us/business-services/products/threatmetrix>
- [V4] HUMAN: <https://docs.humansecurity.com/applications/javascript-tag.md>,
  <https://docs.humansecurity.com/applications/generic-cdn-first-party-config.md>
- [V5] DataDome: <https://docs.datadome.co/docs/javascript-tag.md>
- [V6] Arkose Labs: <https://developer.arkoselabs.com/docs/domain-policy.md>
- [V7] Riskified:
  <https://developers.riskified.com/reference/custom-domain-for-beacon-js.md>
- [V8] Forter: <https://docs.forter.com/front-end-integration.md>
- [V9] SEON: `agent.d.ts` in
  <https://registry.npmjs.org/@seontechnologies/seon-javascript-sdk/-/seon-javascript-sdk-6.13.1.tgz>
- [V10] Incognia: `dist/index.d.ts` in
  <https://registry.npmjs.org/@incognia/web-sdk/-/web-sdk-1.32.0.tgz>
- [V11] Castle: <https://castle.io/docs/sdk-mobile>
- [V12] hCaptcha: <https://docs.hcaptcha.com/ent_overview>
- [V13] reCAPTCHA and Cloudflare Turnstile:
  <https://developers.google.com/recaptcha/docs/faq>,
  <https://developers.cloudflare.com/turnstile/get-started/client-side-rendering/>
- [V14] F5 Distributed Cloud Bot Defense:
  <https://docs.f5.com/distributed-cloud/how-to/configuring-bot-defense-advanced/plan-bot-defense-advanced/bot-advanced-web>

What code that inspects a device calls:

- [D1] Serial number and hardware UUID:
  <https://developer.apple.com/library/archive/technotes/tn1103/_index.html>
- [D2] Windows of other apps:
  <https://developer.apple.com/documentation/coregraphics/cgwindowlistcopywindowinfo(_:_:)>
- [D3] Running apps:
  <https://developer.apple.com/documentation/appkit/nsworkspace/runningapplications>
- [D4] Event taps:
  <https://developer.apple.com/documentation/coregraphics/cgevent/tapcreate(tap:place:options:eventsofinterest:callback:userinfo:)>
- [D5] Global event monitors:
  <https://developer.apple.com/documentation/appkit/nsevent/addglobalmonitorforevents(matching:handler:)>
- [D6] Screen capture:
  <https://developer.apple.com/documentation/screencapturekit/scshareablecontent>,
  <https://www.electronjs.org/docs/latest/api/desktop-capturer>
- [D7] Network interfaces: <https://nodejs.org/api/os.html>
- [D8] Wi-Fi and Bluetooth scans:
  <https://developer.apple.com/documentation/corewlan/cwwificlient>,
  <https://developer.apple.com/documentation/corebluetooth/cbcentralmanager/scanforperipherals(withservices:options:)>
- [D9] What a page can read of the hardware:
  <https://developer.mozilla.org/en-US/docs/Web/API/WEBGL_debug_renderer_info>,
  <https://developer.mozilla.org/en-US/docs/Web/API/Navigator/hardwareConcurrency>

Compiled code, and what an app sets up outside its bundle:

- [C1] V8's code cache: <https://v8.dev/blog/code-caching-for-devs>
- [C2] bytenode, which ships a code cache in place of the source:
  <https://raw.githubusercontent.com/bytenode/bytenode/master/README.md>
- [O1] launchd jobs:
  <https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html>
- [O2] Login items, agents and daemons shipped in a bundle:
  <https://developer.apple.com/documentation/servicemanagement/smappservice>
- [O3] Native Messaging in Chromium browsers:
  <https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging>
- [O4] Native manifests in Firefox:
  <https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests>

How other tools find them:

- [T1] Exodus Privacy:
  <https://raw.githubusercontent.com/Exodus-Privacy/exodus/v1/doc/faq.md>,
  <https://exodus-privacy.eu.org/en/post/exodus_static_analysis/>
- [T2] AdGuard's list of CNAME-cloaked trackers, and its licence:
  <https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/README.md>,
  <https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/LICENSE>
- [T3] uBlock Origin 1.25.0:
  <https://github.com/gorhill/uBlock/releases/tag/1.25.0>
- [T4] Brave: <https://brave.com/privacy-updates/6-cname-trickery/>
- [T5] Privacy manifest files:
  <https://developer.apple.com/documentation/bundleresources/privacy-manifest-files>
- [T6] Required reason APIs:
  <https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api>
- [T7] The aliases Chromium stores with a response:
  <https://raw.githubusercontent.com/chromium/chromium/main/net/http/http_response_info.h>
- [T8] The layout of a cache entry:
  <https://raw.githubusercontent.com/chromium/chromium/main/net/disk_cache/simple/simple_entry_format.h>
- [T9] The licence of EasyList and EasyPrivacy:
  <https://easylist.to/pages/licence.html>

The names delivery networks and hosting platforms document for pointing a
customer's host at them are cited rule by rule, in `rules/core/sdk/cdn-*.toml`.
