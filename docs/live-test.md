# Live test: does what I give this app leave my Mac?

`exposure` reads an app's files. It can say that an app ships an analytics
SDK, and never what the app sends. `exposure-live` answers one narrow
question about one app, by trying it: it plants fake secrets, records the
app's traffic while you use it, and reports which of them were seen leaving.

It is a program of its own. `exposure` does not contain it, does not start
it, and still has no network code.

> [!IMPORTANT]
> Record only an app of your own, on your own Mac, with an account of your
> own. Everything the app sends during the run is decrypted on your machine.
> An app's terms may not allow this: check them first.

This is an early version. It has been tried on made-up apps written for its
tests, and on no real product.

- [What you need](#what-you-need)
- [A run](#a-run)
- [Telemetry on and off](#telemetry-on-and-off)
- [Reading the report](#reading-the-report)
- [What it can never show](#what-it-can-never-show)
- [Which apps it can read](#which-apps-it-can-read)
- [What it does to your Mac](#what-it-does-to-your-mac)
- [Why mitmproxy](#why-mitmproxy)

## What you need

- macOS. It also runs on Linux, where its tests run too.
- [mitmproxy](https://mitmproxy.org), which does the recording:
  `brew install mitmproxy`. It needs no `sudo` and no setting changed.
- `exposure-live`, built from source with Rust 1.97 or later:

  ```sh
  cargo install --git https://github.com/Adityaakr/exposure-scanner --locked exposure-live
  ```

## A run

```sh
exposure-live run --label "telemetry on" --json on.json "/Applications/Some App.app"
```

1. It makes a small project with a fake key in `.env` and another in
   `src/app.js`, and a text to paste that holds a third. Each is random and
   made for this run.
2. It starts mitmproxy, then the app, in an empty profile. The app starts as
   if it were new: you sign in again, with a test account where you can.
3. Open the project it names, paste the text, and use the app as you would.
4. Quit the app, or press Ctrl-C in the terminal. After the app has quit,
   recording goes on for five seconds, for a helper that sends what is left.
   Then the report is printed, and everything the run made is removed.

What follows `--` is handed to the app. `{project}` stands for the
project's folder there and `{prompt}` for the text, for an app that takes
them on its command line. They are also replaced inside an argument, as in
`--folder={project}`:

```sh
exposure-live run ./my-tool -- --ask {prompt} {project}
```

An app that talks to you in the terminal is not supported yet: it is started
without one.

## Telemetry on and off

A setting is part of the profile, which a run removes. To change one and
keep it, name a folder for the profile:

```sh
exposure-live run --profile ~/live-profile --label "telemetry on"  --json on.json  App.app
# start it once more with the same --profile, turn telemetry off, and quit
exposure-live run --profile ~/live-profile --label "telemetry off" --json off.json App.app
exposure-live compare on.json off.json
```

Do the same things in both runs. An app may also send later what it gathered
earlier: the secrets are new in each run, so what is left over from the first
is not taken for the second, and is not reported either. Delete the profile
folder when you are done: it holds what the app stored, your sign-in
included.

## Reading the report

It has three parts: which fake secrets were seen leaving and where, all the
hosts the app sent to, and what was not read.

- **A secret seen leaving** means that it was in a request the app made
  while a connection to that server was up. For an assistant that answers
  with a model on a server, the prompt and the files it reads have to be
  sent there: that is how it works. What to look at is the other hosts.
- **Bytes** are counted without headers. Those of bodies are as the app sent
  them, compressed when the app compressed them. Those of WebSocket messages
  are counted after the connection's own compression was undone, so fewer may
  have gone over the network. They are for all that was sent to the host, not
  the size of the secrets.
- **A path** is shown as its shape: words are kept, numbers and ids become
  `<n>` and `<id>`, and so does what follows a word such as `users`.
- **A company** is named only when a rule of the scanner gives the host to
  it. No name means that no rule does, and nothing more. A host of a delivery
  network names nobody: whoever rents it is who receives the data.
- **"part of it"** means that one half of the secret was found and not all of
  it.

It looks through gzip, deflate, brotli, zstd, base64, hex, percent-encoding,
text escapes as in JSON, UTF-16, and bytes written as letters or as a list of
numbers, one inside the other, in HTTP/1.1, HTTP/2, gRPC and WebSocket, and in
the bytes of other protocols.

A part whose bytes look random, as encrypted or compressed ones do, is listed
under "Not read", also when the rest of the request could be read. Two things
are neither read nor listed one by one:

- **Data in an encoding not named above whose bytes do not look random**, of
  any length: text in base32 or base85, or text with each byte changed in the
  same way. The report says so in a general line.
- **Random-looking parts shorter than 257 bytes.** Almost every request has an
  id, a key or a signature that looks the same.

## What it can never show

- **That something was not sent.** "Not seen" covers only what could be
  read, in this run, for what you did in it. A secret that the app encrypted,
  hashed, cut into small pieces or wrote in an encoding not named above is not
  recognised.
- **What a program built with Go 1.26 or older sends, on a Mac.** Such a
  program refuses the run's certificate, always. Its hosts are listed as not
  readable. That does not mean that nothing is sent there: without the test
  it may well send.
- **What was in traffic it lists under "Not read"**: a connection whose app
  refused the run's certificate, a body that looks encrypted, one too large
  to search whole, a connection that went around the proxy.
- **What the run changed.** An app can notice a proxy and behave otherwise.
  Where it refuses the certificate the request is never made, though it
  would be without the test.
- **Every connection around the proxy.** Those of the app and of the helpers
  it started itself are listed once a second, by asking the system. A shorter
  one is missed. Looking up a name is not seen at all.
- **What macOS does for the app in processes of its own**, however long it
  lasts: the connections of a WebKit window, transfers in the background, and
  programs the app had macOS open. They are not listed by address. The report
  says so in a general line.
- **What is sent after the run.** Recording ends five seconds after the app
  has quit, or at once with Ctrl-C. The report says so when the app or a
  helper it knows of was still running then. A helper that had cut itself
  loose unseen, or a program that macOS started for the app, may send later,
  and only the general lines under "Not read" stand for it.
- **What the company does with it**, or what it passes on.

## Which apps it can read

The certificate of a run is trusted by nobody but the app, and only where
the app takes such advice:

| Traffic of | Read |
|---|---|
| Electron and Chromium, in a page or in the main process | Yes, by switches it is started with, when it is recognised as below |
| Node.js, in an Electron app or beside it | Yes, where it follows `NODE_USE_ENV_PROXY` (Node 22.21, and 24 or later) |
| Go, built with Go 1.27 or later | Yes |
| Go, built with Go 1.26 or older, on macOS | **No.** It trusts the keychain alone and refuses the certificate. Listed as not readable |
| Programs that follow `HTTPS_PROXY` and `SSL_CERT_FILE`, such as most of those in Python or that use OpenSSL | Yes |
| Apps that use Apple's own networking | No: it takes the proxy from the system's settings, which are left alone. A connection that lasts is listed as around the proxy, but only when the app or a helper it started holds it |
| A WebKit window, as in apps built with Tauri, and transfers in the background | **No, and not listed.** macOS makes these connections in processes of its own |
| Apps that accept only their own certificate | No. Listed as not readable |

An app is taken for one built on Chromium when a framework in its
`Contents/Frameworks` holds `Resources/icudtl.dat`, a data file Chromium comes
with, or is named as those of Electron, the Chromium Embedded Framework and
Google Chrome are. This was tried with Electron and with made-up bundles, not
with an installed browser. Another app that has such a file gets the switches
too. A script that starts an app is not recognised: name the app itself.

The first four rows were each checked with a made-up app on macOS. Many
desktop assistants are an Electron app with a helper in Go: expect the
window's traffic, and expect the helper's to be not readable when it was
built with an older Go. Telling the
keychain to trust the run's certificate would open more of them. This
program does not do that and does not ask you to: everything on your Mac
would trust it.

## What it does to your Mac

| | |
|---|---|
| **Only the app goes through the proxy** | It is told to by variables and switches it is started with. The system's proxy settings are not touched |
| **The proxy listens on `127.0.0.1` only**, on a port the system picks | While a run goes on, another program on your Mac could send through it too, and would be in the report |
| **The certificate is made for the run** | Its key is deleted from the disk before the app starts and is gone when mitmproxy ends. No keychain is changed |
| **The app gets an empty profile** | A home folder and, for Electron and Chromium, a data folder of the run. Variables of your terminal that may hold keys are not handed on. An app can still find your real home folder if it looks for it |
| **Nothing of what is sent is kept** | Headers and bodies are searched in memory. No file, no message and no report holds a cookie, a token, an account or a piece of a body |
| **Everything is in one folder**, `/tmp/exposure-live-…`, that only you can open | It is removed at the end, after Ctrl-C, also a second one, and when `exposure-live` is killed. If its helper is killed as well, or had not started yet, the next run removes it |
| **The app and its helpers are stopped** when the run ends | Helpers are looked for once a second. One that cuts itself loose from the app sooner than that may go on running, and so may a program it had macOS open. What it sends within five seconds of the app quitting is recorded, what it sends later is not |
| **No `sudo`** | Nothing here needs it |

The report names the hosts an app talked to. Treat it as private, like a
report of the scanner.

## Why mitmproxy

Three ways were compared before this was written.

| | For | Against |
|---|---|---|
| **Drive an installed mitmproxy** | Reads HTTP/1.1, HTTP/2, WebSocket and other protocols, and says when an app refuses its certificate. Nothing is added to this repository but one script | A person has to install it |
| A proxy of our own | Nothing to install | TLS, HTTP/2, certificates and four decompressors: a dozen crates of exactly the kind this workspace bans, to write again what mitmproxy does well |
| Chromium's own network log | No certificate needed | Sees only Chromium's part of an app, not Node's nor a helper's. Writes everything to disk, cookies and tokens included |
