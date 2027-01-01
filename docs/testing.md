# Testing and the six properties

"It works" is defined by six properties from the project's specification.
Each has an automated test. All run in CI except the absolute speed gates
(cold scan under 60 s, warm scan under 5 s, scaling), which are verified on
the reference laptop with `cargo xtask bench --strict`; CI runs the
benchmark on the fixtures for its memory and determinism gates.

| Property | Pass condition | Test | Runs |
|---|---|---|---|
| **Finds what is there** | At least 95% recall of planted SDK markers | `canary`: every token of every rule of the built-in pack is planted the way the SDK leaves it (framework folders, Objective-C classes and strings in Mach-O files, privacy manifests, DEX classes and strings, manifest components and files in APKs, npm packages and script literals in asar archives, hosts, parameter names and DNS aliases in the entries of an HTTP cache), one synthetic app per rule and kind of witness, and scanned through the real collectors: 359 of 359 plants found for the 89 rules. Real apps pinned by hash give their expected findings | Every change |
| **Does not cry wolf** | No channel to another company than the app's publisher, at any grade, in a negative control | `negative_corpus`: 30 real apps pinned by hash, 15 for Android and 15 for macOS, including hard negatives: a browser that embeds Chromium (Cromite), two ad blockers (RethinkDNS, personalDNSfilter), Electron apps (VSCodium, Bitwarden desktop), an app whose bundled data names dozens of SDKs (TrackerControl), and one whose bundled documentation holds an analytics snippet (Bitwarden desktop). An app's own update feed is allowed even when another company, such as GitHub, hosts it | A subset of 8 on every change; all 30 nightly |
| **Deterministic** | Same evidence and rule pack give a byte-identical report | Input order (sorted, reversed, shuffled), thread count, install location and cache state (off, empty, full, damaged); committed fixture reports reproduce on Linux and macOS | Every change |
| **Private** | No socket opened during a scan | Dependency bans, symbol audit, network namespace, `strace`, macOS sandbox, each with a control that must be caught | Every change |
| **Fast** | Cold scan under 60 s, warm scan under 5 s, memory under 200 MB, 3x at 8 threads | `cargo xtask bench --strict` on the apps installed on the reference laptop (an Apple M5): 16 apps and 8 extensions, 6.85 GB, read in 1.63 s with an empty results cache and in 0.11 s with nothing changed, 41 MB at most, 4.48x at 8 threads, one report across 17 runs (measured 2026-11-22; the page cache was not dropped, which needs `sudo`, and does not hold all of the apps). CI runs the benchmark on the fixtures for its memory and determinism gates | Memory and determinism every change; timing gates on the reference laptop before a release |
| **Honest** | Every finding shows its grade and the raw record behind it | A report that cites a missing record fails to render; the HTML page is read back to find every claim's grade, confidence and records | Every change |

Parsers also run under property tests with arbitrary and damaged input. The
zip, DEX, Android manifest, Android resource table, app bundle and extension
manifest parsers, the readers of an HTTP cache entry, its certificate, a
launchd job file and a Native Messaging manifest, and the Android collector
run under libFuzzer for 60 s per target in CI.

```console
$ cargo test --workspace --all-features
$ cargo clippy --workspace --all-targets --all-features -- -D warnings
$ cargo deny check               # dependency bans, licences, advisories
$ cargo xtask pack check         # rule sources, compiled pack and signature agree
$ cargo xtask guardrails         # deliberate violations must fail the build
$ cargo xtask no-network         # a scan opens no socket
$ cargo xtask bench --strict     # speed, memory and determinism gates on the installed apps
$ cargo xtask repro              # two clean builds of HEAD give the same binary
$ cargo xtask weight             # the release binary is within its size budget
$ fuzz/run.sh 60                 # every fuzz target for 60 s (nightly, cargo-fuzz)
```

Tests that scan real apps need them in a local cache folder and pass with a
notice without it; see [`tests/fixtures/README.md`](../tests/fixtures/README.md).
`cargo xtask fixtures negatives --dir DIR --all` fetches the negative corpus.

How a build is checked to be the one its source gives is in the README, under
[Releases and verifying a build](../README.md#releases-and-verifying-a-build).

## Light to get and to run

A size budget keeps the scanner small, and CI fails a change that breaks
it (`cargo xtask weight`, on Linux on every change and on macOS on
merges and nightly). It is a constant in `xtask/src/weight.rs`, and
raising it is a change a reviewer sees.

| Budget | Limit | Today |
|---|---|---|
| The release binary | 4.4 MB | 3.5 MB for macOS on Apple silicon, 3.8 MB for macOS on Intel, 3.6 MB and 4.1 MB for Linux on arm64 and x86-64 (static) |

`cargo xtask weight` also prints how many crates from crates.io the binary
is built from on the machines a release is built for. Today it is 48: 43
linked in, 5 used only while compiling. Nothing fails on that number.

The release workflow holds every binary of a release to the size budget as
well, and runs each one before it is attached: see
[Releasing](releasing.md).
