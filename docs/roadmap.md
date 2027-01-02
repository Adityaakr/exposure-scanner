# Roadmap

## Platforms

| Platform | Status |
|---|---|
| macOS on Apple silicon | First supported platform. Installed apps are found automatically. Tested in CI on every merge and nightly. |
| Linux | The CI platform for the portable core: every check runs there on every change. Scans the paths you name. |
| Android packages (`.apk`) and app bundles (`.aab`) | Scanned by path on any OS. |
| Browser extensions | Chromium-family browsers and Firefox: found automatically in your profiles on macOS, scanned by path elsewhere. |
| Phones, iOS exports, browser history | Milestone 2. |
| Windows | Not planned yet. |

## Milestones

| Milestone | Ships | Status |
|---|---|---|
| **1. Static truth** | Rust core, evidence format, rule pack, collectors for macOS bundles, Electron apps and Android packages, resolver, HTML report | **Done: v0.1.0** |
| 2. Phone and browser | iOS report import, Android phones over adb, browser join, browser extension audit, OS permission stores | Started: the browser extension audit is done |
| 3. Fix and diff | Fix recipes with an undo log, snapshots, a diff between scans | Started: `exposure diff` between two reports is done (v0.2.0) |
| 4. Confirmed | Platform data-archive adapters, lab capture | Planned |
| 5. Public index | Scans of popular apps published per artifact hash; a signature contribution workflow | Planned |

Milestone 1 in detail:

| Part | Status |
|---|---|
| Workspace, guardrails, CI on Linux and macOS | Done |
| Evidence format v1: canonical JSON, record ids, evidence set | Done |
| Rule pack: source format, compiler and lints, signature check, signed built-in pack of 102 rules | Done |
| Match engine: literal search with boundaries, exact and prefix tables, false-positive controls | Done |
| Collectors: macOS bundles, Electron apps, Android packages | Done |
| Browser extension collector (ahead of milestone 2) | Done |
| What each app may access (`requested`) | Done |
| Resolver: companies, vendors, first or third party, headline counts | Done |
| Scan scheduler: app discovery, one largest-first queue, per-app failure handling | Done |
| HTML report grouped by company, with every record, coverage and limits | Done |
| Local results cache and warm scan | Done; removing entries of deleted apps automatically is a follow-up |
| Gates: canary recall, negative-control corpus, speed gates on the reference laptop (CI runs the benchmark on fixtures for memory and determinism) | Done |
| One-command scan: report to a private folder, opened in the browser, checklist in the terminal | Done |
| Release preparation: threat model, dispute process, reproducible-build check, v0.1.0 | Done |
| Exodus layer and the differential test against Exodus reports | Follow-up |
