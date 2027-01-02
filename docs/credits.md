# Licences, data sources and thanks

## Licences and data sources

| What | Licence |
|---|---|
| Code | [Apache-2.0](../LICENSE) |
| The project's own rules and company map (`rules/core/`, `rules/dist/`) | [CC BY 4.0](../LICENSES/CC-BY-4.0.txt) |
| Signatures converted from Exodus Privacy (`rules/exodus/`, not yet populated) | [ODbL 1.0](../LICENSES/ODbL-1.0.txt), kept in a separate file and never merged with other layers |
| The Public Suffix List compiled into the binary | [MPL 2.0](https://mozilla.org/MPL/2.0/) |

Every rule and every company entry is written from the vendor's own source
code, documentation and company pages, and cites them. Entries are not copied
from DuckDuckGo Tracker Radar, Ghostery TrackerDB, Disconnect, the IAB Europe
vendor list or F-Droid's `suss.json`, whose licences do not allow it. See
[`NOTICE`](../NOTICE).

## Acknowledgements

- [Exodus Privacy](https://reports.exodus-privacy.eu.org/), whose tracker
  reports showed what static analysis of Android apps can establish, and
  whose caveat this project shares: a signature found in an app is not proof
  that the tracker is active.
- The [Public Suffix List](https://publicsuffix.org/), used to cut host names
  down to their registrable domain.
- The Rust crates this project is built on, among them
  [`aho-corasick`](https://crates.io/crates/aho-corasick),
  [`miniz_oxide`](https://crates.io/crates/miniz_oxide),
  [`plist`](https://crates.io/crates/plist),
  [`psl`](https://crates.io/crates/psl),
  [`minisign-verify`](https://crates.io/crates/minisign-verify),
  [`rayon`](https://crates.io/crates/rayon) and
  [`serde`](https://crates.io/crates/serde).
- The open-source apps used as test fixtures, among them Bitwarden, Logseq,
  NetNewsWire, Maccy, AltTab and NewPipe.
