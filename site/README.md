# The exposure website

A static site: three pages of hand-written HTML, one stylesheet, three small
scripts and self-hosted fonts. There is no build framework, no tracker, no
analytics, and nothing is loaded from another server. A content security
policy on every page holds it to that.

The look is a terminal's, in two themes: black and green, and a light one
with the same green darkened to read on white. The theme follows the
visitor's system until they pick one with the switch in the header; terminals
and commands stay dark in both. The content sits in one narrow centred column,
read from top to bottom, with cards, steps and figures one above the other.
Headings are in a pixel typeface, and a wireframe terrain is drawn behind the
column. Headings and terminal output type themselves out as they come into
view. A visitor who asks for reduced motion gets none of that motion: every
word is there from the start, and the terrain is one still frame.

| Path | What it is |
|---|---|
| `index.html` | The landing page. It opens with the claim and the table a real scan prints, then "Start here", the same in plain words for anyone who uses a Mac, with three steps, and "What it finds", the kinds of finding. Developer and CI use (`diff`, `--fail-on`, JSON) has its own section further down. Its "How to use it" steps show the commands for the system picked above them: macOS, Linux, Windows (not supported, and it says so) or Android packages |
| `sample/index.html` | The sample report page, which frames the report below |
| `sample/report.html`, `sample/report.json` | The report `exposure` writes for the synthetic fixtures in `tests/fixtures`. Generated, never edited by hand |
| `docs/index.html` | Install and docs |
| `assets/site.css` | The one stylesheet, with both themes. Green only, in either: a grade is told apart by fill and outline, `contains` filled and `declares` outlined |
| `assets/boot.js` | Runs before the page paints, to mark that script runs and whether motion is welcome, and to apply the theme the visitor picked |
| `assets/site.js` | The theme switch, copy buttons on commands, a guess at the visitor's system for the steps, the typing, and figures that settle in as they scroll into view |
| `assets/terrain.js` | Draws the wireframe terrain on a canvas behind the column, in the theme's colour |
| `assets/fonts/` | Geist and Geist Mono (`Geist-OFL.txt`) and Departure Mono (`DepartureMono-OFL.txt`), all under the SIL Open Font License |
| `assets/og.png` | The image shown when a link to the site is shared |
| `build.sh` | Builds the site into a folder, writing the sample report afresh |
| `check.py` | Checks a built site before it is published |
| `vercel.json` | Turns off Vercel's Git deployments for every branch; the site is served from Cloudflare (`docs/deploy.md`) |

The scripts make no request. The one thing they store is the theme a
visitor picks with the switch, under `exposure-theme` in that browser's
local storage; a browser that refuses storage still switches, for that page.
Every page is complete without script: it then follows the system's theme,
and the switch is not shown. The system picker is plain CSS: without script it opens on
macOS, and a browser without `:has()` shows the commands for every system,
each labelled.

## Preview

Any static file server works:

```console
$ python3 -m http.server 8000 --directory site
```

Then open <http://localhost:8000/>.

## The sample report

The report on the site is what the scanner on the same commit writes, so it
is generated, not written by hand:

```console
$ site/build.sh --sample        # rewrite site/sample/report.html and report.json
```

The script builds `exposure` from this checkout and scans the fixtures. A
scan of the same fixtures with the same rule pack gives the same bytes, so a
committed sample that differs from a fresh one is out of date. Regenerate it
after a change to the report's wording or stylesheet, to the rule pack, or
to the fixtures. The pages quote a few lines of that report and of the
terminal output; update them in the same change if they move.

## Terminal output on the pages

Every terminal block is what a command printed, copied and not retyped.

- The blocks tagged `exposure 0.3.0` are what that release prints, most of
  them for the apps in `tests/fixtures`; a `…` stands for lines left out.
  The one on the
  sample page is the command `build.sh` runs, from the repository root. The
  one at the top of the landing page is
  `exposure scan Applications/Notes.app --app-cache --installed-items --table-only`
  for *Notes*, the made-up app on a made-up account that
  `crates/xs-cli/tests/hidden.rs` builds in a temporary folder: run with the
  folder that holds `Applications` as the current folder and its `home` as
  `HOME`. That option reads the system's own `Library` too, so one of the
  two coverage notes it counts is about the Mac it ran on: a folder there
  that macOS keeps from a scan.

A table the scanner prints is in a `<pre class="lines table">`, which keeps
its columns and scrolls sideways on a narrow screen. In a terminal the table
is coloured; the pages are green only, so dim text is `.dim`, bold is `.b`
and the terminal's yellow is `.hi`.

## Checks

```console
$ site/build.sh /tmp/exposure-site       # the folder that is published
$ python3 -I site/check.py /tmp/exposure-site
```

`check.py` fails when a page lacks the content security policy or carries
an inline script or style, when anything would load from another server,
when a link inside the site points to a missing file or anchor, or when the
sample report is missing or not the inert page the scanner writes.

## Deploying

`site/` is the whole website, ready to serve as it is: static files, relative
links only, fonts included, the sample report committed. There is no build
step. Point any static host at the `site` folder.

| Host | How |
|---|---|
| **Vercel** | Add New > Project > import this repository. Root Directory: `site`. Framework Preset: **Other**. Leave the Build Command and Output Directory empty. Deploy. From a terminal: `npx vercel deploy site --prod`. |
| **Netlify** | Add new site > Import an existing project > this repository. Base directory: empty. Build command: empty. Publish directory: `site`. Deploy. Without Git, drop the `site` folder on <https://app.netlify.com/drop>. From a terminal: `npx netlify-cli deploy --dir site --prod`. |
| **Cloudflare Pages** | Workers & Pages > Create > Pages > Connect to Git > this repository. Framework preset: **None**. Build command: empty (or `exit 0` if the form asks for one). Build output directory: `site`. Save and Deploy. From a terminal, the project's own deploy builds the site and serves it from a Worker with static assets: `npm run deploy:cf` (see `docs/deploy.md`). |
| **GitHub Pages** | Settings > Pages > Source: **GitHub Actions**. `.github/workflows/pages.yml` then publishes the site on every push to `main` that touches it or the scanner. |

Three things to know:

- **The sample report.** A host that serves the folder as it is serves the
  committed `sample/report.html`. The GitHub Pages workflow instead builds
  `exposure` from the same commit and writes the sample afresh before it
  publishes, and its pull-request check fails when the committed copy is out
  of date. After a change to the scanner, run `site/build.sh --sample` and
  commit the result so every host shows the current report.
- **The share image.** Each page's `og:image` names
  `https://adityaakr.github.io/exposure-scanner/assets/og.png`, because link
  previews need an absolute address. On another host, replace that address
  in `index.html`, `sample/index.html` and `docs/index.html` with your own.
- **The tooling.** `build.sh`, `check.py`, `vercel.json` and this file are
  served too when the folder is published as it is. They hold nothing
  private. `build.sh`, and so the GitHub Pages workflow and the Cloudflare
  deploy, leaves them out.

## Rules for the copy

Every sentence must be true of exposure 0.3.0, the current release, unless
it is marked **Next release** (merged on `main` and listed as unreleased in
the changelog) or **Planned** (not built). A command that does not work in
the current release is faded and has no copy button. Terminal output on the
pages is real: what 0.3.0 prints for the fixtures, or, for a command marked
**Next release**, what `main` prints, and said so; where a scan of your own
Mac is shown, only its shape is, with placeholders. Findings are about the
synthetic fixtures, a made-up app, or are company-level counts; the site
names no third-party app as a finding. Wording states graded facts, as the
report does: "ships", "may access", never "spies".

## Next release: how it is marked, and what to change at a release

What is on `main` and not in the current release is marked in one way, with
three class names and nothing else. Nothing is marked today: everything on
`main` is in 0.3.0. For what is merged from now on:

| In the pages | What it is |
|---|---|
| `<span class="planned next">Next release</span>` | The mark. The sentence or heading it stands in is about `main` |
| `class="until-release"` | Words that are only true until the release, such as "not in 0.3.0". They go when it is out |
| `<div class="code is-planned">`, `<code class="is-planned">` | A command or an option the current release does not have: faded, with no copy button |
| `<div class="term is-planned">`, tagged `main` | Output of `main` |

`grep -rn 'planned next\|until-release\|is-planned' site` lists every one.
When the release that holds them is out:

1. Delete every element with the class `until-release`, with all that is in
   it, and then every `<span class="planned next">Next release</span>` that
   is left.
2. Take `is-planned` off every `code`, `div.code` and `div.term`. Give each
   such `div.code` the attribute `data-copy` in place of its `role` and
   `aria-label`, and change each `term-tag` from `main` to the release, such
   as `exposure 0.4.0`.
3. Replace `0.3.0` with the new version wherever it names the current
   release, in the three pages and in this file: the install commands
   (`--tag`), the page ledes, the step introductions and the hero's kicker.
   Where a sentence that stays compares with the release before, reword it.
   "What's next" on the landing page says which release brought what: there
   the old number stays.
4. Run the commands of the blocks tagged `exposure 0.3.0` again with the new
   release, which prints the table before the lines they show, and bring
   what describes the release up to date: the number of rules (89) and of
   planted markers (359) wherever `index.html` has them, and "The 63 SDKs
   and services it knows", the list under it and the rule pack version in
   `docs/index.html`.
5. Run `site/build.sh --sample`, then the checks below.
