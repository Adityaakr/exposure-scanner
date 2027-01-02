// Makes the pictures of the README and the guide:
//
//   node docs/images/make.mjs
//
// The four pictures of the README are drawn from findings.json, which holds the
// facts with the version, the source and the fingerprint of every app, and from
// notion-diff.txt, which is the whole output of one command. Each is made wide,
// for a computer, and narrow, for a phone, in light and dark. What a command did
// not print says so in the picture. facts.mjs writes the counts.
//
// finding-*.webp is the HTML report of the made-up app of the tests, scanned
// by `exposure` built from this checkout in a temporary home folder.
//
// site/assets/og.png, the picture a shared link shows, has the counts of the
// first picture, in the look of the website.
//
// Needs Node 22 or later, a Rust toolchain, and Chrome or Chromium: set
// CHROME to its program when it is not found. Uses no package.
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "../..");
const work = mkdtempSync(join(tmpdir(), "pictures-"));
const machine = join(work, "machine");
const target = process.env.CARGO_TARGET_DIR ?? join(root, "target");
const exposure = join(target, "release/exposure");

// The report as a phone shows it, and as sharp as its screen.
const WIDTH = 480;
const SCALE = 2;

const chrome = [
  process.env.CHROME,
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/Applications/Chromium.app/Contents/MacOS/Chromium",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
].find((path) => path && existsSync(path));
if (!chrome) throw new Error("no Chrome found: set CHROME to its program");

function run(program, args, options = {}) {
  return execFileSync(program, args, { cwd: root, stdio: ["ignore", "pipe", "inherit"], ...options });
}
const home = { ...process.env, HOME: join(machine, "home") };

const facts = JSON.parse(readFileSync(join(here, "findings.json"), "utf8"));
const escaped = (text) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;");
const bold = (text) => `<b>${escaped(text)}</b>`;
const key = (text) => `<b class="key">${escaped(text)}</b>`;
const soft = (text) => `<span class="soft">${escaped(text)}</span>`;

/** `text` in lines of at most `width`, the later ones indented by `hang`. A date stays on one line. */
function wrapped(text, width, hang = "") {
  const lines = [""];
  for (const word of text.replace(facts.scanned_on, (day) => day.replaceAll(" ", "\u00a0")).match(/^ *[^ ]+|[^ ]+/g)) {
    const line = lines.at(-1);
    if (line && line.length + 1 + word.length > width) lines.push(hang + word);
    else lines[lines.length - 1] = line ? `${line} ${word}` : word;
  }
  return lines;
}

/** The four pictures: lines of markup, for a computer or for a phone. */
const WIDE = 90;
const NARROW = 42;
const boards = {
  "apps-you-know": (narrow) => {
    const of = Math.max(...facts.counts.map(({ row }) => Number(row[0].split(" of ")[1])));
    return [
      bold(`What is inside ${of} apps people use every day`), "",
      ...facts.counts.flatMap(({ count, row: [share, text, examples] }) => {
        const [number, ...rest] = share.split(" ");
        const start = key(number.padStart(2)) + soft(` ${rest.join(" ")}  `) + key("█".repeat(count)) + soft("░".repeat(of - count));
        return narrow ? [start, bold(text), soft(examples), ""] : [`${start}  ${bold(text.padEnd(32))}${soft(examples)}`];
      }),
      ...(narrow ? [] : [""]),
      ...wrapped(`Able to is not doing, and many of these apps need it. Read from each app's files on ${facts.scanned_on}, and laid out from the reports.`, narrow ? NARROW : WIDE).map(soft),
      "", soft("Now look inside yours:"), `${soft("$")} ${bold("exposure scan")}`,
    ];
  },
  "what-changed": (narrow) => {
    const [, command, ...lines] = readFileSync(join(here, "notion-diff.txt"), "utf8").trimEnd().split("\n");
    const width = narrow ? NARROW : 200;
    const shown = lines.flatMap((line) => {
      const paint = line.startsWith("  + ") ? key : line.includes("→") ? bold : soft;
      return line ? wrapped(line, width, line.startsWith("  + ") ? "    " : "").map(paint) : [""];
    });
    return [
      ...wrapped(command.slice(2), width, "  ").map((line, at) => (at ? "" : `${soft("$")} `) + bold(line)), "",
      ...shown, "",
      ...wrapped(`The whole output, from exposure 0.4.0. Both versions are from Notion's own download site.`, narrow ? NARROW : 76).map(soft),
    ];
  },
  "hidden-company": (narrow) => {
    const { asked, leads_to, certificate, answers_in_cache } = facts.hidden_company;
    const steps = [["", asked, "the address the app asks for"], ["  └─ ", leads_to, "where that name leads"],
      ["       └─ ", certificate, narrow ? "who answers" : "who holds the certificate, and answers"]];
    return [
      `${soft("$")} ${bold("exposure scan /Applications/Claude.app")}${narrow ? `\n  ${bold("--app-cache")}` : bold(" --app-cache")}`, "",
      ...wrapped("An address of Anthropic's, answered by another company", narrow ? NARROW : WIDE).map(bold), "",
      ...steps.flatMap(([lead, name, says], at) => {
        const shown = key(lead) + (at === 2 ? key(name) : bold(name));
        return narrow ? [shown, " ".repeat(lead.length) + soft(says)] : [shown + " ".repeat(34 - lead.length - name.length) + soft(says)];
      }), "",
      soft("Look it up yourself:") + (narrow ? "\n" : " ") + escaped(`dig +short ${asked} CNAME`), "",
      ...wrapped(`${answers_in_cache} answers from it in the app's cache on one Mac, ${facts.scanned_on}. Sift checks for fraud: that can protect an account, and it works by collecting what tells one device from another. This shows who answers, not why. Laid out from the report.`, narrow ? NARROW : 80).map(soft),
    ];
  },
  telemetry: (narrow) => {
    const { app, version, rows, address: [address, is] } = facts.telemetry;
    const lead = ["", "└─ ", "   ├─ ", "   └─ "];
    return [
      ...wrapped(`What the telemetry of ${app} ${version} is able to carry`, narrow ? NARROW : WIDE).map(bold), "",
      ...rows.flatMap(([name, says], at) => {
        const shown = key(lead[at]) + (at > 1 ? key(name) : bold(name));
        return narrow ? [shown, soft((at === 2 ? "   │  " : " ".repeat(lead[at].length)) + says)]
          : [shown + " ".repeat(32 - lead[at].length - name.length) + soft(says)];
      }), "",
      ...(narrow ? [bold(address), soft(is)] : [bold(address.padEnd(32)) + soft(is)]), "",
      ...wrapped("The record has a place for the text of a file the agent reads, a .env included.", narrow ? NARROW : 80).map(bold), "",
      ...wrapped("Read from the program, not by exposure scan. It does not show that a file was sent, or where the record goes. A collaborator on Google's repository: with telemetry off, content is removed, events are still sent. A user's test: file text was then not in them, but in requests to the model, as an agent needs. To look for what leaves your own Mac: exposure-live, an early live test.", narrow ? NARROW : 80).map(soft),
    ];
  },
};

function boardPage(lines) {
  return `<!doctype html><meta charset="utf-8"><style>
:root { --back: #ffffff; --ink: #1f2328; --soft: #59636e; --line: #d1d9e0; --key: #8a5a00; }
@media (prefers-color-scheme: dark) { :root { --back: #0d1117; --ink: #e6edf3; --soft: #9198a1;
  --line: #3d444d; --key: #e3a72f; } }
body { margin: 0; background: var(--back); }
#picture { box-sizing: border-box; width: max-content; padding: 22px 26px; background: var(--back);
  border: 1px solid var(--line); border-radius: 8px; }
pre { margin: 0; color: var(--ink); font: 16px/1.6 ui-monospace, Menlo, "DejaVu Sans Mono", monospace; }
.soft { color: var(--soft); } .key { color: var(--key); }
</style><div id="picture"><pre>${lines.join("\n")}</pre></div>`;
}

/** The picture of a shared link: 1200 by 630, with the site's own styles. */
function linkPage() {
  const site = pathToFileURL(join(root, "site/assets")).href;
  const rows = facts.counts.map(({ count, row: [share, text] }) =>
    `<p><b>${share.split(" ")[0]}</b><i>${"<u></u>".repeat(count)}${"<s></s>".repeat(Number(share.split(" of ")[1]) - count)}</i>${escaped(text)}</p>`);
  return `<!doctype html><html lang="en" data-theme="dark"><meta charset="utf-8">
<link rel="stylesheet" href="${site}/site.css"><style>
html, body { margin: 0; width: 1200px; height: 630px; overflow: hidden; }
main { position: absolute; inset: 0; z-index: 1; box-sizing: border-box; padding: 50px 72px; }
.name { display: flex; align-items: center; gap: 16px; font: 34px/1 var(--pixel); color: var(--ink); }
.name img { width: 38px; }
h1 { margin: 34px 0 0; font: 55px/1.14 var(--pixel); color: var(--ink); max-width: none; }
.card { margin-top: 32px; padding: 20px 28px; border: 1px solid var(--green); border-radius: 4px; background: #000; }
.card p { display: flex; align-items: center; gap: 24px; margin: 0; max-width: none; font: 25px/44px var(--mono); color: var(--ink); }
.card b { width: 36px; color: var(--green); font-weight: 600; } .card i { display: flex; gap: 3px; }
.card u, .card s { width: 13px; height: 24px; background: var(--green); } .card s { background: #12331f; }
</style><body><div class="backdrop"><canvas id="terrain"></canvas></div><main>
<div class="name"><img src="${site}/icon.svg" alt="">exposure</div>
<h1>What is inside ${facts.counts[0].row[0].split(" of ")[1]} apps<br>people use every day.</h1>
<div class="card">${rows.join("")}</div>
</main><script src="${site}/terrain.js"></script></body></html>`;
}

/** A browser without a window, driven over its debugging port. */
async function browser() {
  const child = spawn(chrome, [
    "--headless=new", "--remote-debugging-port=0", "--no-first-run", "--hide-scrollbars",
    "--force-color-profile=srgb", `--user-data-dir=${join(work, "chrome")}`, "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  const address = await new Promise((resolve, reject) => {
    let said = "";
    child.stderr.on("data", (bytes) => {
      said += bytes;
      const found = said.match(/ws:\/\/\S+/);
      if (found) resolve(found[0]);
    });
    child.on("exit", () => reject(new Error(`Chrome ended: ${said}`)));
  });
  const pages = await (await fetch(`http://${new URL(address).host}/json/list`)).json();
  const socket = new WebSocket(pages.find((page) => page.type === "page").webSocketDebuggerUrl);
  await new Promise((resolve) => socket.addEventListener("open", resolve));
  let last = 0;
  const waiting = new Map();
  socket.addEventListener("message", ({ data }) => {
    const { id, result, error } = JSON.parse(data);
    if (!waiting.has(id)) return;
    const { resolve, reject } = waiting.get(id);
    waiting.delete(id);
    error ? reject(new Error(error.message)) : resolve(result);
  });
  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      waiting.set(++last, { resolve, reject });
      socket.send(JSON.stringify({ id: last, method, params }));
    });
  const close = async () => {
    const ended = new Promise((resolve) => child.on("exit", resolve));
    child.removeAllListeners("exit");
    child.on("exit", () => {});
    child.kill();
    await Promise.race([ended, new Promise((resolve) => setTimeout(resolve, 2000))]);
  };
  return { send, close };
}

/**
 * Pictures of `file`, light and dark. `find` runs in the page and returns
 * the part to show: {x, y, width, height}.
 */
async function picture(send, name, file, find, wide = 900) {
  for (const scheme of ["light", "dark"]) {
    await send("Emulation.setDeviceMetricsOverride", {
      width: wide, height: 900, deviceScaleFactor: SCALE, mobile: false,
    });
    await send("Emulation.setEmulatedMedia", {
      features: [{ name: "prefers-color-scheme", value: scheme }],
    });
    await send("Page.navigate", { url: pathToFileURL(file).href });
    for (let ready = false; !ready; ) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      const { result } = await send("Runtime.evaluate", {
        expression: `location.href !== "about:blank" && document.readyState === "complete"`,
      });
      ready = result.value;
    }
    const { result, exceptionDetails } = await send("Runtime.evaluate", {
      expression: `(${find})()`, returnByValue: true,
    });
    if (exceptionDetails) throw new Error(exceptionDetails.exception.description);
    const { data } = await send("Page.captureScreenshot", {
      format: "webp", quality: 90, captureBeyondViewport: true, clip: { ...result.value, scale: 1 },
    });
    const path = join(here, `${name}-${scheme}.webp`);
    writeFileSync(path, Buffer.from(data, "base64"));
    console.log(`${name}-${scheme}.webp  ${Math.round(statSync(path).size / 1024)} KB`);
  }
}

try {
  run("cargo", ["build", "--release", "--locked", "--quiet", "--package", "exposure"]);
  // The made-up Mac of crates/xs-cli/tests/hidden.rs, with an app, its cache
  // and what it set up outside itself.
  run("cargo", ["test", "--locked", "--quiet", "--package", "exposure", "--test", "hidden", "the_machine_is_left"], {
    env: { ...process.env, EXPOSURE_MACHINE: machine },
  });

  const names = [];
  for (const [name, lines] of Object.entries(boards)) {
    for (const size of ["wide", "narrow"]) {
      names.push(`${name}-${size}`);
      writeFileSync(join(work, `${name}-${size}.html`), boardPage(lines(size === "narrow")));
    }
  }

  writeFileSync(join(work, "link.html"), linkPage());

  const notes = join(work, "notes.html");
  run(exposure, ["scan", "--no-open", "--no-cache", "--no-table", "--app-cache", "--html", notes,
    "Applications/Notes.app"], { cwd: machine, env: home, stdio: "ignore" });
  if (readFileSync(notes, "utf8").includes(work)) throw new Error(`${notes} holds a path of this machine`);

  const { send, close } = await browser();
  try {
    for (const name of names) {
      await picture(send, name, join(work, `${name}.html`), () => {
        const { width, height } = document.querySelector("#picture").getBoundingClientRect();
        return { x: 0, y: 0, width: Math.ceil(width), height: Math.ceil(height) };
      });
    }
    // The proof of the finding about the app's own host another company
    // answers for, opened as a reader opens it: its first record.
    await picture(send, "finding", notes, () => {
      const finding = [...document.querySelectorAll(".finding")].find((card) =>
        card.textContent.includes("hexagon-cdn.com") && card.textContent.includes("first-party name"));
      for (const proof of finding.querySelectorAll("details")) proof.open = true;
      const title = [...finding.querySelectorAll("*")].find((part) =>
        part.children.length === 0 && /^Evidence: \d+ records$/.test(part.textContent.trim()));
      const card = finding.getBoundingClientRect();
      const top = title.getBoundingClientRect().top + scrollY - 16;
      const record = title.nextElementSibling;
      const first = record.matches("ol, ul") ? record.firstElementChild : record;
      const end = first.getBoundingClientRect().bottom + scrollY + 4;
      return { x: card.left + 2, y: top, width: card.width - 4, height: end - top };
    }, WIDTH);
    await send("Emulation.setDeviceMetricsOverride", { width: 1200, height: 630, deviceScaleFactor: 1, mobile: false });
    await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
    await send("Page.navigate", { url: pathToFileURL(join(work, "link.html")).href });
    await new Promise((resolve) => setTimeout(resolve, 1000));
    await send("Runtime.evaluate", { expression: "document.fonts.ready.then(() => 1)", awaitPromise: true });
    const { data } = await send("Page.captureScreenshot", { format: "png" });
    writeFileSync(join(root, "site/assets/og.png"), Buffer.from(data, "base64"));
    console.log("site/assets/og.png");
  } finally {
    await close();
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}
