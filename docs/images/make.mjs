// Makes the pictures of the README and the guide:
//
//   node docs/images/make.mjs
//
// The pictures of Claude are made from claude.txt, the whole text one real
// scan printed, on one Mac, with the command it was. Its first line says which
// version of the app was scanned, when, and with what. A picture is
// that text cropped: whole lines of it, in their order, with the colours the
// terminal gives them, and a dashed line where lines are left out. Nothing is
// added to it or changed in it. To show a newer version of the app, scan it
// again with that command, replace the text, and read it before you commit it:
// it must hold no title, account, user name or folder of yours.
//
// finding-*.webp is the HTML report of the made-up app of the tests, scanned
// by `exposure` built from this checkout in a temporary home folder.
//
// site/assets/og.png, the picture a shared link shows, has the same finding
// from claude.txt, in the look of the website.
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

/** One line of the output, with the colours `exposure` gives it in a terminal. */
function coloured(line) {
  const text = line.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  if (/^(App|  Company|    What was found .*confidence)$/.test(line)) return `<span class="c2">${text}</span>`;
  if (/^  (Behind a first-party name|Code that can inspect the device)$/.test(line)) return `<span class="c33">${text}</span>`;
  return text
    .replace(/^(\S.*) (\([^()]* app\))$/, '<span class="c1">$1</span> <span class="c2">$2</span>')
    .replace(/  contacts(?=, (high|medium|low)$)/, '  <span class="c33">contacts</span>');
}

/**
 * Whole lines of a saved output, as a page. `parts` are the pieces to show,
 * each from the line that starts with its first text to the one that starts
 * with its second.
 */
function terminalPage(saved, parts) {
  const [, command, ...lines] = readFileSync(join(here, saved), "utf8").trimEnd().split("\n");
  let from = 0;
  const shown = parts.map(([first, last]) => {
    const start = lines.findIndex((line, at) => at >= from && line.startsWith(first));
    const end = lines.findIndex((line, at) => at >= start && line.startsWith(last));
    if (start < 0 || end < 0) throw new Error(`${saved} has no lines from "${first}" to "${last}"`);
    from = end + 1;
    return `<pre>${lines.slice(start, end + 1).map(coloured).join("\n")}</pre>`;
  });
  return `<!doctype html><meta charset="utf-8"><style>
:root { --back: #ffffff; --ink: #1f2328; --soft: #59636e; --line: #d1d9e0; --c33: #8a5a00; }
@media (prefers-color-scheme: dark) { :root { --back: #0d1117; --ink: #e6edf3; --soft: #9198a1;
  --line: #3d444d; --c33: #d29922; } }
body { margin: 0; background: var(--back); }
#picture { box-sizing: border-box; width: max-content; padding: 14px 16px; background: var(--back);
  border: 1px solid var(--line); border-radius: 8px; }
pre { margin: 0; color: var(--ink); font: 13.5px/1.5 ui-monospace, Menlo, "DejaVu Sans Mono", monospace; }
pre + pre { margin-top: 9px; padding-top: 9px; border-top: 1px dashed var(--soft); }
pre.command + pre { margin-top: 12px; padding-top: 0; border: 0; }
.c1 { font-weight: 700; } .c2 { color: var(--soft); } .c33 { color: var(--c33); }
</style><div id="picture"><pre class="command"><span class="c2">$</span> <span class="c1">${command.replace(/^\$ /, "")}</span></pre>${shown.join("")}</div>`;
}

/** The picture of a shared link: 1200 by 630, with the site's own styles. */
function linkPage() {
  const lines = readFileSync(join(here, "claude.txt"), "utf8").split("\n");
  const line = (start) => lines.find((text) => text.startsWith(start));
  const address = line("    s-cdn.anthropic.com").trim().split(/ {2,}/);
  const answer = lines.indexOf(line("      Answered by")); // and the line after it
  const sentence = `${lines[answer]} ${lines[answer + 1]}`.trim().replace(/ +/g, " ");
  const [, app, version, day] = lines[0].match(/^# (\w+) (\S+) for macOS, scanned on ([^,]+?) on one Mac/);
  const site = pathToFileURL(join(root, "site/assets")).href;
  return `<!doctype html><html lang="en" data-theme="dark"><meta charset="utf-8">
<link rel="stylesheet" href="${site}/site.css"><style>
html, body { margin: 0; width: 1200px; height: 630px; overflow: hidden; }
main { position: absolute; inset: 0; z-index: 1; box-sizing: border-box; padding: 54px 72px; }
.name { display: flex; align-items: center; gap: 16px; font: 36px/1 var(--pixel); color: var(--ink); }
.name img { width: 40px; }
h1 { margin: 44px 0 0; font: 62px/1.14 var(--pixel); color: var(--ink); max-width: none; }
.card { margin-top: 40px; border: 1px solid var(--green); border-radius: 4px; background: #000; }
.card p { margin: 0; max-width: none; }
.card .top { display: flex; justify-content: space-between; padding: 14px 24px; border-bottom: 1px solid var(--line);
  font: 19px/1.3 var(--mono); color: var(--muted); }
.card .host { padding: 20px 24px 0; font: 600 32px/1.3 var(--mono); color: var(--ink); }
.card .host span { color: var(--green); font-size: 22px; margin-left: 14px; }
.card .says { padding: 10px 24px 22px; font: 23px/1.5 var(--mono); color: var(--prose); }
</style><body><div class="backdrop"><canvas id="terrain"></canvas></div><main>
<div class="name"><img src="${site}/icon.svg" alt="">exposure</div>
<h1>See which companies are<br>inside your apps.</h1>
<div class="card"><p class="top"><span>Behind a first-party name</span><span>${app} ${version}, ${day}</span></p>
<p class="host">${address[0]}<span>${address[1]}</span></p><p class="says">${sentence}</p></div>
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

  // The first picture leaves out what the other two are about.
  const pages = {
    claude: [["Claude ", "    Sift "], ["  Cloudflare", "    s-cdn.anthropic.com"], ["  Code that can", "    Screen capture"]],
    "claude-address": [["  Behind a first-party name", "      certificate for"]],
    "claude-carried": [["  Sift Science", "        About the request"]],
  };
  for (const [name, parts] of Object.entries(pages)) {
    writeFileSync(join(work, `${name}.html`), terminalPage("claude.txt", parts));
  }

  writeFileSync(join(work, "link.html"), linkPage());

  const notes = join(work, "notes.html");
  run(exposure, ["scan", "--no-open", "--no-cache", "--no-table", "--app-cache", "--html", notes,
    "Applications/Notes.app"], { cwd: machine, env: home, stdio: "ignore" });
  if (readFileSync(notes, "utf8").includes(work)) throw new Error(`${notes} holds a path of this machine`);

  const { send, close } = await browser();
  try {
    for (const name of Object.keys(pages)) {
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
