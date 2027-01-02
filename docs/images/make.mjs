// Makes the pictures of the README from the code of this checkout:
//
//   node docs/images/make.mjs
//
// It builds `exposure`, scans the synthetic apps of the tests with it, and
// takes pictures of what came out: the HTML report as it is, and the output
// in a terminal with its own text and colours. Nothing in a picture is
// written here but the command line above the output, which is the one that
// was run. The home folder is a temporary one, so no picture can hold
// anything of the person who makes it.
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

// As wide as a phone can still show readably, and as sharp as its screen.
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
const home = { ...process.env, HOME: join(machine, "home"), TERM: "xterm-256color" };
delete home.NO_COLOR;

/** What `exposure` prints in a terminal, colours included. */
function inTerminal(args) {
  const command = [exposure, ...args];
  const script =
    process.platform === "darwin"
      ? ["-q", "/dev/null", ...command]
      : ["-qec", command.map((word) => `'${word}'`).join(" "), "/dev/null"];
  const printed = run("script", script, { env: home }).toString();
  return printed.replace(/\r/g, "").replace(/^\^D[\b]+|^\x04?[\b]+/, "");
}

/** The output as a page: its text and its colours, in a frame. */
function terminalPage(command, output) {
  const escape = (text) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  let open = 0;
  const body = output
    .split(/(\x1b\[[\d;]*m)/)
    .map((part) => {
      const code = part.match(/^\x1b\[([\d;]*)m$/);
      if (!code) return escape(part);
      if (code[1] === "" || code[1] === "0") {
        const close = "</span>".repeat(open);
        open = 0;
        return close;
      }
      open += 1;
      return `<span class="${code[1].split(";").map((n) => `c${n}`).join(" ")}">`;
    })
    .join("");
  return `<!doctype html><meta charset="utf-8"><style>
:root { --back: #ffffff; --ink: #1f2328; --soft: #59636e; --line: #d1d9e0;
  --c31: #b3261e; --c32: #1a7f37; --c33: #8a5a00; --c34: #0969da; --c35: #8250df; --c36: #0a7480; }
@media (prefers-color-scheme: dark) { :root { --back: #0d1117; --ink: #e6edf3; --soft: #9198a1;
  --line: #3d444d; --c31: #ff7b72; --c32: #3fb950; --c33: #d29922; --c34: #4493f8; --c35: #ab7df8; --c36: #39c5cf; } }
body { margin: 0; background: var(--back); }
#picture { box-sizing: border-box; width: ${WIDTH}px; margin-bottom: 2px; padding: 16px; background: var(--back);
  border: 1px solid var(--line); border-radius: 8px; }
pre { margin: 0; color: var(--ink); font: 13.5px/1.5 ui-monospace, Menlo, "DejaVu Sans Mono", monospace; }
.c1 { font-weight: 700; } .c2 { color: var(--soft); }
.c31 { color: var(--c31); } .c32 { color: var(--c32); } .c33 { color: var(--c33); }
.c34 { color: var(--c34); } .c35 { color: var(--c35); } .c36 { color: var(--c36); }
</style><div id="picture"><pre><span class="c2">$</span> <span class="c1">${escape(command)}</span>

${body}${"</span>".repeat(open)}</pre></div>`;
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
async function picture(send, name, file, find) {
  for (const scheme of ["light", "dark"]) {
    await send("Emulation.setDeviceMetricsOverride", {
      width: WIDTH, height: 900, deviceScaleFactor: SCALE, mobile: false,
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

  const words = ["scan", "--table-only", "tests/fixtures/macos"];
  const printed = inTerminal(words);
  // The findings, without the notes below them: the README says what the
  // grades mean, and their lines would make the text too small for a phone.
  const table = printed.slice(0, printed.indexOf("contains: the app ships")).replace(/(\s|\x1b\[[\d;]*m)+$/, "");
  if (!table.includes("contains, high")) throw new Error(`no table in: ${printed}`);
  const terminal = join(work, "terminal.html");
  writeFileSync(terminal, terminalPage(`exposure ${words.join(" ")}`, table));

  const report = join(work, "report.html");
  const fixtures = ["macos/Skeleton.app", "macos/ElectronSkeleton.app", "android/Skeleton.apk",
    "browser/Extensions", "browser/addon@example.org.xpi"];
  run(exposure, ["scan", "--no-open", "--no-cache", "--no-table", "--html", report,
    ...fixtures.map((path) => `tests/fixtures/${path}`)], { env: home, stdio: "ignore" });

  const notes = join(work, "notes.html");
  run(exposure, ["scan", "--no-open", "--no-cache", "--no-table", "--app-cache", "--html", notes,
    "Applications/Notes.app"], { cwd: machine, env: home, stdio: "ignore" });
  for (const page of [terminal, report, notes]) {
    if (readFileSync(page, "utf8").includes(work)) throw new Error(`${page} holds a path of this machine`);
  }

  const { send, close } = await browser();
  try {
    await picture(send, "terminal", terminal, () => {
      const { width, height } = document.querySelector("#picture").getBoundingClientRect();
      return { x: 0, y: 0, width, height: Math.ceil(height) };
    });
    // The report from "What needs your attention" to its second entry.
    await picture(send, "report", report, () => {
      const top = document.querySelector("#summary h2").getBoundingClientRect().top + scrollY - 20;
      const end = document.querySelector("#summary ol.first > li:nth-child(2)").getBoundingClientRect().bottom + scrollY + 4;
      return { x: 0, y: top, width: innerWidth, height: end - top };
    });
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
    });
  } finally {
    await close();
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}
