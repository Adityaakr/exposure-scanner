// Writes findings.json, the facts behind the pictures and docs/findings.md:
//
//   node docs/images/facts.mjs DIR
//
// DIR holds the JSON report of each app and apps.tsv, one line for each app:
// its report's file name, the name people know it by, where it was downloaded,
// and the SHA-256 of that download ("-" for an app read where it is installed).
// The reports stay out of the repository. What is copied from them is, for each
// finding of medium or high confidence, one marker and the file it is in.
//
// ASIDE is what was taken out after the marker was looked up in the app's own
// file, why, and the version of each app it was looked up in. Another version
// stops the script: look the marker up again. Nothing else is left out by hand.
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const [dir] = process.argv.slice(2);
const read = (name) => JSON.parse(readFileSync(join(dir, name), "utf8"));

const ASIDE = [
  {
    id: "sdk/cloudflare-turnstile", name: "Cloudflare Turnstile",
    apps: { Arc: "1.178.2", Canva: "1.130.1", Claude: "7.37095.0", Dia: "1.63.0" },
    why: "its address is one entry in a list: of hosts the app allows in Canva and Claude, and of captcha services Chromium counts in Arc and Dia. Turnstile's own code is not there",
  },
  {
    id: "sdk/capability-input-monitoring", name: "Input monitoring outside the app", apps: { Dropbox: "283.4.6250" },
    why: "the call is in PyObjC, a library that offers Python nearly every call of macOS. Nothing in the file shows that Dropbox's own code asks for it",
  },
  {
    id: "sdk/capability-local-network-discovery", name: "Local network discovery", apps: { Dropbox: "283.4.6250" },
    why: "the name is in PyObjC, in the same library's copy of Foundation. Nothing in the file shows that Dropbox's own code asks for it",
  },
];
const ABLE = [
  ["sdk/capability-screen-capture", "can capture the screen", "Zoom, Notion, Canva"],
  ["sdk/capability-process-list", "can list your running programs", "Spotify, Signal, Cursor"],
  ["sdk/capability-window-list", "can list your open windows", "Slack, Figma, Loom"],
  ["sdk/capability-hardware-id", "can read a hardware ID", "VS Code, Miro, Dropbox"],
  ["sdk/capability-input-monitoring", "can see input outside the app", "Grammarly, Telegram, 1Password"],
];
// Names the company too, as "Segment in Arc".
const OTHERS = ["hold another company's code", "Segment in Arc, Braze in Canva"];

function aside(id, app, version) {
  const entry = ASIDE.find((entry) => entry.id === id && app in entry.apps);
  if (entry && entry.apps[app] !== version)
    throw new Error(`${entry.name} in ${app} was looked up in ${entry.apps[app]}, not in ${version}: look it up again`);
  return Boolean(entry);
}

function found(report, app, version) {
  return report.claims
    .filter((claim) => claim.type === "channel" && claim.confidence !== "low")
    .filter((claim) => claim.category === "device_inspection" || (claim.company && claim.party !== "first"))
    .filter((claim) => !aside(claim.object.id, app, version))
    .map((claim) => {
      // The app's own code first, then the record the report puts first.
      const proofs = claim.evidence.map((id) => report.evidence[id].proof);
      const { token, where, example, matcher } = proofs.find(({ scope }) => scope === "app_code") ?? proofs[0];
      const file = matcher === "content_literal" && example ? `${where} > ${example}` : where;
      return { id: claim.object.id, name: claim.object.name, category: claim.category, confidence: claim.confidence, token, file };
    });
}

const apps = readFileSync(join(dir, "apps.tsv"), "utf8").trim().split("\n").map((line) => {
  const [file, name, source, sha256] = line.split("\t");
  const report = read(file);
  const { subject } = Object.values(report.evidence).find(({ kind }) => kind === "artifact");
  return {
    name, platform: subject.platform, version: subject.version, source, download_sha256: sha256, scanned_digest: subject.digest,
    permissions: report.claims.filter((claim) => claim.type === "access").length, found: found(report, name, subject.version),
  };
}).sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));

const mac = apps.filter(({ platform }) => platform === "macos");
const having = (test) => mac.filter((app) => app.found.some(test)).map(({ name }) => name);
const row = (names, text, examples) => {
  for (const name of examples.split(", ").map((part) => part.split(" in ").at(-1)))
    if (!names.includes(name)) throw new Error(`${name} is no example of: ${text}`);
  return { count: names.length, row: [`${names.length} of ${mac.length}`, text, examples] };
};
const counts = ABLE.map(([id, text, examples]) => row(having((finding) => finding.id === id), text, examples));
counts.push(row(having((finding) => finding.category !== "device_inspection"), ...OTHERS));
counts.sort((a, b) => b.count - a.count);

const path = join(here, "findings.json");
const kept = JSON.parse(readFileSync(path, "utf8"));
writeFileSync(path, `${JSON.stringify({ ...kept, counts, set_aside: ASIDE, apps }, null, 1)}\n`);

// The two tables of docs/findings.md, to paste there.
const category = { analytics: "analytics", attribution: "attribution", profiling: "profiling", crash_reporting: "crash reports",
  fraud_detection: "fraud checks", customer_messaging: "customer messages" };
console.log("| App | Code of other companies |\n|---|---|");
for (const app of mac) {
  const names = app.found.filter(({ category }) => category !== "device_inspection")
    .map((finding) => `${finding.name} (${category[finding.category] ?? finding.category})`);
  console.log(`| ${app.name} ${app.version} | ${names.join(", ") || "None found"} |`);
}
console.log("\n| App | Screen | Programs | Windows | Hardware ID | Input | Wi-Fi |\n|---|:-:|:-:|:-:|:-:|:-:|:-:|");
const columns = [...ABLE.map(([id]) => id), "sdk/capability-wifi-lookup"];
for (const app of mac)
  console.log(`| ${app.name} | ${columns.map((id) => (app.found.some((finding) => finding.id === id) ? "●" : "")).join(" | ")} |`);
