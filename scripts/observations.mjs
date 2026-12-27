// Convert publisher-supplied data files only. We never request listed URLs.
import Papa from "papaparse";
import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { setDefaultAutoSelectFamilyAttemptTimeout } from "node:net";
import { setTimeout as wait } from "node:timers/promises";
import { parseObservations } from "../src/observations.ts";
import { gzipSync, gunzipSync } from "node:zlib";
import { feedKey } from "../src/feedKey.ts";
const dest = new URL("../public/network/", import.meta.url);
await mkdir(dest, { recursive: true });
// Allow a slower IPv4 connection to finish on dual-stack runners.
setDefaultAutoSelectFamilyAttemptTimeout(4000);
class TemporaryFailure extends Error {}
async function download(url, maxBytes) {
  const r = await fetch(url, {
    redirect: "error",
    signal: AbortSignal.timeout(60000),
  });
  if (r.status >= 500 || r.status === 408)
    throw new TemporaryFailure("Publisher HTTP " + r.status);
  if (r.status !== 200 || !r.body) throw Error("Publisher HTTP " + r.status);
  const chunks = [];
  let n = 0;
  for await (const b of r.body) {
    n += b.length;
    if (n > maxBytes) throw Error("Oversized source list");
    chunks.push(b);
  }
  return {
    bytes: Buffer.concat(chunks),
    modified: r.headers.get("last-modified"),
  };
}
async function read(url, maxBytes) {
  const { bytes, modified } = await download(url, maxBytes);
  return {
    text: new TextDecoder("utf-8", { fatal: true }).decode(bytes),
    modified,
  };
}
async function currentPhishing() {
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      return await read(
        "https://phish.co.za/latest/phishing-links-ACTIVE.txt",
        32 * 1024 * 1024,
      );
    } catch (error) {
      const transient =
        error instanceof TemporaryFailure ||
        error.name === "TimeoutError" ||
        [
          "ENETUNREACH",
          "ECONNRESET",
          "EAI_AGAIN",
          "ETIMEDOUT",
          "UND_ERR_CONNECT_TIMEOUT",
          "UND_ERR_SOCKET",
        ].includes(error.cause?.code);
      if (!transient) throw error;
      if (attempt < 2) await wait(1500 * (attempt + 1));
    }
  }
}
async function previousPhishing(license) {
  const base = "https://faisal-alkh.github.io/SOC-Toolkit/network/";
  const priorLicense = await read(base + "phishing-LICENSE.txt", 25000);
  if (priorLicense.text !== license)
    throw Error("Previous phishing index license mismatch");
  const { bytes } = await download(base + "phishing.idx", 12 * 1024 * 1024);
  const text = gunzipSync(bytes, {
    maxOutputLength: 24 * 1024 * 1024,
  }).toString("utf8");
  const snapshot = parseObservations("phishing", text);
  if (
    snapshot.entries.size < 10000 ||
    Date.now() - Date.parse(snapshot.date) > 48 * 3600000
  )
    throw Error("Previous phishing index incomplete or too old");
  console.warn(
    "Publisher temporarily unavailable. Keeping validated phishing index dated",
    snapshot.date,
  );
  await writeFile(new URL("phishing.idx", dest), bytes);
}
const digest = (key) => createHash("sha256").update(key).digest("base64");
async function emit(kind, date, records) {
  const lines = [...records].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  if (
    lines.length < (kind === "file" ? 500 : 2000) ||
    lines.length > 250000 ||
    !(date > 0 && date <= Date.now() + 3600000)
  )
    throw Error("Invalid " + kind + " snapshot");
  const header = {
    version: 1,
    kind,
    date: new Date(date).toISOString(),
    count: lines.length,
  };
  const raw =
    JSON.stringify(header) +
    "\n" +
    lines.map(([key, data]) => key + data).join("\n") +
    "\n";
  if (Buffer.byteLength(raw) > 24 * 1024 * 1024)
    throw Error("Large " + kind + " snapshot");
  await writeFile(new URL(kind + ".idx", dest), gzipSync(raw));
  console.log(kind, lines.length, header.date);
}
async function phishing() {
  const { text: license } = await read(
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/LICENSE",
    25000,
  );
  if (
    !license.startsWith("MIT License") ||
    !license.includes("Phishing.Database Contributors") ||
    !license.includes("Permission is hereby granted")
  )
    throw Error("Review phishing database license");
  const current = await currentPhishing();
  await writeFile(new URL("phishing-LICENSE.txt", dest), license);
  if (!current) return previousPhishing(license);
  const { text, modified } = current;
  const records = new Map();
  for (const line of text.split(/\r?\n/)) {
    const key = feedKey("phishing", line.trim());
    if (key) records.set(digest(key), "");
  }
  if (records.size < 10000) throw Error("Invalid phishing feed");
  await emit("phishing", Date.parse(modified || "") || Date.now(), records);
}
async function community() {
  const { text } = await read(
    "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/year.csv",
    48 * 1024 * 1024,
  );
  const parsed = Papa.parse(text, { delimiter: ",", skipEmptyLines: true });
  if (parsed.errors.length > 10 || parsed.data.length > 500000)
    throw Error("Unexpected TweetFeed format");
  const tables = { domain: new Map(), file: new Map(), url: new Map() };
  let date = 0;
  for (const row of parsed.data) {
    const [when, , type, value, tags] = row;
    if (row.length !== 6 || !/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(when))
      continue;
    const t = Date.parse(when.replace(" ", "T") + "Z");
    if (!Number.isFinite(t) || t > Date.now() + 3600000) continue;
    const kind = type === "md5" || type === "sha256" ? "file" : type;
    if (!Object.hasOwn(tables, kind)) continue;
    const key = feedKey(kind, value);
    if (!key) continue;
    const id = digest(key);
    const day = when.slice(0, 10);
    const labels = [...new Set(tags.match(/#[a-zA-Z0-9_-]{1,32}\b/g) ?? [])]
      .slice(0, 4)
      .join(" ");
    const table = tables[kind];
    if (!table.has(id) || table.get(id).slice(0, 10) <= day)
      table.set(id, day + labels);
    date = Math.max(date, t);
  }
  for (const [kind, table] of Object.entries(tables))
    await emit(kind, date, table);
}
await Promise.all([phishing(), community()]);
