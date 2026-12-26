// Optional public feeds. A missing source means unavailable, never an empty list.
import { mkdir, writeFile } from "node:fs/promises";
import { isIPv4 } from "node:net";

async function download(url, limit) {
  const response = await fetch(url, {
    redirect: "error",
    signal: AbortSignal.timeout(30000),
  });
  if (response.status !== 200 || !response.body)
    throw Error("HTTP " + response.status);
  const chunks = [];
  let length = 0;
  for await (const chunk of response.body) {
    length += chunk.length;
    if (length > limit) throw Error("Oversized feed");
    chunks.push(chunk);
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(
    Buffer.concat(chunks),
  );
}

function cins(text) {
  const ips = text.trim().split(/\r?\n/);
  if (
    ips.length < 1000 ||
    ips.length > 50000 ||
    !ips.every(isIPv4) ||
    new Set(ips).size !== ips.length
  )
    throw Error("Invalid or incomplete CINS Army list");
  return { ips };
}

function validDate(value) {
  if (
    typeof value !== "string" ||
    !/^\d{4}-\d\d-\d\d(?: \d\d:\d\d:\d\d)?$/.test(value)
  )
    return false;
  const iso = value.replace(" ", "T");
  const date = new Date(iso.length === 10 ? iso : iso + "Z");
  return Number.isFinite(+date) && date.toISOString().startsWith(iso);
}

function feodo(text) {
  const rows = JSON.parse(text);
  if (!Array.isArray(rows) || rows.length > 10000)
    throw Error("Invalid Feodo Tracker list");
  const entries = rows.map((row) => {
    const {
      ip_address: ip,
      malware,
      first_seen: firstSeen,
      last_online: lastOnline,
    } = row;
    if (
      typeof ip !== "string" ||
      !isIPv4(ip) ||
      typeof malware !== "string" ||
      !/^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,95}$/.test(malware) ||
      !validDate(firstSeen) ||
      !validDate(lastOnline) ||
      lastOnline.slice(0, 10) < firstSeen.slice(0, 10)
    )
      throw Error("Invalid Feodo Tracker record");
    return { ip, malware, firstSeen, lastOnline };
  });
  return { entries };
}

async function optional(name, url, limit, parse) {
  try {
    const data = parse(await download(url, limit));
    const retrieved = new Date().toISOString();
    console.log(name, retrieved, (data.ips ?? data.entries).length, "records");
    return { retrieved, ...data };
  } catch (error) {
    console.warn(name, "unavailable", error.name);
    return undefined;
  }
}

const [army, tracker] = await Promise.all([
  optional(
    "CINS Army",
    "https://cinsscore.com/list/ci-badguys.txt",
    1000000,
    cins,
  ),
  optional(
    "Feodo Tracker",
    "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
    4000000,
    feodo,
  ),
]);
const directory = new URL("../public/network/", import.meta.url);
await mkdir(directory, { recursive: true });
await writeFile(
  new URL("reputation.json", directory),
  JSON.stringify({ version: 1, cins: army, feodo: tracker }),
);
