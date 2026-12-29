import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { mailboxAddress, parseMailboxSnapshot } from "../src/mailbox.ts";

const out = new URL("../public/network/", import.meta.url);
const project = "sefinek/Blacklisted-Emails";
const publisher = "https://raw.githubusercontent.com/" + project + "/main/";
const previous = "https://faisal-alkh.github.io/SOC-Toolkit/network/";
const index = "mailbox.json";
const license = "mailbox-LICENSE.txt";
await mkdir(out, { recursive: true });

async function download(url, limit) {
  const res = await fetch(url, {
    signal: AbortSignal.timeout(20000),
    redirect: "error",
  });
  if (res.status !== 200 || !res.body) throw Error("Missing source");
  const chunks = [];
  let bytes = 0;
  for await (const part of res.body) {
    bytes += part.byteLength;
    if (bytes > limit) throw Error("Oversized data");
    chunks.push(part);
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(
    Buffer.concat(chunks),
  );
}

// Consume LIST.txt only. Never download message bodies, visit links in
// reports or publish identifiers in build logs, tests or generated files.
function build(text) {
  const entries = new Set();
  let valid = 0;
  const lines = text
    .split(/\r?\n/)
    .map((x) => x.trim())
    .filter((x) => x && !x.startsWith("#"));
  for (const line of lines) {
    const address = mailboxAddress(line);
    if (!address) continue;
    valid++;
    entries.add(createHash("sha256").update(address).digest("hex"));
  }
  if (valid < lines.length * 0.95) throw Error("Unexpected feed format");
  return parseMailboxSnapshot(
    JSON.stringify({
      source: project,
      version: 1,
      synced: new Date().toISOString(),
      count: entries.size,
      sha256: [...entries].sort(),
    }),
  );
}
async function prepare() {
  for (const base of [publisher, previous]) {
    try {
      const fresh = base === publisher;
      const [text, terms] = await Promise.all([
        download(
          base + (fresh ? "blacklist/LIST.txt" : index),
          fresh ? 4000000 : 2000000,
        ),
        download(base + (fresh ? "LICENSE" : license), 4096),
      ]);
      if (
        !terms.startsWith("MIT License") ||
        !/Copyright .*Sefinek/i.test(terms) ||
        !terms.includes("Permission is hereby granted") ||
        !terms.includes("THE SOFTWARE IS PROVIDED") ||
        terms.includes("@")
      )
        throw Error("Review license");
      const snapshot = fresh ? build(text) : parseMailboxSnapshot(text);
      await writeFile(new URL(license, out), terms);
      await writeFile(new URL(index, out), JSON.stringify(snapshot));
      console.log(
        fresh
          ? "Sefinek mailbox index"
          : "Reused previous Sefinek mailbox index",
        snapshot.count,
        snapshot.synced,
      );
      return;
    } catch {
      console.warn(
        base === publisher
          ? "Sefinek source or license unavailable. Checking previous release."
          : "No valid previous Sefinek mailbox index.",
      );
    }
  }
  // Fail closed, even when a local build directory contains old assets.
  await writeFile(new URL(index, out), "{}");
  console.warn(
    "Local exact mailbox reports unavailable. Other checks remain enabled.",
  );
}
await prepare();
