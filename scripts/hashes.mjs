// Read ESET's published text lists only. Do not check out or execute the tree.
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const source = "https://github.com/eset/malware-ioc.git";
const licenseBlob = "c37ba14fb7cc54dd842fabdfcf27fca5ea5125aa";
const output = new URL("../public/network/", import.meta.url);
const directory = await mkdtemp(join(tmpdir(), "soc-hash-index-"));
const sizes = { md5: 32, sha1: 40, sha256: 64 };

function git(args, input) {
  return execFileSync(
    "git",
    [
      "-c",
      "credential.helper=",
      "-c",
      "core.hooksPath=" + join(directory, "no-hooks"),
      "-c",
      "protocol.allow=never",
      "-c",
      "protocol.https.allow=always",
      "-c",
      "http.followRedirects=false",
      ...args,
    ],
    {
      cwd: directory,
      env: { ...process.env, GIT_TERMINAL_PROMPT: "0", GIT_NO_LAZY_FETCH: "1" },
      input,
      timeout: 90000,
      maxBuffer: 8 * 1024 * 1024,
      windowsHide: true,
    },
  );
}

function prepare() {
  git([
    "clone",
    "--quiet",
    "--bare",
    "--depth=1",
    "--filter=blob:none",
    "--no-tags",
    "--single-branch",
    "--branch=master",
    source,
    ".",
  ]);
  const [commit, date] = git(["log", "-1", "--format=%H %cI", "HEAD"])
    .toString()
    .trim()
    .split(" ");
  if (
    !/^[a-f0-9]{40}$/.test(commit) ||
    !Number.isFinite(Date.parse(date)) ||
    Date.parse(date) > Date.now() + 3600000
  )
    throw Error("Invalid ESET metadata");
  const lists = [];
  let license;
  for (const record of git(["ls-tree", "-rz", "HEAD"]).toString().split("\0")) {
    const m = /^100644 blob ([a-f0-9]{40})\t(.+)$/.exec(record);
    if (!m) continue;
    if (m[2] === "LICENSE") license = m[1];
    const entry = /(?:^|\/)samples\.(md5|sha1|sha256)$/.exec(m[2]);
    if (entry) lists.push({ id: m[1], algorithm: entry[1] });
  }
  if (license !== licenseBlob) throw Error("Review changed ESET licensing");
  if (lists.length < 100 || lists.length > 2000)
    throw Error("Unexpected ESET list count");
  const ids = [...new Set([license, ...lists.map((list) => list.id)])];
  const input = ids.join("\n") + "\n";
  // Explicitly fetch only the allowlisted blobs in one transfer. A partial
  // clone must not negotiate these away as dependencies of a known commit.
  git(
    [
      "-c",
      "fetch.negotiationAlgorithm=noop",
      "fetch",
      "--quiet",
      "--filter=blob:none",
      "--no-write-fetch-head",
      "--no-tags",
      "--no-recurse-submodules",
      "--stdin",
      "origin",
    ],
    input,
  );
  const inventory = git(["cat-file", "--batch-check"], input)
    .toString()
    .trim()
    .split("\n");
  let total = 0;
  for (const [i, line] of inventory.entries()) {
    const [id, type, size] = line.split(" ");
    if (
      id !== ids[i] ||
      type !== "blob" ||
      !/^\d{1,7}$/.test(size) ||
      +size > 1_000_000
    )
      throw Error("Unexpected ESET blob metadata");
    total += Number(size);
  }
  if (inventory.length !== ids.length || total > 5_000_000)
    throw Error("Invalid ESET list size");
  const batch = git(["cat-file", "--batch"], input);
  const blobs = new Map();
  let offset = 0;
  for (const id of ids) {
    const end = batch.indexOf(10, offset);
    if (end < 0) throw Error("Incomplete ESET batch");
    const [actual, kind, size] = batch
      .toString("ascii", offset, end)
      .split(" ");
    offset = end + 1;
    if (
      actual !== id ||
      kind !== "blob" ||
      !/^\d{1,7}$/.test(size) ||
      +size > 1_000_000 ||
      batch[offset + +size] !== 10
    )
      throw Error("Invalid ESET text blob");
    blobs.set(id, batch.subarray(offset, offset + +size));
    offset += +size + 1;
  }
  const sets = { md5: new Set(), sha1: new Set(), sha256: new Set() };
  let skipped = 0;
  for (const { id, algorithm } of lists) {
    for (const line of blobs.get(id).toString("utf8").split(/\r?\n/)) {
      const raw = line.trim();
      if (!raw) continue;
      if (raw.length !== sizes[algorithm] || !/^[a-fA-F0-9]+$/.test(raw)) {
        // The published SHA-1 lists include a malformed 41-character row.
        // Skip malformed rows without guessing corrections. Fail on format drift.
        if (++skipped > 10) throw Error("Unexpected ESET hash list format");
        continue;
      }
      sets[algorithm].add(raw.toLowerCase());
    }
  }
  const hashes = {};
  for (const [algorithm, set] of Object.entries(sets)) {
    if (set.size < 1000 || set.size > 30000)
      throw Error("Unexpected ESET " + algorithm + " size");
    hashes[algorithm] = [...set].sort();
    console.log("ESET", algorithm, set.size);
  }
  if (skipped) console.warn("Malformed ESET hash rows excluded:", skipped);
  return {
    license: blobs.get(license),
    index: { version: 1, commit, date: new Date(date).toISOString(), hashes },
  };
}

try {
  const { license, index } = prepare();
  await mkdir(output, { recursive: true });
  await writeFile(new URL("eset-LICENSE.txt", output), license);
  await writeFile(new URL("hashes.json", output), JSON.stringify(index));
  console.log("ESET source commit", index.commit, index.date);
} finally {
  await rm(directory, { recursive: true, force: true });
}
