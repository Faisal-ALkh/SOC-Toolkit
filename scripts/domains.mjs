// Copy the GPL-3.0 source list and accompanying license without modifications.
// The two fixed resources are the only downloads. Never visit listed hosts.
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { domainFeedLimit, parseDomainFeed } from "../src/domains.ts";

const source = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/";
const published = "https://faisal-alkh.github.io/SOC-Toolkit/network/";
const directory = new URL("../public/network/", import.meta.url);
const list = "tif.mini-onlydomains.txt";
const license = "hagezi-LICENSE.txt";
const decoder = new TextDecoder("utf-8", { fatal: true });

async function download(url, limit) {
  const r = await fetch(url, {
    redirect: "error",
    signal: AbortSignal.timeout(30000),
  });
  if (r.status !== 200 || !r.body) throw Error("Domain data HTTP " + r.status);
  const chunks = [];
  let length = 0;
  for await (const chunk of r.body) {
    length += chunk.length;
    if (length > limit) throw Error("Oversized domain data");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function validate([data, terms]) {
  const text = decoder.decode(terms);
  if (
    !text.includes("GNU GENERAL PUBLIC LICENSE") ||
    !text.includes("Version 3, 29 June 2007") ||
    !text.includes("END OF TERMS AND CONDITIONS") ||
    terms.length < 30000 ||
    terms.length > 64000
  )
    throw Error("Missing GPL-3.0 license");
  if (data.length > domainFeedLimit) throw Error("Oversized domain list");
  const { entries, stamp } = parseDomainFeed(decoder.decode(data));
  if (entries.size < 10000 || Date.now() - stamp > 7 * 86400000)
    throw Error("Stale or incomplete HaGeZi source");
  console.log(
    "HaGeZi TIF Mini",
    new Date(stamp).toISOString(),
    entries.size,
    "entries",
  );
  return [data, terms];
}

async function collect() {
  try {
    return validate(
      await Promise.all([
        download(source + "wildcard/" + list, domainFeedLimit),
        download(source + "LICENSE", 64000),
      ]),
    );
  } catch (error) {
    console.warn(
      "HaGeZi source unavailable. Checking previous snapshot.",
      error.message,
    );
  }
  // A temporary failure should not take down unrelated tools. Only reuse a
  // complete dated snapshot with its original license and unaltered header.
  try {
    if (process.env.GITHUB_ACTIONS === "true")
      return validate(
        await Promise.all([
          download(published + list, domainFeedLimit),
          download(published + license, 64000),
        ]),
      );
    return validate(
      await Promise.all([
        readFile(new URL(list, directory)),
        readFile(new URL(license, directory)),
      ]),
    );
  } catch {
    console.warn(
      "HaGeZi TIF Mini unavailable. Other lookups remain available.",
    );
  }
}

const files = await collect();
if (files) {
  await mkdir(directory, { recursive: true });
  await writeFile(new URL(license, directory), files[1]);
  await writeFile(new URL(list, directory), files[0]);
}
