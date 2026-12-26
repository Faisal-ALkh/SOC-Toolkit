// IPinfo Lite via Alice39s/ipinfo-csv-lite. Data licensed CC BY-SA 4.0.
// Only fixed release assets are fetched. No visitor indicators enter this job.
import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { isIP } from "node:net";
import { gunzipSync, gzipSync } from "node:zlib";

const mirror = "https://github.com/Alice39s/ipinfo-csv-lite";
const out = new URL("../public/network/", import.meta.url);
const maxIndex = 64 * 1024 * 1024;

async function redirect(url) {
  const r = await fetch(url, {
    redirect: "manual",
    signal: AbortSignal.timeout(20000),
  });
  await r.body?.cancel();
  const location = r.headers.get("location");
  if (r.status !== 302 || !location) throw Error("Missing GitHub release");
  return new URL(location, url);
}

async function asset(release, name, limit) {
  const target = await redirect(release + name);
  if (target.origin !== "https://release-assets.githubusercontent.com")
    throw Error("Unrecognized GitHub asset host");
  const r = await fetch(target, {
    signal: AbortSignal.timeout(90000),
    redirect: "error",
  });
  if (r.status !== 200 || !r.body) throw Error("Missing asset " + name);
  const chunks = [];
  let n = 0;
  for await (const chunk of r.body) {
    n += chunk.length;
    if (n > limit) throw Error("Oversized asset " + name);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function source() {
  const latest = await redirect(
    mirror + "/releases/latest/download/checksums.txt",
  );
  const tag = latest.pathname.match(
    /^\/Alice39s\/ipinfo-csv-lite\/releases\/download\/(\d+\.\d+\.\d+-(\d{4}-\d\d-\d\d))\/checksums\.txt$/i,
  );
  if (
    !tag ||
    latest.origin !== "https://github.com" ||
    new Date(tag[2]).toISOString().slice(0, 10) !== tag[2] ||
    Date.parse(tag[2]) > Date.now() + 86400000
  )
    throw Error("Invalid IPinfo Lite release");
  const release = mirror + "/releases/download/" + tag[1] + "/";
  const sums = (await asset(release, "checksums.txt", 32768))
    .toString("utf8")
    .split(/\r?\n/);
  function verify(name, data) {
    const lines = sums.filter((line) => line.endsWith("  " + name));
    const hash = createHash("sha256").update(data).digest("hex");
    if (lines.length !== 1 || lines[0] !== hash + "  " + name)
      throw Error("IPinfo Lite checksum mismatch for " + name);
    return data;
  }
  const gzip = verify(
    "ipinfo-lite.csv.gz",
    await asset(release, "ipinfo-lite.csv.gz", 40 * 1024 * 1024),
  );
  const csv = verify(
    "ipinfo-lite.csv",
    gunzipSync(gzip, { maxOutputLength: 256 * 1024 * 1024 }),
  );
  return { csv, date: tag[2] };
}

function address(value, size) {
  if (isIP(value) !== (size === 4 ? 4 : 6))
    throw Error("Invalid IPinfo address");
  if (size === 4) return Buffer.from(value.split(".").map(Number));
  const [left, right] = value.split("::");
  const a = left ? left.split(":") : [];
  const b = right ? right.split(":") : [];
  const bytes = Buffer.alloc(16);
  for (let i = 0; i < a.length; i++)
    bytes.writeUInt16BE(parseInt(a[i], 16), i * 2);
  for (let i = 0; i < b.length; i++)
    bytes.writeUInt16BE(parseInt(b[i], 16), (8 - b.length + i) * 2);
  return bytes;
}

// Keep each byte column contiguous, including the prefix length and 24-bit
// dictionary ID. This compresses runs of shared leading and trailing bytes.
function build(csv, date, start, size, count) {
  if (count < 500000 || count * (size + 4) > maxIndex)
    throw Error("Unexpected IPinfo Lite row count");
  const data = Buffer.alloc(count * (size + 4));
  const labels = new Map();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let previous;
  for (let i = 0; i < count; i++) {
    let end = csv.indexOf(10, start);
    if (end === -1) end = csv.length;
    const line = decoder.decode(csv.subarray(start, end)).replace(/\r$/, "");
    start = end + 1;
    const fields =
      /^([a-fA-F0-9.:]+)(?:\/(\d{1,3}))?,([A-Z]{2}),(AF|AS|EU|NA|SA|AN|OC),(\d{1,10}),(?:"((?:[^"]|"")*)"|([^",]*))$/.exec(
        line,
      );
    if (!fields || +fields[5] > 4294967295 || /[\x00-\x1f]/.test(line))
      throw Error("Invalid IPinfo record " + i);
    const bytes = address(fields[1], size);
    // The CSV omits the prefix for a single host.
    const prefix = fields[2] === undefined ? size * 8 : Number(fields[2]);
    if (prefix > size * 8 || (previous && previous.compare(bytes) >= 0))
      throw Error("Invalid or overlapping IPinfo ranges at " + i);
    for (let j = 0; j < size; j++) {
      const host = 255 >>> Math.max(0, Math.min(8, prefix - j * 8));
      if (bytes[j] & host) throw Error("Misaligned IPinfo network");
      data[j * count + i] = bytes[j];
      bytes[j] |= host;
    }
    previous = bytes;
    const name = (fields[6] ?? fields[7]).replaceAll('""', '"');
    const key = [fields[3], fields[4], fields[5], name].join("\t");
    if (!labels.has(key)) labels.set(key, labels.size);
    const id = labels.get(key);
    if (id > 0xffffff) throw Error("IPinfo label index overflow");
    data[size * count + i] = prefix;
    for (let j = 0; j < 3; j++)
      data[(size + 1 + j) * count + i] = (id >>> (j * 8)) & 255;
  }
  const dict = Buffer.from([...labels.keys()].join("\n") + "\n");
  const offsets = Buffer.alloc((labels.size + 1) * 4);
  for (let j = 0, k = 4; j < dict.length; j++) {
    if (dict[j] === 10) {
      offsets.writeUInt32LE(j + 1, k);
      k += 4;
    }
  }
  const header = Buffer.from(
    JSON.stringify({ version: 1, date, size, count, labels: labels.size }) +
      "\n",
  );
  const raw = Buffer.concat([header, data, offsets, dict]);
  if (raw.length > maxIndex) throw Error("IPinfo index exceeds browser limit");
  const compressed = gzipSync(raw, { level: 6 });
  console.log(
    "IPinfo Lite",
    date,
    count,
    "ranges,",
    compressed.length,
    "bytes",
  );
  return compressed;
}

const { csv, date } = await source();
const start = csv.indexOf(10) + 1;
if (
  csv.toString("utf8", 0, start).trim() !==
  "cidr,country_code,continent_code,as_number,as_name"
)
  throw Error("Unrecognized IPinfo Lite CSV");
// Count first to preallocate the columns without materializing millions of rows.
let first6 = 0,
  v4 = 0,
  v6 = 0;
for (let i = start; i < csv.length;) {
  let end = csv.indexOf(10, i);
  if (end === -1) end = csv.length;
  if (end - i > 2048) throw Error("Oversized IPinfo row");
  if (!first6 && csv.subarray(i, i + 5).includes(58)) first6 = i;
  if (first6) v6++;
  else v4++;
  i = end + 1;
}
const ipv4 = build(csv, date, start, 4, v4);
const ipv6 = build(csv, date, first6, 16, v6);
await mkdir(out, { recursive: true });
await writeFile(new URL("ipinfo4.bin", out), ipv4);
await writeFile(new URL("ipinfo6.bin", out), ipv6);
