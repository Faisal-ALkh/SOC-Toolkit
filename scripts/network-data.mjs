// DB-IP Lite, CC BY 4.0. Convert inclusive CSV ranges into byte columns for
// fast binary searches. The same file covers IPv4 and IPv6 in every country.
import { gunzipSync, gzipSync } from "node:zlib";
import { mkdir, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { isIP } from "node:net";

const root = fileURLToPath(new URL("../", import.meta.url));
const types = ["country", "asn"];
const limit = 24 * 1024 * 1024;
async function download(type, month) {
  const url =
    "https://download.db-ip.com/free/dbip-" +
    type +
    "-lite-" +
    month +
    ".csv.gz";
  const response = await fetch(url, {
    redirect: "error",
    signal: AbortSignal.timeout(90000),
  });
  if (!response.ok)
    throw new Error(type + " download failed, HTTP " + response.status);
  const chunks = [];
  let length = 0;
  for await (const chunk of response.body) {
    length += chunk.length;
    if (length > limit) throw new Error("Oversized DB-IP source");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function sources() {
  const now = new Date();
  for (const offset of [0, 1]) {
    const month = new Date(
      Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - offset, 1),
    )
      .toISOString()
      .slice(0, 7);
    try {
      return {
        month,
        files: await Promise.all(types.map((type) => download(type, month))),
      };
    } catch (error) {
      console.warn(month, error.message);
    }
  }
  throw new Error("DB-IP Lite is unavailable for both months");
}

function parseAddress(s, size) {
  if (isIP(s) !== (size === 4 ? 4 : 6))
    throw new Error("Invalid DB-IP address");
  if (size === 4) return Buffer.from(s.split(".").map(Number));
  const [head, tail] = s.split("::");
  const a = head ? head.split(":") : [];
  const b = tail ? tail.split(":") : [];
  const bytes = Buffer.alloc(16);
  for (let i = 0; i < a.length; i++)
    bytes.writeUInt16BE(parseInt(a[i], 16), i * 2);
  for (let i = 0; i < b.length; i++)
    bytes.writeUInt16BE(parseInt(b[i], 16), (8 - b.length + i) * 2);
  return bytes;
}

function convert(csv, kind, size) {
  const n = csv.length;
  if (n < 10000 || n > 1500000)
    throw new Error("Unexpected DB-IP record count");
  // Store each byte position as its own column. Most upper bytes repeat and
  // the lower bytes are often all 0/255, so gzip can exploit both patterns.
  const data = Buffer.alloc(n * (size * 2 + 4));
  const dictionary = new Map();
  let previous;
  for (let i = 0; i < n; i++) {
    const line = csv[i];
    if (line.length > 2048) throw new Error("Oversized DB-IP line");
    const p = line.indexOf(","),
      q = line.indexOf(",", p + 1);
    const a = parseAddress(line.slice(0, p), size);
    const b = parseAddress(line.slice(p + 1, q), size);
    if (a.compare(b) > 0 || (previous && previous.compare(a) >= 0))
      throw new Error("Unsorted DB-IP ranges");
    previous = b;
    for (let j = 0; j < size; j++) {
      data[j * n + i] = a[j];
      data[(size + j) * n + i] = b[j];
    }
    let label = line.slice(q + 1);
    if (kind === "asn") {
      const match = /^(\d{1,10}),(?:"((?:[^"]|"")*)"|([^",]*))$/.exec(label);
      if (!match || +match[1] > 4294967295)
        throw new Error("Invalid DB-IP ASN");
      label = match[1] + " " + (match[2] ?? match[3]).replaceAll('""', '"');
    } else if (!/^[A-Z]{2}$/.test(label))
      throw new Error("Invalid DB-IP country");
    if (!dictionary.has(label)) dictionary.set(label, dictionary.size);
    const id = dictionary.get(label);
    for (let j = 0; j < 4; j++)
      data[(size * 2 + j) * n + i] = (id >>> (j * 8)) & 255;
  }
  // Each label is UTF-8 prefixed by an offset in a little-endian index. The
  // browser only has to decode the two matched labels, even on a small phone.
  const labels = Buffer.from([...dictionary.keys()].join("\n") + "\n");
  const index = Buffer.alloc(4 * (dictionary.size + 1));
  let k = 4;
  for (let i = 0; i < labels.length; i++)
    if (labels[i] === 10) {
      index.writeUInt32LE(i + 1, k);
      k += 4;
    }
  return {
    header: {
      kind,
      size,
      n,
      indexBytes: index.length,
      labelBytes: labels.length,
    },
    data: [data, index, labels],
  };
}

const { month, files } = await sources();
const tables = files.flatMap((file, i) => {
  const lines = gunzipSync(file, { maxOutputLength: 96 * 1024 * 1024 })
    .toString("utf8")
    .trimEnd()
    .split(/\r?\n/);
  const boundary = lines.findIndex((line) =>
    line.slice(0, line.indexOf(",")).includes(":"),
  );
  return [
    convert(lines.slice(0, boundary), types[i], 4),
    convert(lines.slice(boundary), types[i], 16),
  ];
});
const credit =
  "DB-IP Lite " +
  month +
  " · https://db-ip.com/ · CC BY 4.0 https://creativecommons.org/licenses/by/4.0/ · country and ASN CSV converted to a binary range index";
const header = Buffer.from(
  JSON.stringify({ version: 1, credit, tables: tables.map((t) => t.header) }) +
    "\n",
);
const payload = Buffer.concat([header, ...tables.flatMap((t) => t.data)]);
if (payload.length > 64 * 1024 * 1024)
  throw new Error("Network dataset exceeds browser limit");
const compressed = gzipSync(payload, { level: 9 });
const out = resolve(root, "public/network");
await mkdir(out, { recursive: true });
await writeFile(resolve(out, "dbip.bin"), compressed);
console.log(credit, compressed.length, "bytes");
