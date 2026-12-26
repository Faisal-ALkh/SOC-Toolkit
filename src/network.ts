import ipaddr from "ipaddr.js";

type Table = {
  size: number;
  n: number;
  kind: "country" | "asn";
  indexBytes: number;
  labelBytes: number;
};

type Database = {
  bytes: Uint8Array;
  tables: Table[];
  start: number;
  credit: string;
};

const decoder = new TextDecoder("utf-8", { fatal: true });
const limit = 64 * 1024 * 1024;
// Only the common, public database is reusable. Never cache addresses/results.
let database: Database | undefined;

async function load(signal: AbortSignal): Promise<Database> {
  const response = await fetch(import.meta.env.BASE_URL + "network/dbip.bin", {
    signal,
    credentials: "omit",
    redirect: "error",
    referrerPolicy: "no-referrer",
    mode: "same-origin",
  });
  if (!response.ok || !response.body) throw Error("DB-IP Lite unavailable");
  const stream = response.body.pipeThrough(new DecompressionStream("gzip"), {
    signal,
  });
  let length = 0;
  const bounded = stream.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        length += chunk.length;
        if (length > limit) throw Error("DB-IP Lite size exceeded");
        controller.enqueue(chunk);
      },
    }),
  );
  const bytes = new Uint8Array(await new Response(bounded).arrayBuffer());
  signal.throwIfAborted();
  const start = bytes.subarray(0, 4096).indexOf(10) + 1;
  if (!start) throw Error("DB-IP Lite header missing");
  const { version, tables, credit } = JSON.parse(
    decoder.decode(bytes.subarray(0, start)),
  );
  if (
    version !== 1 ||
    typeof credit !== "string" ||
    !Array.isArray(tables) ||
    tables.length !== 4
  )
    throw Error("Unsupported DB-IP Lite format");
  let end = start;
  for (const { size, n, kind, indexBytes, labelBytes } of tables) {
    if (
      ![4, 16].includes(size) ||
      !["country", "asn"].includes(kind) ||
      ![n, indexBytes, labelBytes].every(
        (x) => Number.isSafeInteger(x) && x > 0 && x <= limit,
      )
    )
      throw Error("Invalid DB-IP Lite table");
    end += n * (2 * size + 4) + indexBytes + labelBytes;
  }
  if (end !== bytes.length) throw Error("Incomplete DB-IP Lite table");
  return { bytes, tables, credit, start };
}

// Upper-bound search by start address, then check the inclusive end. ASN
// records have gaps, so a predecessor alone is insufficient evidence.
function match(
  bytes: Uint8Array,
  offset: number,
  table: Table,
  address: number[],
) {
  const { n, size, indexBytes, labelBytes } = table;
  function compare(row: number, column: number) {
    for (let i = 0; i < size; i++) {
      const d = bytes[offset + (column + i) * n + row] - address[i];
      if (d) return d;
    }
    return 0;
  }
  let lo = 0,
    hi = n;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (compare(mid, 0) <= 0) lo = mid + 1;
    else hi = mid;
  }
  const row = lo - 1;
  if (row < 0 || compare(row, size) < 0) return;
  let id = 0;
  for (let j = 3; j >= 0; j--)
    id = id * 256 + bytes[offset + (size * 2 + j) * n + row];
  const index = offset + n * (size * 2 + 4);
  const view = new DataView(bytes.buffer, index, indexBytes);
  const a = view.getUint32(id * 4, true),
    b = view.getUint32(id * 4 + 4, true);
  if (a >= b || b > labelBytes) throw Error("Invalid DB-IP label");
  const label = decoder.decode(
    bytes.subarray(index + indexBytes + a, index + indexBytes + b - 1),
  );
  function format(column: number) {
    const octets = Array.from(
      { length: size },
      (_, i) => bytes[offset + (column + i) * n + row],
    );
    return ipaddr.fromByteArray(octets).toString();
  }
  return { label, range: format(0) + " – " + format(size) };
}

export async function network(
  ip: string,
  signal: AbortSignal,
): Promise<Record<string, string>> {
  signal.throwIfAborted();
  const parsed = ipaddr.parse(ip);
  if (parsed.range() !== "unicast") return {};
  const address = parsed.toByteArray();
  const db = (database ??= await load(signal));
  signal.throwIfAborted();
  const result: Record<string, string> = {};
  let offset = db.start;
  for (const t of db.tables) {
    const hit =
      t.size === address.length
        ? match(db.bytes, offset, t, address)
        : undefined;
    offset += t.n * (2 * t.size + 4) + t.indexBytes + t.labelBytes;
    if (!hit) continue;
    if (t.kind === "country" && hit.label !== "ZZ") {
      result["country code"] = hit.label;
      result.Flag = String.fromCodePoint(
        ...Array.from(hit.label, (letter) => 127397 + letter.charCodeAt(0)),
      );
      result.country =
        new Intl.DisplayNames(["en"], { type: "region" }).of(hit.label) ||
        hit.label;
    }
    if (t.kind === "asn") {
      const split = hit.label.indexOf(" ");
      const number = Number(hit.label.slice(0, split));
      if (!number) continue;
      result.asn = "AS" + number;
      const name = hit.label.slice(split + 1).trim();
      if (name) result["as name"] = name;
      result.range = hit.range;
    }
  }
  if (Object.keys(result).length) result.dataset = db.credit;
  return result;
}
