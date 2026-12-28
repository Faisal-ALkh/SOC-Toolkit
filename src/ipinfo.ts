import ipaddr from "ipaddr.js";

type Index = {
  bytes: Uint8Array;
  count: number;
  date: string;
  start: number;
  offsets: DataView;
  names: number;
};

const continents: Record<string, string> = {
  AF: "Africa",
  AS: "Asia",
  AN: "Antarctica",
  EU: "Europe",
  NA: "North America",
  OC: "Oceania",
  SA: "South America",
};

export function liveIpinfo(input: unknown, ip: string): Record<string, string> {
  if (!input || typeof input !== "object" || Array.isArray(input))
    throw Error("Invalid IPinfo response");
  const d = input as Record<string, unknown>;
  const field = (key: string, format?: RegExp) => {
    const value = d[key];
    if (value == null || value === "") return "";
    if (
      typeof value !== "string" ||
      value.length > 256 ||
      /[\p{Cc}\p{Cf}<>]|:\/\/|(?:token|password|key)\s*[:=]|bearer\s+/iu.test(
        value,
      ) ||
      (format && !format.test(value))
    )
      throw Error("Invalid IPinfo field");
    return value.trim();
  };
  const id = field("ip", /^[a-f\d:.]{2,45}$/i);
  if (
    Object.hasOwn(d, "error") ||
    (!id.includes(":") && !ipaddr.IPv4.isValidFourPartDecimal(id)) ||
    ipaddr.parse(id).toString() !== ip
  )
    throw Error("Mismatched IPinfo record");
  const code = field("country_code", /^[A-Z]{2}$/);
  const asn = field("asn", /^AS[1-9]\d{0,9}$/);
  if ((!code && !asn) || Number(asn.slice(2)) > 4294967295)
    throw Error("Invalid IPinfo record");
  const continent = field("continent_code", /^(AF|AN|AS|EU|NA|OC|SA)$/);
  const facts = {
    "country code": code,
    country: field("country") || code,
    Flag:
      code &&
      String.fromCodePoint(
        ...Array.from(code, (letter) => 127397 + letter.charCodeAt(0)),
      ),
    continent: field("continent") || continents[continent],
    "continent code": continent,
    asn,
    "as name": field("as_name"),
    "as domain": field("as_domain", /^[a-z\d.-]+$/i),
    dataset:
      "IPinfo Lite live · https://ipinfo.io/ · CC BY-SA 4.0 https://creativecommons.org/licenses/by-sa/4.0/",
    Lookup: "Live",
  };
  return Object.fromEntries(Object.entries(facts).filter(([, v]) => v));
}

const decode = new TextDecoder("utf-8", { fatal: true });
const limit = 64 * 1024 * 1024;
// Reuse only the raw public dataset, never an address or its lookup result.
let current: Index | undefined;
let addressSize = 0;

async function load(size: number, signal: AbortSignal): Promise<Index> {
  const file = size === 4 ? "ipinfo4.bin" : "ipinfo6.bin";
  const url =
    (import.meta.env?.BASE_URL ?? "/SOC-Toolkit/") + "network/" + file;
  const r = await fetch(url, {
    signal,
    mode: "same-origin",
    credentials: "omit",
    redirect: "error",
    referrerPolicy: "no-referrer",
  });
  if (r.status !== 200 || !r.body) throw Error("IPinfo Lite unavailable");
  let received = 0;
  const stream = r.body
    .pipeThrough(new DecompressionStream("gzip"), { signal })
    .pipeThrough(
      new TransformStream<Uint8Array, Uint8Array>({
        transform(chunk, controller) {
          received += chunk.length;
          if (received > limit) throw Error("Oversized IPinfo index");
          controller.enqueue(chunk);
        },
      }),
    );
  const bytes = new Uint8Array(await new Response(stream).arrayBuffer());
  signal.throwIfAborted();
  const start = bytes.subarray(0, 512).indexOf(10) + 1;
  if (!start) throw Error("Missing IPinfo header");
  const header = JSON.parse(decode.decode(bytes.subarray(0, start)));
  const { count, date, labels } = header;
  if (
    header.version !== 1 ||
    header.size !== size ||
    !Number.isSafeInteger(count) ||
    count < 1 ||
    count > limit / (size + 4) ||
    !Number.isSafeInteger(labels) ||
    labels < 1 ||
    labels > count ||
    typeof date !== "string" ||
    !/^\d{4}-\d\d-\d\d$/.test(date) ||
    !Number.isFinite(Date.parse(date))
  )
    throw Error("Invalid IPinfo index");
  const index = start + count * (size + 4);
  const names = index + (labels + 1) * 4;
  if (names >= bytes.length) throw Error("Truncated IPinfo index");
  const offsets = new DataView(bytes.buffer, index, names - index);
  if (offsets.getUint32(labels * 4, true) !== bytes.length - names)
    throw Error("Invalid IPinfo dictionary");
  return { bytes, count, date, start, offsets, names };
}

export async function ipinfoLookup(
  v: string,
  signal: AbortSignal,
): Promise<Record<string, string>> {
  signal.throwIfAborted();
  const address = ipaddr.parse(v);
  if (address.range() !== "unicast") return {};
  const octets = address.toByteArray();
  const size = octets.length;
  if (!current || size !== addressSize) {
    const db = await load(size, signal);
    signal.throwIfAborted();
    current = db;
    addressSize = size;
  }
  const { bytes, count, date, start, offsets, names } = current;
  const cell = (row: number, col: number) => bytes[start + row + col * count];
  function compare(row: number) {
    for (let j = 0; j < size; j++) {
      const diff = cell(row, j) - octets[j];
      if (diff) return diff;
    }
    return 0;
  }
  let lo = 0,
    hi = count;
  while (lo < hi) {
    const m = (lo + hi) >>> 1;
    if (compare(m) <= 0) lo = m + 1;
    else hi = m;
  }
  if (!lo) return {};
  const row = lo - 1;
  const prefix = cell(row, size);
  if (prefix > size * 8) throw Error("Invalid IPinfo prefix");
  // The nearest lower network may end before this address.
  const base = octets.map((_, i) => cell(row, i));
  for (let i = 0; i < size; i++) {
    const host = 255 >>> Math.max(0, Math.min(8, prefix - 8 * i));
    if ((octets[i] & ~host) !== base[i]) return {};
  }
  const id =
    cell(row, size + 1) +
    cell(row, size + 2) * 256 +
    cell(row, size + 3) * 65536;
  const a = names + offsets.getUint32(id * 4, true);
  const b = names + offsets.getUint32(id * 4 + 4, true);
  if (a >= b || b > bytes.length || b - a > 2048)
    throw Error("Invalid IPinfo entry");
  const [code, continent, asn, name] = decode
    .decode(bytes.subarray(a, b - 1))
    .split("\t");
  if (
    !/^[A-Z]{2}$/.test(code) ||
    !Object.hasOwn(continents, continent) ||
    !/^\d{1,10}$/.test(asn) ||
    +asn > 4294967295 ||
    name === undefined
  )
    throw Error("Invalid IPinfo record");
  const result: Record<string, string> = {
    "country code": code,
    country: new Intl.DisplayNames(["en"], { type: "region" }).of(code) || code,
    Flag: String.fromCodePoint(
      ...Array.from(code, (letter) => 127397 + letter.charCodeAt(0)),
    ),
    continent: continents[continent],
    range: ipaddr.fromByteArray(base).toString() + "/" + prefix,
    dataset:
      "IPinfo Lite " +
      date +
      " · https://ipinfo.io/ · https://github.com/Alice39s/ipinfo-csv-lite · CC BY-SA 4.0 https://creativecommons.org/licenses/by-sa/4.0/ · CSV converted to a compressed CIDR index",
  };
  if (+asn) {
    result.asn = "AS" + asn;
    if (name) result["as name"] = name;
  }
  return result;
}
