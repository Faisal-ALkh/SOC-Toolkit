import ipaddr from "ipaddr.js";
import type { Hit, MaskConfig } from "./types";

type Address = ipaddr.IPv4 | ipaddr.IPv6;
type Range = {
  address: Address;
  bits: number;
  internal: boolean;
  net?: string;
};

// Do not let IPv4 parsers treat an abbreviated, octal or hex IPv4 string
// as a different literal. A dotted suffix of an IPv6 address is decimal too.
function literal(s: string): Address | undefined {
  if (
    s.length > 45 ||
    s.includes("%") ||
    s.split(":").some((x) => !x.includes(".") && x.length > 4)
  )
    return;
  if (
    s.includes(".") &&
    !ipaddr.IPv4.isValidFourPartDecimal(s.slice(s.lastIndexOf(":") + 1))
  )
    return;
  if (!s.includes(":") && !s.includes(".")) return;
  try {
    return ipaddr.parse(s);
  } catch {
    return;
  }
}

function configure(c: MaskConfig) {
  const ranges: Range[] = [],
    warnings: string[] = [];
  const names = new Set<string>(),
    prefixes = new Set<string>();
  function add(
    value: string,
    section: "owned" | "internal" | "subnets",
    i: number,
  ) {
    const [cidr, label, extra] = value.split("=").map((s) => s.trim());
    const [raw, length, overflow] = cidr.split("/");
    const address = literal(raw);
    const max = address instanceof ipaddr.IPv4 ? 32 : 128;
    const bits = length === undefined ? max : Number(length);
    const location =
      {
        owned: "Owned IP",
        internal: "Internal range",
        subnets: "Confirmed subnet",
      }[section] +
      " " +
      (i + 1);
    if (
      !address ||
      bits > max ||
      overflow !== undefined ||
      extra !== undefined ||
      (length !== undefined && !/^(0|[1-9]\d{0,2})$/.test(length)) ||
      (section !== "subnets" && label !== undefined) ||
      (section === "subnets" && length === undefined)
    ) {
      warnings.push(location + " is invalid. Check the address and prefix.");
      return;
    }
    let net: string | undefined;
    if (section === "subnets") {
      net = (label ?? "NET" + String(i + 1).padStart(2, "0")).toUpperCase();
      if (
        !/^[A-Z][A-Z0-9_]{0,31}$/.test(net) ||
        net === "NETUNKNOWN" ||
        names.has(net)
      ) {
        warnings.push(
          location + " needs a unique, non-sensitive subnet label.",
        );
        return;
      }
      const base =
        address instanceof ipaddr.IPv4
          ? ipaddr.IPv4.networkAddressFromCIDR(cidr)
          : ipaddr.IPv6.networkAddressFromCIDR(cidr);
      const key = base.toString() + "/" + bits;
      if (prefixes.has(key)) {
        warnings.push(
          location +
            " duplicates another subnet. Only the first assignment applies.",
        );
        return;
      }
      prefixes.add(key);
      names.add(net);
    }
    ranges.push({ address, bits, internal: section !== "owned", net });
  }
  for (const section of ["subnets", "internal", "owned"] as const)
    c[section].forEach((value, i) => add(value, section, i));
  return { ranges: ranges.sort((a, b) => b.bits - a.bits), warnings };
}

export const networkWarnings = (config: MaskConfig) =>
  configure(config).warnings;

function details(address: Address, ranges: Range[]): Hit["ip"] | undefined {
  const mapped =
    address instanceof ipaddr.IPv6 && address.isIPv4MappedAddress();
  const effective = mapped ? address.toIPv4Address() : address;
  const type = effective.range();
  if (
    type === "loopback" ||
    type === "broadcast" ||
    (type === "unspecified" && effective.toByteArray().every((x) => x === 0))
  )
    return;
  const family = address.kind().toUpperCase();
  const range =
    type === "unicast"
      ? effective instanceof ipaddr.IPv4
        ? "PUBLIC"
        : (effective.parts[0] & 0xe000) === 0x2000
          ? "GLOBAL"
          : "SPECIAL"
      : type === "uniqueLocal"
        ? "ULA"
        : type === "carrierGradeNat"
          ? "SHARED"
          : type.toUpperCase();
  let owned = false,
    internal = false,
    net: string | undefined;
  let longest = -1;
  for (const r of ranges) {
    const test = r.address.kind() === address.kind() ? address : effective;
    if (test.kind() !== r.address.kind() || !test.match(r.address, r.bits))
      continue;
    owned = true;
    internal ||= r.internal;
    const specificity = r.bits + (test === address ? 0 : 96);
    if (r.net && specificity > longest) {
      net = r.net;
      longest = specificity;
    }
  }
  return {
    owner: owned ? "CLIENT_001" : "UNKNOWN",
    side: internal ? "INTERNAL" : "",
    range: (mapped ? "MAPPED_" : "") + range,
    family,
    net,
  };
}

// Candidate lengths are bounded, including malformed strings. The hit stops
// before a CIDR mask, port, closing bracket, interface name or punctuation.
const candidate =
  /(?<![a-z0-9])(?:(?:\d{1,6}(?:\.|\[\.\]|\(\.\))){3}\d{1,6}|(?:[\da-f]{0,8}(?::|\[:\])){2,10}[\da-f]{0,8}(?:(?:(?:\.|\[\.\]|\(\.\))\d{1,3}){3})?)(?![a-z0-9])/gi;
const version =
  /(?:version|\bver|build|release|windows|firmware|software|product|kernel|(?<![\w-])v(?=\s*[=:]))(?:[_. -]?(?:name|number|version|ver|build))?[ \t"'=:<>/]*$/i;
const software =
  /(?:chrome|safari|firefox|opera|edg|mozilla|curl|python|version|windows)\/$/i;

export function network(text: string, config: MaskConfig): Hit[] {
  const { ranges } = configure(config);
  const hits: Hit[] = [];
  const cache = new Map<string, Pick<Hit, "identity" | "ip"> | null>();
  for (const m of text.matchAll(candidate)) {
    const start = m.index,
      end = start + m[0].length;
    const s = m[0].replace(/\[\.\]|\(\.\)/g, ".").replace(/\[:\]/g, ":");
    const prefix = text.slice(Math.max(0, start - 64), start);
    if (!s.includes(":") && (version.test(prefix) || software.test(prefix)))
      continue;
    if (
      /^\.(?:exe|dll|msi|sys|ps1|zip|log|jar|dmg|vbs|sh|bat|cmd)\b/i.test(
        text.slice(end, end + 8),
      )
    ) {
      hits.push({
        start,
        end,
        kind: "AMBIGUOUS_IP",
        priority: 80,
        protected: true,
        review: "IP-like value in a filename. Check before sharing.",
      });
      continue;
    }
    // Protect clocks, durations, MAC addresses, and non-address delimiters.
    if (
      s.includes(":") &&
      !s.includes("::") &&
      (s.split(":").length < 5 || /^(?:[\da-f]{2}:){5}[\da-f]{2}$/i.test(s))
    )
      continue;
    const known = cache.get(s);
    if (known === null) continue;
    let info = known;
    if (!info) {
      const address = literal(s);
      if (!address) {
        hits.push({
          start,
          end,
          kind: "AMBIGUOUS_IP",
          protected: true,
          priority: 80,
          review: "Possible malformed IP or version. Verify before sharing.",
        });
        continue;
      }
      const ip = details(address, ranges);
      if (!ip) {
        cache.set(s, null);
        continue;
      }
      info = { identity: address.toString(), ip };
      cache.set(s, info);
    }
    hits.push({ start, end, kind: "IP", priority: 80, ...info });
  }
  return hits;
}
