import { parse } from "tldts";
import { classify } from "./ioc";
import type { Evidence } from "./providers";
// Only exact provider domains qualify. Provider location is not sender location.
const providers = new Map<string, Evidence>();
function provider(
  domains: string,
  company: string,
  country: string,
  type = "Common consumer email",
) {
  for (const domain of domains.split(" ")) {
    providers.set(domain, {
      Provider: company,
      "Provider country": country,
      "Provider type": type,
    });
  }
}
provider("gmail.com googlemail.com", "Google", "United States");
provider(
  "outlook.com live.com hotmail.com msn.com outlook.sa outlook.co.uk",
  "Microsoft",
  "United States",
);
provider("icloud.com me.com mac.com", "Apple", "United States");
provider("yahoo.com yahoo.co.uk", "Yahoo", "United States");
provider("yahoo.co.jp", "Yahoo Japan", "Japan");
// https://network.mobile.rakuten.co.jp/service/rakumail/
provider("rakumail.jp", "Rakuten Mobile", "Japan", "Consumer email");
provider(
  "proton.me protonmail.com pm.me protonmail.ch",
  "Proton Mail",
  "Switzerland",
  "Privacy-focused email",
);
provider(
  "tutanota.com tuta.com tutamail.com tutanota.de tuta.io",
  "Tuta",
  "Germany",
  "Privacy-focused email",
);
provider("fastmail.com fastmail.fm", "Fastmail", "Australia", "Consumer email");
provider("gmx.com gmx.de", "GMX", "Germany");
provider("aol.com", "AOL", "United States");
provider("mail.com", "mail.com", "Germany");
provider("yandex.com yandex.ru", "Yandex", "Russia");
provider("qq.com", "Tencent", "China");
provider("163.com", "NetEase", "China");

// Brand matching is a small offline heuristic, never proof of affiliation.
const brandDomains: Record<string, string> = {
  microsoft: "microsoft.com microsoftonline.com",
  google: "google.com google.co.uk googleapis.com",
  apple: "apple.com",
  paypal: "paypal.com paypal.me",
  amazon:
    "amazon.com amazon.sa amazon.ae amazon.co.uk amazon.de amazon.co.jp amazonaws.com",
  github: "github.com github.io",
  outlook: "outlook.com microsoft.com",
  office365: "office365.com microsoft.com office.com",
  adobe: "adobe.com adobe.io",
  docusign: "docusign.com docusign.net",
  facebook: "facebook.com facebookmail.com meta.com",
  linkedin: "linkedin.com",
  dropbox: "dropbox.com",
  netflix: "netflix.com",
  aramex: "aramex.com",
  aramco: "aramco.com aramco.com.sa",
  alrajhibank: "alrajhibank.com.sa",
  whatsapp: "whatsapp.com whatsapp.net",
  rakuten: "rakuten.com rakuten.co.jp",
  gmail: "gmail.com google.com",
  yahoo: "yahoo.com yahoo.co.jp yahoo.co.uk",
  fedex: "fedex.com",
  zoom: "zoom.us zoom.com",
  binance: "binance.com",
  coinbase: "coinbase.com",
};
const brands = Object.keys(brandDomains);
const corporate = new Set(
  Object.values(brandDomains)
    .flatMap((d) => d.split(" "))
    .filter((d) => !["github.io", "amazonaws.com"].includes(d)),
);
const confusable: Record<string, string> = {
  "0": "o",
  "1": "i",
  "3": "e",
  "5": "s",
  а: "a",
  о: "o",
  і: "i",
  е: "e",
  с: "c",
  р: "p",
  х: "x",
  у: "y",
  ѕ: "s",
  ο: "o",
  α: "a",
  ι: "i",
};
const normalize = (s: string) =>
  s
    .replace(/[._-]/g, "")
    .replace(/365|./gu, (c) => confusable[c] || c)
    .replace(/rn/g, "m");

function oneEdit(left: string, right: string) {
  if (left.length > right.length) [left, right] = [right, left];
  if (left === right || right.length - left.length > 1) return false;
  let i = 0;
  while (i < left.length && left[i] === right[i]) i++;
  if (left.length !== right.length) return left.slice(i) === right.slice(i + 1);
  return (
    left.slice(i + 1) === right.slice(i + 1) ||
    (left[i] === right[i + 1] &&
      left[i + 1] === right[i] &&
      left.slice(i + 2) === right.slice(i + 2))
  );
}

function mailboxPattern(name: string) {
  if (!name) return "Not assessed";
  if (
    /^(?:info|contact|sales|office|billing|help|support|customer[._-]?service|admin|accounts|security|hr|payroll|no[._-]?reply|postmaster|abuse|service)$/.test(
      name,
    )
  )
    return "Role-based name";
  if (
    /(?:^|[._-])(?:ceo|coo|cto|president|chairman|cfo|director)(?:$|[._-])/.test(
      name,
    )
  )
    return "Executive title";
  // A weak clue only. Do not score language, random aliases or plus-tags as abuse.
  if (
    /^[a-z0-9]{9,64}$/.test(name) &&
    new Set(name).size >= 7 &&
    ((/^[a-z]+$/.test(name) && /[b-df-hj-np-tv-z]{7}/.test(name)) ||
      (/[a-z]/.test(name) &&
        (name.match(/\d[a-z]|[a-z]\d/g)?.length || 0) >= 3))
  )
    return "Random-looking pattern";
  return "No unusual pattern";
}

export function emailLocal(
  domain: string,
  original = domain,
  mailbox = "",
): Evidence {
  const apex = parse(domain, { allowPrivateDomains: true }).domain || domain;
  const label = apex.split(".")[0];
  const raw = original
    .replace(/\[\.\]|\(\.\)/g, ".")
    .replace(/\.$/, "")
    .normalize("NFKC")
    .toLowerCase();
  const labels = raw.split(".").slice(0, -1);
  const known = providers.get(domain);
  const allowed = (b: string) => brandDomains[b].split(" ").includes(apex);
  const brand =
    !known &&
    brands.find(
      (b) =>
        !allowed(b) &&
        label !== b &&
        labels.some((l) => {
          const n = normalize(l);
          return (
            n === b ||
            (n.startsWith(b) &&
              /^(login|support|account|security|verify|billing|update|mail|alert|secure|help|online|auth)/.test(
                n.slice(b.length),
              )) ||
            (n.endsWith(b) &&
              /^(login|secure|verify|mail|account|my)$/.test(
                n.slice(0, -b.length),
              ))
          );
        }),
    );
  const similar =
    !known &&
    !corporate.has(apex) &&
    brands.find(
      (b) =>
        !allowed(b) && (label === b || (b.length >= 6 && oneEdit(label, b))),
    );
  // Do not include the mailbox name in evidence, reports, URLs or requests.
  const name = mailbox.toLowerCase().split("+")[0].slice(0, 64);
  const alias = normalize(name);
  const mention = brands.find(
    (b) =>
      !allowed(b) &&
      (alias === b ||
        (alias.startsWith(b) &&
          /^(support|helpdesk|verification|security|team|service|accounts?|billing|alert|payment|login|admin|update|hr|jobs|payroll|refund|verify)/.test(
            alias.slice(b.length),
          )) ||
        (alias.endsWith(b) &&
          /^(support|team|admin|billing|security|noreply|helpdesk|service|account|verify)$/.test(
            alias.slice(0, -b.length),
          ))),
  );
  const mixed = labels.some(
    (l) => /[a-z]/.test(l) && /[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(l),
  );
  const unusual = mixed
    ? "mixed alphabets"
    : brand && /[0135]/.test(raw.replace(/365/g, ""))
      ? "number substitutions"
      : label.includes("---")
        ? "repeated hyphens"
        : "";
  return {
    "Brand impersonation": brand
      ? "Possible " + brand + " lookalike"
      : "No known lookalike detected",
    "Suspicious characters": unusual
      ? "Review " + unusual
      : /(^|\.)xn--/.test(domain)
        ? "Internationalized name"
        : "None detected",
    "Domain similarity": similar
      ? "Possible lookalike of " + brandDomains[similar].split(" ")[0]
      : "No close match in brand list",
    Username: mailboxPattern(name),
    "Username impersonation": mention
      ? "Possible " + mention + " impersonation"
      : name
        ? "No brand pattern detected"
        : "Not assessed",
    "Provider type": corporate.has(apex)
      ? "Possible corporate domain"
      : "Custom or unrecognized provider",
    ...known,
  };
}

export async function disposableEmail(
  domain: string,
  signal: AbortSignal,
): Promise<Evidence> {
  const path =
    (import.meta.env?.BASE_URL ?? "/SOC-Toolkit/") +
    "network/disposable-domains.txt";
  const r = await fetch(path, {
    signal,
    mode: "same-origin",
    credentials: "omit",
    referrerPolicy: "no-referrer",
    redirect: "error",
  });
  if (!r.ok) throw Error("Unavailable");
  const text = await r.text();
  if (
    text.length < 100000 ||
    text.length > 8000000 ||
    !text.includes("\nmailinator.com\n")
  )
    throw Error("Unavailable");
  const names = new Set(text.toLowerCase().split(/\r?\n/));
  const apex = parse(domain, { allowPrivateDomains: true }).domain || domain;
  let host = domain;
  while (host !== apex && !names.has(host) && host.includes("."))
    host = host.slice(host.indexOf(".") + 1);
  return {
    "Disposable email": names.has(host) ? "Listed · " + host : "Not listed",
  };
}

type Read = (
  url: string,
  signal: AbortSignal,
) => Promise<{ Status: number; Answer?: { type: number; data: string }[] }>;

// MX describes incoming mail only. A provider at the end of an arbitrary
// domain, or a resolved web IP, is never evidence of the outgoing server.
const mxServices: Array<[string, string]> = [
  ["mail.protection.outlook.com", "Microsoft 365"],
  ["mail.protection.outlook.de", "Microsoft 365"],
  ["l.google.com", "Google"],
  ["smtp.google.com", "Google"],
  ["googlemail.com", "Google"],
  ["protonmail.ch", "Proton Mail"],
  ["messagingengine.com", "Fastmail"],
  ["zoho.com", "Zoho"],
  ["zoho.eu", "Zoho"],
  ["pphosted.com", "Proofpoint"],
  ["mimecast.com", "Mimecast"],
  ["iphmx.com", "Cisco"],
  ["mail.icloud.com", "Apple iCloud"],
  ["yahoodns.net", "Yahoo"],
  ["mx.cloudflare.net", "Cloudflare Email Routing"],
];
function infrastructure(domain: string, mx: string) {
  if (/^(?:No MX|Null MX|Unavailable|Invalid MX)/.test(mx)) return mx;
  const hosts = mx.split(", ");
  const services = mxServices
    .filter(([suffix]) =>
      hosts.some((h) => h === suffix || h.endsWith("." + suffix)),
    )
    .map(([, name]) => name);
  if (services.length) return [...new Set(services)].join(", ") + " · inbound";
  const root = parse(domain, { allowPrivateDomains: true }).domain || domain;
  if (hosts.every((h) => h === root || h.endsWith("." + root)))
    return "Same-domain MX · inbound";
  const roots = new Set(
    hosts.map((h) => parse(h, { allowPrivateDomains: true }).domain || h),
  );
  return [...roots].slice(0, 3).join(", ") + " · inbound";
}

function protection(spf: string, dmarc: string) {
  if (spf === "Allows all senders") return "Limited · SPF permits all";
  if (dmarc === "Not published") return "Limited · no DMARC";
  if (dmarc.startsWith("Monitor")) return "Limited · monitoring only";
  if (dmarc === "Unavailable" || spf === "Unavailable") return "Unavailable";
  if (/^(Multiple|Invalid)/.test(dmarc)) return "Limited · check DMARC";
  if (/^(Multiple|Invalid)/.test(spf)) return "Limited · check SPF";
  if (dmarc.startsWith("Reject") && spf === "Published · hard fail")
    return "Strong · reject and hard fail";
  return dmarc.startsWith("Reject")
    ? "Moderate · DMARC reject"
    : "Moderate · DMARC quarantine";
}

export async function emailDns(
  domain: string,
  signal: AbortSignal,
  read: Read,
): Promise<Evidence> {
  const target = classify(domain);
  if (
    target.type !== "Domain" ||
    target.scope !== "Public" ||
    target.value !== domain ||
    target.issue
  )
    throw Error("Unavailable");
  const records: Evidence = {};
  let missing = false,
    present = false;
  const query = async (name: string, type: string, code: number) => {
    signal.throwIfAborted();
    const d = await read(
      "https://dns.google/resolve?name=" +
        encodeURIComponent(name) +
        "&type=" +
        type,
      signal,
    );
    if (name === domain) {
      if (d.Status === 0 || d.Answer?.some((a) => a.type === 5)) present = true;
      else if (d.Status === 3) missing = true;
    }
    if (d.Status === 3) return [];
    if (d.Status !== 0) throw Error("DNS failed");
    return (d.Answer || [])
      .filter(
        (x) =>
          x.type === code &&
          typeof x.data === "string" &&
          !/[\p{Cc}\p{Cf}]/u.test(x.data),
      )
      .map((x) => x.data.replace(/"\s*"/g, "").replace(/^"|"$/g, "").trim())
      .filter(Boolean);
  };
  async function load(field: string, fn: () => Promise<string>) {
    try {
      records[field] = await fn();
    } catch {
      signal.throwIfAborted();
      records[field] = "Unavailable";
    }
  }
  const policy = async (host: string) =>
    (await query("_dmarc." + host, "TXT", 16)).filter((s) =>
      /^v=DMARC1(?:\s*;|$)/i.test(s),
    );
  await Promise.all([
    ...(["A", "AAAA"] as const).map((type, i) =>
      load(type, async () => {
        const ips = await query(domain, type, i ? 28 : 1);
        return [
          ...new Set(
            ips.filter((v) => {
              const a = classify(v);
              return (
                /^[\da-f:.]+$/i.test(v) &&
                a.scope === "Public" &&
                a.type === (i ? "IPv6" : "IPv4")
              );
            }),
          ),
        ].join("\n");
      }),
    ),
    load("MX", async () => {
      const mx = await query(domain, "MX", 15);
      if (!mx.length) return "No MX record";
      if (mx.length === 1 && /^0\s+\.$/.test(mx[0]))
        return "Null MX · no incoming mail";
      const hosts = new Set<string>();
      for (const value of mx) {
        const m = value.match(/^(\d{1,5})\s+([a-z\d.-]+?)\.?$/i);
        if (!m || Number(m[1]) > 65535) return "Invalid MX";
        const host = classify(m[2]);
        if (host.type !== "Domain" || host.scope !== "Public")
          return "Invalid MX";
        hosts.add(host.value);
      }
      return [...hosts].join(", ");
    }),
    load("SPF", async () => {
      const txt = (await query(domain, "TXT", 16)).filter((t) =>
        /^v=spf1(?:\s|$)/i.test(t),
      );
      if (!txt.length) return "Not published";
      if (txt.length > 1) return "Multiple SPF records";
      const end = txt[0].match(/\s([?~+-]?)all(?:\s|$)/i);
      return !end
        ? "Published"
        : end[1] === "-"
          ? "Published · hard fail"
          : end[1] === "~"
            ? "Published · soft fail"
            : end[1] === "?"
              ? "Published · neutral"
              : "Allows all senders";
    }),
    load("DMARC", async () => {
      // Check intermediate parents as well as the registered domain. Bound
      // requests on long names and stop before querying a public suffix.
      const apex = parse(domain).domain || domain;
      let host = domain;
      let values = await policy(host);
      for (let n = 1; !values.length && host !== apex && n < 8; n++) {
        const labels = host.split(".");
        host = labels.slice(Math.max(1, labels.length - 7)).join(".");
        if (!host.endsWith("." + apex) && host !== apex) host = apex;
        values = await policy(host);
      }
      const inherited = host !== domain;
      if (!values.length) return "Not published";
      if (values.length > 1) return "Multiple DMARC records";
      const tags = values[0].split(";").map((t) => t.trim().toLowerCase());
      const policies = tags.filter((t) => /^p\s*=/.test(t));
      const sub = tags.filter((t) => /^sp\s*=/.test(t));
      if (
        policies.length !== 1 ||
        sub.length > 1 ||
        [...policies, ...sub].some(
          (t) => !/^s?p\s*=\s*(reject|quarantine|none)$/.test(t),
        )
      )
        return "Invalid or missing policy";
      const value = ((inherited && sub[0]) || policies[0]).split("=")[1].trim();
      return (
        (value === "none"
          ? "Monitor only"
          : value === "reject"
            ? "Reject"
            : "Quarantine") + (inherited ? " · parent domain" : "")
      );
    }),
  ]);
  signal.throwIfAborted();
  records["Domain existence"] = present
    ? missing
      ? "Conflicting DNS answers"
      : "Exists"
    : missing
      ? "Does not exist (NXDOMAIN)"
      : "Unavailable";
  records["Mail infrastructure"] =
    missing && !present ? "Not applicable" : infrastructure(domain, records.MX);
  records["Spoofing protection"] =
    missing && !present
      ? "Not applicable"
      : missing
        ? "Unavailable"
        : protection(records.SPF, records.DMARC);
  return records;
}
