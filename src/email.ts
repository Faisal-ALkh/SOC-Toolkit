import { parse } from "tldts";
import { classify } from "./ioc";
import type { Evidence } from "./providers";
const free = new Set(
  "gmail.com googlemail.com yahoo.com yahoo.co.uk yahoo.co.jp outlook.com live.com hotmail.com msn.com outlook.sa outlook.co.uk icloud.com me.com mac.com proton.me protonmail.com gmx.com gmx.de aol.com mail.com yandex.com yandex.ru tutanota.com tuta.com qq.com 163.com".split(
    " ",
  ),
);
const brands = [
  "microsoft",
  "google",
  "apple",
  "paypal",
  "amazon",
  "github",
  "outlook",
  "office365",
  "adobe",
  "docusign",
  "facebook",
  "linkedin",
  "dropbox",
  "netflix",
  "aramex",
  "aramco",
  "alrajhibank",
  "whatsapp",
];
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
export function emailLocal(domain: string, original = domain): Evidence {
  const apex = parse(domain).domain || domain;
  const label = apex.split(".")[0];
  const raw = original
    .replace(/\[\.\]|\(\.\)/g, ".")
    .replace(/\.$/, "")
    .normalize("NFKC")
    .toLowerCase();
  const labels = raw.split(".").slice(0, -1);
  const normalize = (s: string) =>
    Array.from(s, (c) => confusable[c] || c)
      .join("")
      .replace(/-/g, "")
      .replace(/rn/g, "m");
  const brand =
    !free.has(domain) &&
    brands.find(
      (b) =>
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
  const mixed = labels.some(
    (l) => /[a-z]/.test(l) && /[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(l),
  );
  const unusual = mixed
    ? "mixed alphabets"
    : brand && /[0135]/.test(raw)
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
    "Provider type": free.has(domain)
      ? "Common free email provider"
      : "Custom or unrecognized provider",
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
  const query = async (name: string, type: string, code: number) => {
    signal.throwIfAborted();
    const d = await read(
      "https://dns.google/resolve?name=" +
        encodeURIComponent(name) +
        "&type=" +
        type,
      signal,
    );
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
      return (
        mx
          .map((v) => v.replace(/^\d+\s+/, "").replace(/\.$/, ""))
          .filter(Boolean)
          .join(", ") || "Unavailable"
      );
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
      const apex = parse(domain).domain;
      let values = await policy(domain);
      const inherited = !values.length && !!apex && domain !== apex;
      if (inherited) values = await policy(apex);
      if (!values.length) return "Not published";
      if (values.length > 1) return "Multiple DMARC records";
      const tags = values[0].split(";").map((t) => t.trim().toLowerCase());
      const tag =
        (inherited && tags.find((t) => /^sp\s*=/.test(t))) ||
        tags.find((t) => /^p\s*=/.test(t));
      const value = tag?.split("=")[1]?.trim();
      if (!value || !["reject", "quarantine", "none"].includes(value))
        return "Invalid or missing policy";
      return (
        (value === "none"
          ? "Monitor only"
          : value === "reject"
            ? "Reject"
            : "Quarantine") + (inherited ? " · parent domain" : "")
      );
    }),
  ]);
  return records;
}
