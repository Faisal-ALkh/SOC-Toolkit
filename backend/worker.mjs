import { isShareableUrl } from "./url-policy.mjs";

const site = "https://faisal-alkh.github.io";
const blocked =
  /^(?:10|127|169\.254|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|192\.(?:168|0\.[02]|88\.99|175\.48|31\.196|52\.193)|198\.(?:1[89]|51\.100)|203\.0\.113)\./;
function address(s) {
  if (typeof s !== "string" || s.length > 39) return;
  if (/^[1-9]\d{0,2}(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(s))
    return +s.split(".")[0] < 224 &&
      !blocked.test(s) &&
      s.split(".").every((n) => +n < 256)
      ? s
      : undefined;
  if (!/^[23][a-f0-9]{3}:[a-f0-9:]+$/i.test(s)) return;
  try {
    const v = new URL("https://[" + s + "]/").hostname.slice(1, -1);
    if (
      !/^(?:2002:|2001:(?:[01]?[0-9a-f]{0,2}|db8):|3fff:[0-9a-f]{0,3}:|2620:4f:8000:)/.test(
        v,
      )
    )
      return v;
  } catch {}
}

// Best-effort burst limit per isolate. No user data retained.
let start = 0,
  calls = 0;
let circlStart = 0,
  circlCalls = 0;

async function knownFile(req, headers, fail, n) {
  let type, value;
  try {
    const text = await req.text();
    const input = JSON.parse(text);
    ({ type, value } = input);
    if (
      text.length !== n ||
      Object.keys(input).length !== 2 ||
      route(type, value) !== "files"
    )
      return fail(400);
  } catch {
    return fail(400);
  }
  if (Date.now() - circlStart >= 60000) {
    circlStart = Date.now();
    circlCalls = 0;
  }
  if (++circlCalls > 60) return fail(429);
  try {
    const algo = type.toLowerCase().replace("-", "");
    const r = await fetch(
      "https://hashlookup.circl.lu/lookup/" + algo + "/" + value,
      {
        headers: { Accept: "application/json" },
        redirect: "error",
        signal: AbortSignal.timeout(6500),
      },
    );
    if (r.status === 429) return fail(429);
    if (r.status !== 200 && r.status !== 404) return fail(502);
    if (Number(r.headers.get("Content-Length")) > 262144) return fail(502);
    const d = await r.json();
    if (r.status === 404)
      return fail(d?.query?.toLowerCase() === value ? 404 : 502);
    if (d?.[type]?.toLowerCase() !== value) return fail(502);
    function fields(obj, keys) {
      const out = {};
      for (const k of keys) {
        const v = obj?.[k];
        if (
          typeof v === "string" &&
          v.length <= 255 &&
          !/[\p{Cc}\p{Cf}<>@]|:\/\/|(?:token|password|api[_ -]?key)\s*[:=]|bearer\s/iu.test(
            v,
          )
        )
          out[k] = v.trim();
      }
      return out;
    }
    const out = fields(d, [
      "FileName",
      "FileSize",
      "source",
      "db",
      "PackageName",
      "PackageVersion",
      "Publisher",
    ]);
    out[type] = value;
    if (out.FileName) out.FileName = out.FileName.split(/[\\/]/).pop();
    if (count(d.FileSize)) out.FileSize = String(d.FileSize);
    if (count(d["hashlookup:trust"]) && d["hashlookup:trust"] <= 100)
      out["hashlookup:trust"] = d["hashlookup:trust"];
    if (d.ProductCode)
      out.ProductCode = fields(d.ProductCode, [
        "ProductName",
        "ProductVersion",
        "MfgName",
      ]);
    if (d.OpSystemCode)
      out.OpSystemCode = fields(d.OpSystemCode, [
        "OpSystemName",
        "OpSystemVersion",
      ]);
    return Response.json(out, { headers });
  } catch {
    return fail(502);
  }
}

const unavailable = { status: "unavailable" };
const limited = { status: "limited" };
const unknown = { status: "unknown" };
const unauthorized = { status: "unauthorized" };
const count = (n) => Number.isSafeInteger(n) && n >= 0;

const maxUrl = 4096;
function route(type, v) {
  if (typeof v !== "string" || !v) return;
  if (type === "URL") {
    if (v.length > maxUrl || !isShareableUrl(v)) return;
    const u = new URL(v);
    if (
      !/^https?:$/.test(u.protocol) ||
      u.username ||
      u.password ||
      u.hash ||
      u.href !== v
    )
      return;
    const host = u.hostname.replace(/^\[|\]$/g, "");
    if (address(host) || route("Domain", host) === "domains") return "urls";
    return;
  }
  if (v.length > 253) return;
  if (type === "IPv4" || type === "IPv6")
    return address(v) && v.includes(":") === (type === "IPv6")
      ? "ip_addresses"
      : null;
  if (type === "Domain") {
    if (
      !/\.(?:[a-z]{2,31}|xn--[a-z0-9-]{2,27})$/.test(v) ||
      /\.(?:test|invalid|example|arpa|onion|home|alt|local|internal|lan|corp|localhost|private|exe|dll|txt|log|json|csv|zip|mov|pdf|js|docx?|sh|ps1|bat|bin|png|jpg|msi)$/.test(
        v,
      )
    )
      return;
    for (const label of v.split(".")) {
      if (!/^[a-z0-9](?:[a-z0-9-]{0,29}[a-z0-9])?$/.test(label)) return;
      if (
        /^(?:internal|intranet|private|localhost|corp|local|lan|vpn-internal|token|session|key|auth|bearer|api-key|jwt|pass|credential)(?:-|$)|password|apikey|secret|access-token|sessionid/.test(
          label,
        )
      )
        return;
      if (label.length >= 18 && /\d/.test(label) && /[a-z]/.test(label)) return;
    }
    if ((v.match(/(?:\d{1,3}\.){3}\d{1,3}/g) || []).some((x) => !address(x)))
      return;
    if (new URL("https://" + v).hostname !== v) return;
    return "domains";
  }
  if (
    /^[a-f0-9]+$/.test(v) &&
    [
      ["MD5", 32],
      ["SHA-1", 40],
      ["SHA-256", 64],
    ].some(([t, n]) => type === t && v.length === n)
  )
    return "files";
}

// The VT category, not the vendor's description, determines its group.
// Forward names only, never raw signatures or the upstream result objects.
function vendorNames(entries, stats, env) {
  const groups = { malicious: [], suspicious: [] };
  if (!entries || typeof entries !== "object" || Array.isArray(entries))
    return groups;
  const seen = new Set();
  let budget = 8192;
  for (const [name, row] of Object.entries(entries).slice(0, 512)) {
    const category = row?.category;
    if (category !== "malicious" && category !== "suspicious") continue;
    const raw = row.engine_name ?? name;
    if (
      typeof raw !== "string" ||
      raw.length > 100 ||
      /[\p{Cc}\p{Cf}<>@/:\\=]|bearer\s/iu.test(raw) ||
      sensitive(raw, env)
    )
      continue;
    const label = raw.trim();
    const identity = label.toLowerCase();
    const cost = new TextEncoder().encode(label).length + 4;
    if (
      !label ||
      seen.has(identity) ||
      groups[category].length >= stats[category] ||
      cost > budget
    )
      continue;
    groups[category].push(label);
    budget -= cost;
    seen.add(identity);
  }
  for (const list of Object.values(groups))
    list.sort((a, b) => a.localeCompare(b));
  return groups;
}

function processVt(json, path, value, env) {
  const d = json.data;
  const a = d.attributes;
  if (path === "files") {
    const field =
      value.length === 32 ? "md5" : value.length === 40 ? "sha1" : "sha256";
    if (
      d.type !== "file" ||
      !/^[a-f0-9]{64}$/.test(d.id) ||
      (field === "sha256" ? d.id : a[field]) !== value
    )
      return unavailable;
  } else if (path === "urls") {
    if (
      d.type !== "url" ||
      typeof d.id !== "string" ||
      !/^[a-f0-9]{64}$/.test(d.id) ||
      sensitive(d.id, env) ||
      typeof a.url !== "string" ||
      new URL(a.url).href !== value
    )
      return unavailable;
  } else if (path === "ip_addresses") {
    if (d.type !== "ip_address" || address(d.id) !== address(value))
      return unavailable;
  } else if (d.type !== "domain" || d.id !== value) return unavailable;

  const stats = a.last_analysis_stats || {};
  const result = { status: "incomplete" };
  if (path === "urls") result.id = d.id;
  const { malicious, suspicious, harmless = 0, undetected = 0 } = stats;
  const now = Date.now();
  if (
    count(malicious) &&
    count(suspicious) &&
    Object.values(stats).every(count)
  ) {
    const total = Object.values(stats).reduce((x, y) => x + y, 0);
    if (malicious + suspicious + harmless + undetected > 0 && total <= 10000) {
      const date =
        count(a.last_analysis_date) && a.last_analysis_date <= now / 1000 + 300
          ? a.last_analysis_date
          : 0;
      Object.assign(result, {
        status: "ok",
        malicious,
        suspicious,
        total,
        date,
        vendors: vendorNames(a.last_analysis_results, stats, env),
      });
    }
  }
  if (path === "ip_addresses") {
    const safe = (v) =>
      typeof v === "string" &&
      v.length <= 180 &&
      !sensitive(v, env) &&
      !/[\p{Cc}\p{Cf}<>@]|:\/\/|token|password|api[_ -]?key|bearer\s/iu.test(v);
    const who = typeof a.whois === "string" ? a.whois.slice(0, 65536) : "";
    const org = (who.match(/^[ \t]*org-?name[ \t]*:[ \t]*([^\r\n]+)/im) ||
      who.match(/^[ \t]*organization[ \t]*:[ \t]*([^\r\n]+)/im))?.[1]?.trim();
    if (safe(org) && /[a-z]/i.test(org) && !/^ORG-[A-Z0-9-]+$/i.test(org))
      result.organization = org;
    const cn = a.last_https_certificate?.subject?.CN;
    if (
      safe(cn) &&
      /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(
        cn,
      )
    ) {
      result.certificate = cn.toLowerCase();
      const seen = a.last_https_certificate_date;
      if (count(seen) && seen > 0 && seen <= now / 1000 + 300)
        result.observed = seen;
    }
  }
  if (path === "files" || path === "domains") {
    const clean = (v) =>
      typeof v === "string" &&
      v.length <= 255 &&
      !sensitive(v, env) &&
      !/[\p{Cc}\p{Cf}<>@]|:\/\/|(?:token|password|api[_ -]?key)\s*[:=]|bearer\s/iu.test(
        v,
      )
        ? v.trim()
        : "";
    const put = (k, v) => {
      const s = clean(v);
      if (s) result[k] = s;
    };
    const list = (v) => (Array.isArray(v) ? v.slice(0, 300) : []);
    if (path === "files") {
      const info = a.signature_info || {};
      const file = (v) => (clean(v) && !/[\\/]/.test(v) ? v.trim() : "");
      const names = new Set(list(a.names).map(file).filter(Boolean));
      put("name", file(a.meaningful_name) || names.values().next().value);
      names.delete(result.name);
      let budget = 12000;
      const other = [...names]
        .slice(0, 100)
        .filter((s) => (budget -= s.length) >= 0);
      if (other.length) result.names = other;
      for (const k of ["verified", "product", "copyright", "company"])
        put(k, info[k]);
      put("signedDate", info["signing date"]);
      put("signerStatus", info["signers details"]?.[0]?.status);
      for (const [k, prop] of [
        ["signers", "signers"],
        ["counterSigners", "counter signers"],
      ]) {
        const v = info[prop];
        const chain =
          typeof v === "string" ? v.slice(0, 4096).split(";") : list(v);
        const labels = chain.map(clean).filter(Boolean);
        const details = list(info[prop + " details"])
          .map((x) => clean(x?.name))
          .filter(Boolean);
        const entries = (labels.length ? labels : details).slice(0, 10);
        if (entries.length) result[k] = entries;
      }
    } else {
      const who = typeof a.whois === "string" ? a.whois.slice(0, 65536) : "";
      if (
        count(a.creation_date) &&
        a.creation_date > 0 &&
        a.creation_date <= now / 1000
      )
        result.created = a.creation_date;
      const org = clean(
        who.match(
          /^[ \t]*registrant[ \t]+organi[sz]ation[ \t]*:[ \t]*([^\r\n]+)/im,
        )?.[1],
      );
      if (
        org &&
        !/redact|withheld|not disclosed|data protected|^n\/a$|^none$|^null$/i.test(
          org,
        )
      )
        result.organization = org;
      const cert = a.last_https_certificate || {};
      const cn = clean(cert.subject?.CN);
      if (
        /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(
          cn,
        )
      )
        result.certificate = cn.toLowerCase();
      put("issuer", clean(cert.issuer?.CN) || cert.issuer?.O);
      put("subjectOrg", cert.subject?.O);
      put("validFrom", cert.validity?.not_before);
      put("validTo", cert.validity?.not_after);
      const seen = a.last_https_certificate_date;
      if (count(seen) && seen > 0 && seen <= now / 1000 + 300)
        result.observed = seen;
      const ips = new Set();
      for (const record of list(a.last_dns_records)) {
        const ip = address(clean(record?.value));
        if (ip && record.type === (ip.includes(":") ? "AAAA" : "A"))
          ips.add(ip);
      }
      if (ips.size) result.ips = [...ips].slice(0, 32);
    }
  }
  return result;
}

function sensitive(text, env) {
  const lower = text.toLowerCase();
  return [
    env.IPINFO_API_KEY,
    env.ABUSEIPDB_API_KEY,
    env.VT_API_KEY,
    env.VT_API_KEY2,
    env.VT_API_KEY3,
    env.VT_API_KEY4,
  ].some((k) => k?.trim() && lower.includes(k.trim().toLowerCase()));
}

function retryUntil(header) {
  const now = Date.now();
  const date = /^\d+$/.test(header)
    ? now + Number(header) * 1000
    : Date.parse(header);
  return Number.isSafeInteger(date) ? Math.max(date, now + 60000) : now + 60000;
}

// Include Durable Object calls and parsing in the budget. The two providers
// have independent deadlines so a slow response cannot discard a fast result.
export async function bounded(run, ms = 8500) {
  const controller = new AbortController();
  let timer;
  const expiry = new Promise((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve(unavailable);
    }, ms);
  });
  try {
    return await Promise.race([expiry, run(controller.signal)]);
  } catch {
    return unavailable;
  } finally {
    clearTimeout(timer);
  }
}

async function query(env, provider, path, value, signal) {
  if (!env.RATE_LIMITER) return unavailable;
  const vt = provider === "vt";
  const keys = (
    vt
      ? [env.VT_API_KEY, env.VT_API_KEY2, env.VT_API_KEY3, env.VT_API_KEY4]
      : [env.ABUSEIPDB_API_KEY]
  ).map((k) => k?.trim());
  const slots = keys
    .map((_, i) => i)
    .filter((i) => keys[i] && keys.indexOf(keys[i]) === i);
  if (!slots.length) return unavailable;
  const stub = env.RATE_LIMITER.getByName(provider);
  const check = await stub.reserve(provider, slots);
  if (signal.aborted) return unavailable;
  if (check.status === "unauthorized") return unauthorized;
  if (check.status === "limited") return limited;
  if (check.status !== "ok" || !slots.includes(check.slot)) return unavailable;
  const key = keys[check.slot];
  // Only the VirusTotal report endpoint receives the identifier. Never
  // navigate to the submitted URL, follow a redirect or request a rescan.
  const id =
    path === "urls"
      ? btoa(String.fromCharCode(...new TextEncoder().encode(value)))
          .replaceAll("+", "-")
          .replaceAll("/", "_")
          .replace(/=+$/, "")
      : value;
  const url = vt
    ? "https://www.virustotal.com/api/v3/" + path + "/" + id
    : "https://api.abuseipdb.com/api/v2/check?ipAddress=" +
      encodeURIComponent(value) +
      "&maxAgeInDays=90";
  const r = await fetch(url, {
    headers: { Accept: "application/json", [vt ? "x-apikey" : "Key"]: key },
    redirect: "error",
    signal: AbortSignal.any([signal, AbortSignal.timeout(5500)]),
  });
  if (signal.aborted) return unavailable;
  if (vt) console.log("VT lookup", check.slot + 1, r.status);
  if (r.status === 429) {
    await stub.pause(
      check.slot,
      "rate",
      retryUntil(r.headers.get("retry-after")),
    );
    return limited;
  }
  if (r.status === 401 || r.status === 403) {
    await stub.pause(check.slot, "auth", Date.now() + 3600000);
    return unauthorized;
  }
  if (r.status === 404) return unknown;
  if (r.status !== 200) return unavailable;
  const json = await r.json();
  if (vt) return processVt(json, path, value, env);
  const d = json?.data;
  if (
    !d ||
    address(d.ipAddress) !== address(value) ||
    !count(d.abuseConfidenceScore) ||
    d.abuseConfidenceScore > 100 ||
    !count(d.totalReports)
  )
    return unavailable;
  return {
    status: "ok",
    score: d.abuseConfidenceScore,
    reports: d.totalReports,
    days: 90,
  };
}

async function reputation(req, env, headers, fail, n) {
  try {
    const text = await req.text();
    if (text.length !== n) return fail(400);
    const data = JSON.parse(text);
    const { type, value, vt, abuse } = data;
    if (
      Object.keys(data).length !== 4 ||
      typeof vt !== "boolean" ||
      typeof abuse !== "boolean" ||
      !(vt || abuse)
    )
      return fail(400);
    const path = route(type, value);
    if (
      !path ||
      (abuse && path !== "ip_addresses") ||
      (path !== "urls" && n > 340)
    )
      return fail(400);

    const [v, a] = await Promise.all([
      vt
        ? bounded((signal) => query(env, "vt", path, value, signal))
        : undefined,
      abuse
        ? bounded((signal) => query(env, "abuse", path, value, signal))
        : undefined,
    ]);
    return Response.json({ vt: v, abuse: a }, { headers });
  } catch {
    return fail(400);
  }
}

// Only a single digest crosses either network boundary, always in a POST
// body. The response omits the echoed lookup key and other upstream data.
async function forumSpam(req, env, headers, fail, n) {
  if (n !== 32) return fail(400);
  if (!env.RATE_LIMITER) return fail(503);
  const result = await bounded(async (signal) => {
    const digest = await req.text();
    if (!/^[0-9a-f]{32}$/.test(digest)) return fail(400);
    const stub = env.RATE_LIMITER.getByName("forum-spam");
    const check = await stub.reserve("forum-spam", [0]);
    if (check.status === "limited") return fail(429);
    if (check.status !== "ok" || signal.aborted) return fail(503);
    const res = await fetch("https://api.stopforumspam.org/api", {
      method: "POST",
      redirect: "error",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: new URLSearchParams({ emailhash: digest, json: "1" }).toString(),
      signal: AbortSignal.any([signal, AbortSignal.timeout(5500)]),
    });
    if (res.status === 429) {
      await stub.pause(0, "rate", retryUntil(res.headers.get("retry-after")));
      return fail(429);
    }
    if (res.status !== 200 || !res.body) return fail(502);
    const reader = res.body.getReader();
    const bytes = new Uint8Array(8192);
    let length = 0;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value.length + length > bytes.length) {
        await reader.cancel();
        return fail(502);
      }
      bytes.set(value, length);
      length += value.length;
    }
    const data = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(
        bytes.subarray(0, length),
      ),
    );
    const entry = data?.emailhash;
    if (
      data?.success !== 1 ||
      data.error ||
      typeof entry?.value !== "string" ||
      entry.value.toLowerCase() !== digest ||
      !count(entry.frequency) ||
      entry.appears !== (entry.frequency > 0 ? 1 : 0)
    )
      return fail(502);
    const out = { reported: entry.appears === 1, count: entry.frequency };
    if (
      out.reported &&
      typeof entry.lastseen === "string" &&
      /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(entry.lastseen)
    ) {
      const iso = entry.lastseen.replace(" ", "T") + ".000Z";
      const stamp = Date.parse(iso);
      if (
        stamp > 0 &&
        stamp <= Date.now() &&
        new Date(stamp).toISOString() === iso
      )
        out.lastSeen = iso.slice(0, 10);
    }
    return Response.json(out, { headers });
  });
  return result instanceof Response ? result : fail(502);
}

// ---- Worker entrypoint ----------------------------------------------------
export default {
  async fetch(req, env) {
    const headers = {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      Vary: "Origin",
    };
    const fail = (status) => new Response(null, { status, headers });
    const u = new URL(req.url);
    const rep = u.pathname === "/v1/reputation";
    const circl = u.pathname === "/v1/circl";
    const forum = u.pathname === "/v1/forum-spam";
    if ((!rep && !circl && !forum && u.pathname !== "/v1/ipinfo") || u.search)
      return fail(404);
    if (req.headers.get("Origin") !== site) return fail(403);
    headers["Access-Control-Allow-Origin"] = site;
    if (req.method !== "POST") return fail(405);
    if (req.headers.get("Content-Type") !== "text/plain") return fail(415);
    const n = Number(req.headers.get("Content-Length"));
    if (
      !(n >= 3 && n <= (rep ? maxUrl + 100 : circl ? 100 : 39)) ||
      req.headers.has("Content-Encoding")
    )
      return fail(400);
    if (forum) return forumSpam(req, env, headers, fail, n);
    if (circl) return knownFile(req, headers, fail, n);
    if (rep) return reputation(req, env, headers, fail, n);

    try {
      const body = await req.text();
      const ip = address(body);
      if (!ip || body.length !== n) return fail(400);
      if (Date.now() - start >= 60000) {
        start = Date.now();
        calls = 0;
      }
      if (++calls > 120) return fail(429);
      const token = env.IPINFO_API_KEY?.trim();
      if (!token) return fail(503);
      const r = await fetch("https://api.ipinfo.io/lite/" + ip, {
        headers: {
          Authorization: "Bearer " + token,
          Accept: "application/json",
        },
        redirect: "error",
        signal: AbortSignal.timeout(3200),
      });
      if (r.status !== 200) return fail(502);
      const d = await r.json();
      if (d.error || address(d.ip) !== ip) return fail(502);
      const out = { ip };
      for (const k of [
        "asn",
        "as_name",
        "as_domain",
        "country_code",
        "country",
        "continent_code",
        "continent",
      ]) {
        const v = d[k];
        if (
          typeof v === "string" &&
          v.length <= 200 &&
          !sensitive(v, env) &&
          !/[\x00-\x1f\x7f]/.test(v)
        )
          out[k] = v;
      }
      if (!out.country_code && !out.asn) return fail(502);
      return Response.json(out, { headers });
    } catch {
      return fail(502);
    }
  },
};
