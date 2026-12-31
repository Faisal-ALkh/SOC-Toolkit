// Keep this disclosure policy identical in the browser and the Worker.
// A report lookup never follows a link. A nested URL must pass independently.
import ip from "ipaddr.js";
import { parse } from "tldts";

export function publicHost(name) {
  const host = name.replace(/^\[|\]$/g, "");
  if (ip.isValid(host)) {
    const addr = ip.parse(host);
    return (
      addr.range() === "unicast" &&
      (addr.kind() === "ipv4" ||
        (/^[23][a-f\d]{3}:/i.test(host) &&
          !/^(?:3fff:|2001:[01]?[\da-f]{1,2}:)/i.test(host)))
    );
  }
  const parsed = parse(host);
  return !!(
    parsed.isIcann &&
    parsed.domain &&
    host.length <= 253 &&
    !host.endsWith(".") &&
    !/\.(?:test|invalid|example|arpa|onion|home|alt|local|internal|lan|corp|localhost|private|exe|dll|txt|log|json|csv|zip|mov|pdf|js|docx?|sh|ps1|bat|bin|png|jpg|msi)$/i.test(
      host,
    ) &&
    !host
      .split(".")
      .some(
        (s) =>
          !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(s) ||
          /^(?:internal|intranet|private|localhost|corp|local|lan|vpn-internal|token|session|key|auth|bearer|api-key|jwt|pass|credential)(?:-|$)|password|apikey|secret|access-token|sessionid|^(?:account|user|org|tenant|id)-[a-z\d]*\d/i.test(
            s,
          ) ||
          s.length >= 32 ||
          (s.length >= 18 && /\d/.test(s) && /[a-z]/i.test(s)),
      ) &&
    !(host.match(/(?:\d{1,3}\.){3}\d{1,3}/g) || []).some(
      (a) => !ip.isValid(a) || ip.parse(a).range() !== "unicast",
    )
  );
}

const redirectKey =
  /^(url|u|target|next|dest|destination|redirect(?:[-_]?(?:uri|url|to))?|return(?:[-_]?(?:uri|url|to))?|continue|link|goto|out|r)$/i;
export function embeddedUrls(u) {
  const list = new Set();
  for (const [key, raw] of u.searchParams) {
    if (!redirectKey.test(key)) continue;
    let v = raw;
    for (
      let n = 0;
      n < 2 && /%[a-f\d]{2}/i.test(v) && !/^https?:\/\//i.test(v);
      n++
    ) {
      try {
        v = decodeURIComponent(v);
      } catch {
        break;
      }
    }
    if (v.startsWith("//")) v = u.protocol + v;
    if (/^https?:\/\/[^/]/i.test(v) && !/[\s\\]/.test(v)) list.add(v);
    if (list.size > 1) break;
  }
  return [...list];
}

// Test the raw path before URL normalization removes dot segments. A path
// containing an encoded separator, traversal, or userinfo stays in the tab.
function ambiguousPath(value) {
  const beforeQuery = value.split(/[?#]/, 1)[0];
  return (
    !/^https?:\/\/[^/]/i.test(beforeQuery) ||
    /[%@\\\s\p{Cc}\p{Cf}]/u.test(beforeQuery) ||
    /\/\.{1,2}(?:\/|$)/.test(beforeQuery)
  );
}

function publicPath(u) {
  // Filter account-specific routes even when the identifier is short.
  // Bare /login or /password/reset can still be checked as public paths.
  if (
    u.username ||
    u.password ||
    !publicHost(u.hostname) ||
    (/^(?:dash|dashboard|console|admin|manage)\./i.test(u.hostname) &&
      u.pathname !== "/") ||
    /\/(?:reset[-_]?password|password[-_]?reset|password[-_]?recovery|recover[-_]?password|verify[-_]?email|change[-_]?password|magic[-_]?link|activate[-_]?account)\/[^/]/i.test(
      u.pathname,
    ) ||
    /\/(?:workers\/services\/view|settings\/(?:accounts?|teams?))\//i.test(
      u.pathname,
    ) ||
    /[^a-z\d./_~-]/i.test(u.pathname) ||
    /\/\//.test(u.pathname) ||
    /(?:^|[._/-])(?:private|hidden|accounts?|users?|profile|dashboard|tenants?|invite|invitation|auth|oauth2?|sso|callback|session(?:id)?|token|secret|keys?|bearer|credentials?|admin|internal|api[-_]?key|shared?|signed|verify|confirm|magic(?:link)?|otp|jwt|passcode|signature)(?:[._/-]|$)/i.test(
      u.pathname,
    ) ||
    /\/(?:id|uid|sid|code|s|c|t|me|login|signin|reset|recover|activate|unsubscribe|access|ticket|billing|settings)\/[^/]/i.test(
      u.pathname,
    ) ||
    /\/password\/(?!reset\/?$)[^/]/i.test(u.pathname)
  )
    return false;
  return u.pathname
    .split("/")
    .every(
      (part) =>
        !/(?:\d{5}|[a-f\d]{12}|[a-z\d_-]{20}|(?:token|secret|sessionid|password|apikey|accesskey)[-_.]?.)/i.test(
          part,
        ) &&
        !(
          /^[a-z\d_-]{4,}$/i.test(part) &&
          /[a-z]/i.test(part) &&
          /\d/.test(part)
        ) &&
        !(part.length >= 8 && /[A-Z].*[A-Z]/.test(part) && /[a-z]/.test(part)),
    );
}

function share(value, nested) {
  if (
    typeof value !== "string" ||
    value.length > 4096 ||
    ambiguousPath(value) ||
    /[\\#\s]/.test(value)
  )
    return false;
  const u = new URL(value);
  if (value !== u.href || !publicPath(u)) return false;
  const params = [...u.searchParams];
  if (!params.length) return !u.search;
  if (params.length > 6 || /(?:\?|&)[^=&]+(?:&|$)/.test(u.search)) return false;
  const seen = new Set();
  for (const [key, v] of params) {
    if (seen.has(key.toLowerCase())) return false;
    seen.add(key.toLowerCase());
    if (redirectKey.test(key)) {
      if (nested || params.length !== 1 || ambiguousPath(v) || /[\s\\]/.test(v))
        return false;
      const canonical = new URL(v).href;
      if ((v !== canonical && v + "/" !== canonical) || !share(canonical, true))
        return false;
    } else if (
      !(/^(?:page|limit|offset)$/i.test(key) && /^\d{1,4}$/.test(v)) &&
      !(
        /^(?:lang|locale)$/i.test(key) &&
        /^[a-z]{2,3}(?:[-_][a-z]{2})?$/i.test(v)
      ) &&
      !(
        /^(?:sort|order)$/i.test(key) &&
        /^(?:asc|desc|name|date|price)$/i.test(v)
      )
    )
      return false;
  }
  return true;
}
export function isShareableUrl(value) {
  try {
    return share(value, false);
  } catch {
    return false;
  }
}

// Return the precise target we can disclose, never a placeholder resource.
export function urlScope(value) {
  if (ambiguousPath(value)) return { kind: "Host only" };
  const u = new URL(value);
  if (isShareableUrl(u.href) && !/[\\\s]/.test(value))
    return { kind: "Full URL", target: u.href };
  const base = u.origin + u.pathname;
  if (
    (u.search || u.hash) &&
    !u.username &&
    !u.password &&
    u.pathname !== "/" &&
    isShareableUrl(base)
  )
    return { kind: "Sanitized URL", target: base };
  return { kind: "Host only" };
}
