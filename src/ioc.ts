import ip from "ipaddr.js";
import { parse } from "tldts";
import Papa from "papaparse";
export type Row = {
  type: string;
  value: string;
  scope: string;
  issue: string;
  origins: { line: number; original: string }[];
  host?: string;
  off?: boolean;
};
export function classify(original: string, line = 1): Row {
  const fix = (x: string) =>
    x.replace(/\[:\]/g, ":").replace(/\[\.\]|\(\.\)/g, ".");
  const urlMatch = original.match(
    /^(h(?:tt|xx)ps?)(?::|\[:\])\/\/([^/?#]*)(.*)$/i,
  );
  const refangHost = (x: string) =>
    x.slice(0, x.lastIndexOf("@") + 1) + fix(x.slice(x.lastIndexOf("@") + 1));
  const value = urlMatch
    ? urlMatch[1].replace(/xx/i, "tt") +
      "://" +
      refangHost(urlMatch[2]) +
      urlMatch[3]
    : refangHost(original);
  const out = (
    type: string,
    v = value,
    scope = "",
    issue = "",
    host?: string,
  ) => ({ type, value: v, scope, issue, origins: [{ original, line }], host });
  const bad = (reason: string) => out("Invalid", original, "", reason);
  if (value.length > 8192 || /[\s\p{Cc}]/u.test(value))
    return bad("Invalid length or whitespace");
  const addr = value.match(
    /^\[([:\da-f.]+)\](?::(\d+))?$|^(\d+(?:\.\d+){3}):(\d+)$/i,
  );
  if (Number(addr?.[2] || addr?.[4]) > 65535) return bad("Invalid port");
  const a = addr?.[1] || addr?.[3] || value;
  if (
    !a.includes("%") &&
    (ip.IPv4.isValidFourPartDecimal(a) ||
      (a.includes(":") && ip.IPv6.isValid(a)))
  ) {
    const obj = ip.parse(a),
      r = obj.range();
    const scope = ["private", "uniqueLocal"].includes(r)
      ? "Private"
      : r === "unicast" &&
          (!a.includes(":") ||
            (/^[23][\da-f]{3}:/i.test(obj.toString()) &&
              !/^(3fff:(?:[\da-f]{0,3}:)|2001:[01]?[\da-f]{1,2}:)/i.test(
                obj.toString(),
              )))
        ? "Public"
        : "Special";
    return out(
      a.includes(":") ? "IPv6" : "IPv4",
      obj.toString(),
      scope,
      /^[0-3]\.\d+\.\d+\.\d+$/.test(a) ? "Possible version" : "",
    );
  }
  if (/^https?:\/\//i.test(value)) {
    try {
      const url = new URL(value),
        parts = value.match(/^(https?):\/\/([^/?#]+)(.*)$/i)!;
      if (
        !url.hostname ||
        !parts[2] ||
        value.includes("\\") ||
        /["<>]/.test(value)
      )
        return bad("Invalid URL");
      const h = url.hostname.replace(/^\[|\]$/g, "");
      const host = /^[a-z][a-z0-9-]{0,62}$/i.test(h)
        ? out("Domain", h, "Internal")
        : classify(h, line);
      if (host.type !== "Domain" && !host.type.startsWith("IP"))
        return bad("Invalid host");
      const auth = parts[2].slice(0, parts[2].lastIndexOf("@") + 1);
      return out(
        "URL",
        url.protocol +
          "//" +
          auth +
          url.hostname +
          (parts[2].match(/:\d+$/)?.[0] || "") +
          parts[3],
        host.scope,
        auth ? "Embedded credentials" : host.issue,
        h,
      );
    } catch {
      return bad("Invalid URL");
    }
  }
  if (/^[\da-f]+$/i.test(value)) {
    const t: Record<number, string> = {
      32: "MD5",
      40: "SHA-1",
      64: "SHA-256",
      128: "SHA-512",
    };
    if (t[value.length])
      return out(
        t[value.length],
        value.toLowerCase(),
        "",
        new Set(value.toLowerCase()).size < 3 ? "Low variation hash" : "",
      );
  }
  if (/^[\w.+%-]+@[^@]+$/.test(value)) {
    const [user, h] = value.split("@"),
      host = classify(h, line);
    if (
      host.type === "Domain" &&
      user.length <= 64 &&
      !/^\.|\.$|\.\./.test(user)
    )
      return out(
        "Email",
        user + "@" + host.value,
        host.scope,
        host.issue,
        host.value,
      );
  }
  if (/^[\d.]+$/.test(value)) return bad("Invalid IP or version");
  if (/^[\p{L}\p{N}.-]+$/u.test(value) && value.includes(".")) {
    try {
      const h = new URL("https://" + value).hostname.replace(/\.$/, "");
      if (
        !h.includes(".") ||
        h.length > 253 ||
        h
          .split(".")
          .some((l) => !/^([a-z\d]|[a-z\d][a-z\d-]{0,61}[a-z\d])$/i.test(l))
      )
        return bad("Invalid label");
      if (ip.IPv4.isValid(h)) return bad("Nonstandard IPv4");
      const d = parse(h);
      return out(
        "Domain",
        h,
        d.isIcann &&
          d.domain &&
          !/\.(?:local|internal|lan|corp|home|test|invalid|localhost|example|arpa)$/.test(
            h,
          )
          ? "Public"
          : "Internal",
        /\.(exe|dll|txt|log|json|csv|zip|mov|pdf|js|docx?|sh|ps1|bat|bin|png|jpg|msi)$/i.test(
          h,
        )
          ? "Possible filename"
          : "",
      );
    } catch {
      return bad("Invalid domain");
    }
  }
  return bad(
    /^[a-z\d]{28,132}$/i.test(value) ? "Hash-like string" : "Unrecognized",
  );
}
export function merge(rows: Row[]) {
  const map = new Map<string, Row>();
  for (const row of rows) {
    const prev = map.get(row.value);
    if (prev) prev.origins.push(...row.origins);
    else map.set(row.value, { ...row, origins: [...row.origins] });
  }
  return [...map.values()];
}
export function extract(text: string, mixed = false, format = "") {
  if (text.length > 2000000)
    throw Error("Input exceeds two million characters");
  const rows: Row[] = [];
  function add(s: string, line: number) {
    if (!s.trim()) return;
    if (rows.length >= 50000)
      throw Error("Limit of 50,000 candidates exceeded");
    rows.push(classify(s.trim(), line));
  }
  function scan(s: string, line: number) {
    for (const m of s.matchAll(
      /(?:https?|hxxps?)(?::|\[:\])\/\/[^\s"<>]+|[^\s,;="'<>{}()]+(?:\(\.\)[^\s,;="'<>{}()]*)*/gi,
    )) {
      let t = m[0];
      if (mixed) {
        if (!/^(?:https?|hxxps?)(?::|\[:\])\/\//i.test(t))
          t = t.replace(/^[a-z_]+:(?=[\w.]+[.])/i, "").replace(/\.$/, "");
        if (!/[.:@]|^[a-z\d]{28,132}$/i.test(t)) continue;
      }
      add(t, line);
    }
  }
  if (format === "json" || /^\s*(?:\{|\[\s*["{])/.test(text)) {
    try {
      JSON.parse(text);
    } catch {
      throw Error("Malformed JSON");
    }
    let line = 1,
      last = 0;
    for (const m of text.matchAll(/"(?:[^"\\]|\\.)*"\s*(:?)/g)) {
      line += text.slice(last, m.index).split("\n").length - 1;
      last = m.index;
      if (!m[1]) scan(JSON.parse(m[0]), line);
    }
  } else if (format === "csv" || /(?:^|,)"[^"]*"(?:[, \r\n]|$)/m.test(text)) {
    let line = 1,
      offset = 0;
    Papa.parse<string[]>(text, {
      delimiter: ",",
      step: (r) => {
        if (r.errors.length) throw Error("Malformed CSV");
        const raw = text.slice(offset, r.meta.cursor);
        for (const item of r.data) {
          if (mixed && !/[;,]/.test(item)) scan(item, line);
          else add(item, line);
        }
        line += raw.split("\n").length - 1;
        offset = r.meta.cursor;
      },
    });
  } else text.split(/\r?\n/).forEach((s, i) => scan(s, i + 1));
  return merge(rows);
}
