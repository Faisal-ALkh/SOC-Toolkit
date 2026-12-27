// Shared by the daily build and the browser. No network I/O.
export type FeedKind = "phishing" | "url" | "domain" | "file";
export function feedKey(kind: FeedKind, raw: string): string | undefined {
  if (!raw || raw.length > 8192 || /[\u0000-\u0020\\]/.test(raw)) return;
  if (kind === "file")
    return /^(?:[a-f\d]{32}|[a-f\d]{64})$/i.test(raw)
      ? raw.toLowerCase()
      : undefined;
  try {
    if (kind === "domain") {
      if (/[\/:@?#%]/.test(raw)) return;
      const name = new URL("https://" + raw).hostname.replace(/\.$/, "");
      if (
        name.length > 253 ||
        !name.includes(".") ||
        !name
          .split(".")
          .every((s) => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/.test(s))
      )
        return;
      return name;
    }
    if (!/^https?:\/\/[^/]/i.test(raw) || raw.includes("#")) return;
    const u = new URL(raw);
    if (u.username || u.password) return;
    // Use the WHATWG URL serialization on both sides. Preserve the scheme,
    // non-default ports, path case, trailing slash and query string order.
    return u.href;
  } catch {
    return;
  }
}
