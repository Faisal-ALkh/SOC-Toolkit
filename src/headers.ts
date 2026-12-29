import { parse } from "tldts";
import { classify } from "./ioc";

/** Extracted observations only. No header value is cryptographically verified. */
export type HeaderAnalysis = {
  error?: string;
  from?: string;
  replyTo?: string;
  returnPath?: string;
  authservId?: string;
  /** A reported peer on the newest Received line, never an inferred origin. */
  sendingIp?: string;
  spf: string;
  dkim: string;
  dmarc: string;
  hops: string[];
  warnings: string[];
  notes: string[];
};

const wanted = new Set([
  "from",
  "reply-to",
  "return-path",
  "received",
  "authentication-results",
]);
const unknown = "unreported";
const methods = ["spf", "dkim", "dmarc"] as const;

// Comments can contain addresses, semicolons and even authentication statements.
// Never parse those as fields. Fail closed on unmatched quotes or parentheses.
function plain(value: string, preserveOffsets = false) {
  let depth = 0,
    quoted = false,
    out = "";
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    const hidden = !!depth || quoted;
    if (hidden && ch === "\\") {
      i++;
      if (preserveOffsets) out += "  ";
      continue;
    } else if (!depth && ch === '"') {
      quoted = !quoted;
    } else if (!quoted && ch === "(") {
      depth++;
    } else if (!quoted && ch === ")") {
      if (!depth) return "";
      depth--;
    }
    if (!depth && !quoted && !hidden) out += ch;
    else if (preserveOffsets || !hidden) out += " ";
  }
  return depth || quoted ? "" : preserveOffsets ? out : out.trim();
}

function mailbox(text: string) {
  const v = plain(text);
  const angle = v.match(/^[^,<>]*<\s*([^<>\s]+)\s*>$/);
  const addr = classify(angle?.[1] || v);
  return addr.type === "Email" ? addr.value : undefined;
}

function domainOf(value: string) {
  const host = classify(value.slice(value.lastIndexOf("@") + 1));
  return host.type === "Domain" ? host.value : undefined;
}

function related(x: string, y: string) {
  const root = (domain: string) =>
    parse(domain, { allowPrivateDomains: true }).domain || domain;
  return root(x) === root(y);
}

function parseHop(value: string) {
  const raw = value.split(";", 1)[0];
  const trace = plain(raw, true);
  const sender = trace.match(/^from\s+(\S+)/i)?.[1];
  const byClause = trace.match(/(?:^|\s)by\s+(\S+)/i);
  const receiver = byClause?.[1];
  const host = (s?: string) => {
    if (!s || s.includes("@")) return;
    const h = classify(s);
    if (h.type === "Domain" && h.scope === "Public") return h.value;
  };
  const by = host(receiver) ?? "receiving relay";
  // Never promote the receiver's address, a lower hop, or an X-Originating-IP.
  // Only consider literal peer addresses in the initial "from ... by" clause.
  const peer = sender && byClause ? raw.slice(0, byClause.index) : undefined;
  const ips = new Map<string, string>();
  if (peer) {
    for (const token of peer.split(/[\s()[\]]+/)) {
      const candidate = token.replace(/^IPv6:/i, "");
      if (!/^[0-9a-f:.]{2,45}$/i.test(candidate)) continue;
      const ip = classify(candidate);
      if (ip.type === "IPv4" || ip.type === "IPv6") ips.set(ip.value, ip.scope);
    }
  }
  const [ip] = ips.keys();
  const address = ips.size === 1 && ips.get(ip) === "Public" ? ip : undefined;
  const name = host(sender);
  const label = [name, address].filter(Boolean).join(" · ") || "relay";
  return {
    address,
    text: receiver ? label + " → " + by : "Incomplete route",
    withheld: ips.size > 0 && !address,
  };
}

// Select one receiving system at a time. In particular, never combine an SPF
// result from one gateway with a DKIM result from another.
function authentication(
  values: string[],
  from: string | undefined,
  out: HeaderAnalysis,
  trustedAuthservId?: string,
) {
  const requested = trustedAuthservId?.trim().toLowerCase();
  const reports = values.map((line) => {
    const parts = plain(line)
      .toLowerCase()
      .split(";")
      .map((s) => s.trim());
    // Some gateways omit authserv-id. Only use these without a requested ID.
    const id = parts[0].match(/^([a-z0-9][a-z0-9._-]{0,252})(?:\s+\d+)?$/)?.[1];
    if (id) parts.shift();
    else if (!/^(spf|dkim|dmarc)\s*=/.test(parts[0])) parts.length = 0;
    return { id, parts };
  });
  const selected = requested
    ? reports.filter((r) => r.id === requested)
    : reports;
  if (!selected.length) {
    out.notes.push(
      requested
        ? "No authentication report matches the selected gateway."
        : "Authentication-Results is missing.",
    );
    return;
  }
  const { id, parts } = selected[0];
  out.authservId = id;
  if (selected.length > 1)
    out.notes.push(
      "Multiple authentication reports. Showing only the first matching report.",
    );
  for (const key of methods) {
    const results = new Set<string>();
    const domains = new Set<string>();
    for (const part of parts) {
      const result = part.match(
        /^(spf|dkim|dmarc)(?:\/\d+)?\s*=\s*(pass|fail|softfail|none|neutral|temperror|permerror|policy|bestguesspass)(?:\s|$)/,
      );
      if (result?.[1] !== key) continue;
      results.add(result[2]);
      if (key !== "dmarc" && result[2] !== "pass") continue;
      const field =
        key === "spf"
          ? /\ssmtp\.mailfrom\s*=\s*([^\s]+)/
          : key === "dkim"
            ? /\sheader\.d\s*=\s*([^\s]+)/
            : /\sheader\.from\s*=\s*([^\s]+)/;
      const value = part.match(field)?.[1];
      const domain = value && domainOf(value);
      if (domain) domains.add(domain);
    }
    if (results.size > 1) out[key] = "mixed";
    else if (results.size === 1) out[key] = [...results][0];
    if (from && domains.size) {
      if (key === "dmarc" && !domains.has(from))
        out.warnings.push("DMARC was reported for a different From domain.");
      else if (key !== "dmarc" && ![...domains].some((d) => related(d, from)))
        out.notes.push(
          key.toUpperCase() + " passed for a different domain than From.",
        );
    }
  }
  if (out.dmarc === "fail")
    out.warnings.push(
      "The receiving report says DMARC failed. Review possible spoofing or forwarding.",
    );
  else if (out.spf === "fail" && out.dkim === "fail")
    out.warnings.push("Both SPF and DKIM were reported as failed.");
  if (methods.every((key) => out[key] === unknown))
    out.notes.push(
      "No supported authentication results in the selected report.",
    );
}

/**
 * Pure local parser for pasted internet headers. A supplied gateway ID only
 * filters the reported claims. It does not establish a trust boundary.
 */
export function analyzeHeaders(
  raw: string,
  sender: string,
  trustedAuthservId?: string,
): HeaderAnalysis {
  const out: HeaderAnalysis = {
    spf: unknown,
    dkim: unknown,
    dmarc: unknown,
    hops: [],
    warnings: [],
    notes: [],
  };
  const fail = (error: string) => ({ ...out, error });
  if (raw.length > 131072) return fail("Headers exceed 131,072 characters.");
  const fields = new Map<string, string[]>();
  let last = "",
    count = 0;
  const lines = raw.replace(/^\uFEFF/, "").split(/\r\n|\r|\n/, 2049);
  for (const line of lines) {
    if (++count > 2048 || line.length > 16384)
      return fail("Too many lines or an oversized header.");
    if (!line.trim()) {
      if (!last) continue;
      break; // Never parse body lines as headers.
    }
    if (/[\p{Cc}\p{Cf}]/u.test(line.replace(/\t/g, "")))
      return fail("Unsupported control characters in the headers.");
    if (/^[ \t]/.test(line)) {
      if (!last)
        return fail(
          "Paste complete header lines, including their field names.",
        );
      const entries = fields.get(last);
      if (entries) {
        const i = entries.length - 1;
        entries[i] += " " + line.trim();
        if (entries[i].length > 16384) return fail("Oversized folded header.");
      }
      continue;
    }
    const item = line.match(/^([!-9;-~]{1,128}):(.*)$/);
    if (!item)
      return fail("Invalid header format. Paste the original message headers.");
    last = item[1].toLowerCase();
    if (!wanted.has(last)) continue;
    const entries = fields.get(last) || [];
    entries.push(item[2].trim());
    fields.set(last, entries);
  }
  if (!fields.size)
    return fail(
      "Include From, Reply-To, Return-Path, Received or Authentication-Results.",
    );
  const readAddress = (label: string) => {
    const values = fields.get(label.toLowerCase());
    if (!values) return;
    if (values.length > 1) {
      out.warnings.push(
        "Multiple " + label + " fields. Review before relying on this address.",
      );
      return;
    }
    if (label === "Return-Path" && values[0] === "<>") {
      out.notes.push(
        "Empty Return-Path, common in automated delivery notices.",
      );
      return;
    }
    const result = mailbox(values[0]);
    if (!result)
      out.notes.push(label + " could not be read as a single address.");
    return result;
  };
  out.from = readAddress("From");
  out.replyTo = readAddress("Reply-To");
  out.returnPath = readAddress("Return-Path");
  const entered = mailbox(sender.trim());
  if (!fields.has("from"))
    out.notes.push("No From header to compare with the entered sender.");
  if (out.from && entered && out.from.toLowerCase() !== entered.toLowerCase())
    out.warnings.push("From differs from the entered sender.");
  // Compare only explicit display addresses. A person's name alone does not
  // establish that a brand or individual is being impersonated.
  const display = fields
    .get("from")?.[0]
    ?.match(/^"?([^"<> \t]+@[^"<> \t]+)"?\s*</)?.[1];
  const shown = display && mailbox(display);
  if (out.from && shown && out.from.toLowerCase() !== shown.toLowerCase())
    out.warnings.push("The From display name shows a different email address.");
  const from = out.from && domainOf(out.from);
  if (from && out.replyTo && !related(from, domainOf(out.replyTo)!))
    out.warnings.push(
      "Reply-To leads to a different domain. Verify the reply destination.",
    );
  else if (
    out.replyTo &&
    out.from &&
    out.replyTo.toLowerCase() !== out.from.toLowerCase()
  )
    out.notes.push(
      "Replies go to a different mailbox within the same organization domain.",
    );
  if (from && out.returnPath && !related(from, domainOf(out.returnPath)!))
    out.notes.push(
      "Return-Path uses another domain. Delivery services can do this.",
    );
  const hops = fields.get("received") || [];
  const latest = hops.slice(0, 20).map(parseHop);
  out.hops = latest.map((h) => h.text);
  out.sendingIp = latest[0]?.address;
  if (hops.length > 20) out.notes.push("Showing the newest 20 routing hops.");
  if (latest[0]?.withheld)
    out.notes.push("The newest relay address is nonpublic or ambiguous.");
  authentication(
    fields.get("authentication-results") || [],
    from,
    out,
    trustedAuthservId,
  );
  out.notes.push(
    "Pasted headers can be forged. Confirm results and routing with the receiving gateway.",
  );
  return out;
}
