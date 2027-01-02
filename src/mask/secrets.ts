import type { Hit } from "./types";
import { decode } from "../codec";
import { csvSecrets, fieldKind, jsonSecrets, xmlSecrets } from "./secretFields";

export const redaction = (kind: string) => "[REDACTED_" + kind + "]";
const marker = /^\[REDACTED_[A-Z_]+\]$/;

// Only offsets and public category labels leave the scanner. Secrets never
// participate in reversible entity keys, even when an analyst adds a rule.
export function secrets(text: string, decoded?: Set<string>, depth = 0): Hit[] {
  const list: Hit[] = [];
  function put(start: number, end: number, kind: string, review?: string) {
    if (start >= end || marker.test(text.slice(start, end))) return;
    list.push({ start, end, kind, priority: 1000, secret: true, review });
  }
  if (depth >= 6) {
    put(
      0,
      text.length,
      "ENCODED",
      "Deeply nested content withheld for review.",
    );
    return list;
  }
  const inspect = (nested: string) => secrets(nested, decoded, depth + 1);
  if (jsonSecrets(text, put, inspect)) return list;
  const match = (re: RegExp, kind: string) => {
    for (const m of text.matchAll(re)) {
      const start = m.index + m[0].length - m[1].length;
      put(start, start + m[1].length, kind);
    }
  };
  match(
    /(-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----|$))/g,
    "PRIVATE_KEY",
  );
  match(
    /\b((?:gh[pousr]_|github_pat_|sk-(?:proj-)?|xox[baprs]-|AKIA|ASIA|AIza|glpat-)[a-zA-Z0-9_-]{14,})/g,
    "API_KEY",
  );
  match(/\b(eyJ[\w-]{3,}\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]*)/g, "JWT");
  match(/\b(?:Bearer|Basic|Negotiate)[ \t]+([a-z0-9+._~/-]+=*)/gi, "TOKEN");
  match(
    /\b[a-z][\w+.-]{1,25}:\/\/([^/\s?#"'<>@]+)(?=@)/gi,
    "CONNECTION_SECRET",
  );
  match(
    /\b(?:[^\s:,]{1,80}:\d{1,10}:)?([a-f0-9]{32}:[a-f0-9]{32})(?=:)/gi,
    "CREDENTIAL_HASH",
  );
  match(
    /(\$(?:2[aby]|[156]|argon2(?:id|di|i|d))\$[^\s"'<>;]{12,})/gi,
    "CREDENTIAL_HASH",
  );

  function valueAt(start: number, kind: string, stop: RegExp) {
    const escaped = text[start] === "\\" && text[start + 1] === '"';
    if (escaped) start++;
    const quote = text[start];
    let end = start;
    if (quote === '"' || quote === "'") {
      start++;
      end = start;
      for (
        ;
        end < text.length && text[end] !== "\n" && text[end] !== "\r";
        end++
      ) {
        if (escaped && text[end] === "\\" && text[end + 1] === '"') break;
        if (text[end] === quote) {
          if (text[end + 1] === quote) {
            end++;
            continue;
          }
          break;
        }
        if (text[end] === "\\" && end + 1 < text.length) end++;
      }
    } else {
      while (end < text.length && !stop.test(text[end])) end++;
    }
    const value = text.slice(start, end);
    if (/^eyJ[\w-]*\./.test(value)) kind = "JWT";
    put(start, end, kind);
  }

  // Preserve shell operators and command arguments surrounding each value.
  const argument = /[\s"';&|<>]/;
  for (const m of text.matchAll(
    /(?:^|[\s;|])(--?(?:password|passwd|pw|token|access-token|api-key|secret|client-secret|passphrase)|\/p|-p|--user|-u|--cookie|-b|--oauth2-bearer)(?:[=:]|[ \t]+)(?=\S)/gi,
  )) {
    const start = m.index + m[0].length;
    const flag = m[1].toLowerCase();
    const prefix = text.slice(Math.max(0, m.index - 100), m.index);
    if (
      flag === "-p" &&
      !/\b(?:psexec(?:\.exe)?|mysql|sqlcmd|sshpass|plink|winexe)\b/i.test(
        prefix,
      ) &&
      /^\d+(?:[\s]|$)/.test(text.slice(start, start + 16))
    )
      continue;
    if (flag === "-b" && !/\bcurl(?:\.exe)?\b/i.test(prefix)) continue;
    if (["-u", "--user"].includes(flag)) {
      if (/^["']?[^:"'\s]{1,100}:/.test(text.slice(start, start + 103)))
        valueAt(start, "CONNECTION_SECRET", argument);
      continue;
    }
    const k =
      flag === "-b"
        ? "COOKIE"
        : flag === "--oauth2-bearer"
          ? "TOKEN"
          : fieldKind(flag) || "PASSWORD";
    valueAt(start, k, argument);
  }
  const passwordCommands = [
    /\bConvertTo-SecureString[ \t]+(?:-(?:String|AsPlainText|Force)[ \t]+)*(?!-)/gi,
    /\bnet(?:\.exe)?[ \t]+(?:user[ \t]+(?:"[^"\r\n]+"|[^\s]+)|use[ \t]+(?:\w:[ \t]+|\*[ \t]+)?(?:"[^"\r\n]+"|\\\\[^\s]+))[ \t]+(?![\/\s])/gi,
    /\b(?:mysql|sshpass)(?:\.exe)?[ \t]+-p(?=[^\s-])/gi,
  ];
  for (const re of passwordCommands)
    for (const m of text.matchAll(re))
      valueAt(m.index + m[0].length, "PASSWORD", argument);

  // Keep unrecognized path segments private only on credential-bearing routes.
  for (const m of text.matchAll(/\b(?:https?|hxxps?):\/\/[^\s"'<>\r\n]+/gi)) {
    const path = m[0].split(/[?#]/, 1)[0];
    for (const token of path.matchAll(
      /\/(?:reset|(?:forgot|reset|recover|change)[-_]?password|password[-_]?(?:reset|recovery)|(?:verify|confirm|activate)(?:[-_]?(?:e[-_]?mail|account|user))?|(?:e[-_]?mail|account)[-_]?(?:verification|confirmation|recovery)|token|invite|s|magic[-_]?link|session|secret|api[-_]?key)\/([^/]+)/gi,
    )) {
      if (/^\/s\/(?:phishing|malware|index|login)\.html?$/i.test(token[0]))
        continue;
      const end = m.index + token.index + token[0].length;
      put(end - token[1].length, end, "TOKEN");
    }
  }
  // Query parameter names may themselves be URL encoded.
  for (const m of text.matchAll(
    /(?:[?&#]|&amp;)([a-z\d_.%+-]{1,128})=([^&\s"'#<>]*)/gi,
  )) {
    let name = m[1];
    for (let i = 0; i < 2 && name.includes("%"); i++) {
      try {
        name = decodeURIComponent(name);
      } catch {
        break;
      }
    }
    const k = fieldKind(name, true);
    if (k) {
      const end = m.index + m[0].length;
      put(end - m[2].length, end, k);
    }
  }
  // Quoted, escaped, INI, CEF, XML attribute and command assignment forms.
  const kv =
    /(?<![\p{L}\d])([\p{L}_][\p{L}\d._-]{0,62}|(?:api|secret|access|private)[ \t]+key(?:[ \t]?\d+)?|connection[ \t]+string|كلمة المرور|الرمز السري)(?:\\?["'])?[ \t]{0,24}[:=][ \t]{0,24}/giu;
  for (const m of text.matchAll(kv)) {
    const kind = fieldKind(m[1]);
    if (!kind) continue;
    let start = m.index + m[0].length;
    if (/^ConvertTo-SecureString\s/i.test(text.slice(start, start + 32)))
      continue;
    const header = /cookie|authorization/i.test(m[1]) && m[0].includes(":");
    if (header) {
      const scheme = /^(?:Bearer|Basic|Negotiate)[ \t]+/i.exec(
        text.slice(start, start + 64),
      );
      if (scheme) start += scheme[0].length;
      if (text[start] !== '"' && text[start] !== "'") {
        const opening = text[m.index - 1];
        const stop =
          opening === '"'
            ? /["\r\n]/
            : opening === "'"
              ? /['\r\n]/
              : /[\r\n<>]/;
        valueAt(start, kind, stop);
        continue;
      }
    }
    if (text[start] === "{" || text[start] === "[") {
      // Unquoted object/array values inside a log or JSONL line.
      const end = containerEnd(text, start);
      if (end !== -1 && !text.startsWith("[REDACTED_", start)) {
        const segment = text.slice(start, end + 1);
        if (
          jsonSecrets(
            '{"' + m[1] + '":' + segment + "}",
            (i, j, k) =>
              put(start + i - m[1].length - 4, start + j - m[1].length - 4, k),
            inspect,
          )
        )
          continue;
      }
    }
    const stop = /[?&#]/.test(text[m.index - 1] ?? "")
      ? /[\s&#"'<>]/
      : kind === "CONNECTION_SECRET" || kind === "COOKIE"
        ? /[\s"'<>]/
        : /[\s&;|,<>"'}]/;
    valueAt(start, kind, stop);
  }
  csvSecrets(text, put);
  xmlSecrets(text, put);

  // Decode only independent matches, never the body of a Basic header, a PEM
  // key, or a secret field. The caller masks the preview in a second pass.
  const hidden = new Uint8Array(text.length);
  for (const h of list) hidden.fill(1, h.start, h.end);
  function inspectEncoding(
    value: string,
    start: number,
    format: string,
    explicit: boolean,
  ) {
    if (hidden.subarray(start, start + value.length).includes(1)) return;
    let plain = "";
    try {
      plain = decode(value, format).text;
    } catch {
      if (!explicit) return;
    }
    if (/[\x00-\x08\x0e-\x1f]/.test(plain)) plain = "";
    if (!plain && !explicit) return;
    // A standalone Basic-style username:password pair has no safe preview.
    if (
      plain &&
      /^[\w.@-]{1,128}:[^\s]+$/.test(plain) &&
      !/^https?:\/\//i.test(plain)
    ) {
      put(
        start,
        start + value.length,
        "CONNECTION_SECRET",
        "Encoded credentials withheld.",
      );
      return;
    }
    if (plain) decoded?.add(plain);
    put(
      start,
      start + value.length,
      "ENCODED",
      plain
        ? "Review the locally decoded content."
        : "Unrecognized encoded content was withheld.",
    );
  }
  for (const m of text.matchAll(
    /(?:^|\s)(?:-(?:enc|encodedcommand)|base64|b64)(?:\s*[:=]\s*|\s+)["']?([^\s"';|]+)/gi,
  )) {
    const value = m[1];
    inspectEncoding(
      value,
      m.index + m[0].length - value.length,
      "Base64",
      true,
    );
  }
  for (const m of text.matchAll(
    /(?:^|[\s"':=])([a-z\d+/_-]{16,}={0,2})(?=$|[\s"',;|}&])/gi,
  )) {
    const value = m[1],
      start = m.index + m[0].length - value.length;
    if (
      value.startsWith("REDACTED_") ||
      /^[\da-f]+$/i.test(value) ||
      /^[A-Z0-9_]+$/.test(value)
    )
      continue;
    if (/[a-z]/.test(value) && /[A-Z]/.test(value))
      inspectEncoding(
        value,
        start,
        /[-_]/.test(value) ? "Base64URL" : "Base64",
        false,
      );
  }
  for (const m of text.matchAll(
    /(?:%[\da-f]{2}){3,}|(?:[\w.-]{1,64}%3[dDaA])(?:[\w+.%/-]+)/g,
  ))
    inspectEncoding(m[0], m.index, "URL", true);
  return list;
}
function containerEnd(text: string, start: number) {
  let depth = 0,
    quoted = false;
  // This fallback is used only for malformed or log-prefixed fragments.
  // Limit lookahead for many unbalanced brackets in untrusted input.
  const end = Math.min(text.length, start + 16384);
  for (let i = start; i < end; i++) {
    const ch = text[i];
    if (quoted && ch === "\\") {
      i++;
      continue;
    }
    if (ch === '"') quoted = !quoted;
    if (quoted) continue;
    if (ch === "[" || ch === "{") depth++;
    if ((ch === "]" || ch === "}") && --depth === 0) return i;
  }
  return -1;
}
