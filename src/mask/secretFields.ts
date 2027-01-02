import type { Hit } from "./types";

// Match complete labels. In particular, "signature", "hash", "id", and
// "session" can carry important non-credential evidence outside a URL.
const credentialKeys: Record<string, RegExp> = {
  PASSWORD:
    /^(?:(?:db|user|admin|bind|ldap|mysql|postgres|login|new|old|confirm|root|service|account|smtp|sql|plain|cleartext|localadmin|unicode)?pass(?:words?|phrase|wd)?|pwd|pword|unicodepwd|كلمةالمرور)$/,
  CREDENTIAL_HASH:
    /^(?:ntlm(?:v[12])?(?:hash)?|lmhash|nthash|passwordhash|credentialhash|hashpwd|passhash|netntlmv2)$/,
  COOKIE: /^(?:cookies?|setcookie|documentcookie|sessioncookie)$/,
  API_KEY:
    /^(?:(?:api|private|access|account|subscription|sharedaccess|signing|encryption|client|service|awsaccess|xapi|xauth|ssh|secret|auth|ocpapimsubscription|azurestorageaccount)keys?(?:id)?|xgoogapikey)$/,
  JWT: /^jwt$/,
  TOKEN:
    /^(?:(?:access|refresh|session|auth|bearer|csrf|xsrf|id|api|xauth|xcsrf|xxsrf|verification|security|reset|personalaccess|awssession|github|gitlab|npm|google|oauth|bot|private)?tokens?|sessionid|jsessionid|phpsessid|credentials?|clientsecret|apisecret|authorization|proxyauthorization|bearer|sas|xamzsignature|awssecretaccesskey|secret(?:s|accesskey)?|الرمزالسري)$/,
  CONNECTION_SECRET:
    /^(?:connectionstring|databaseurl|databaseconnectionstring|redisurl|mongouri)$/,
};
export function fieldKind(name: string, query = false) {
  // Indexed secrets may be named API_KEY2 or SERVICE_API_KEY_2.
  // Only the field label changes for matching, never its source offsets.
  if (!/ntlmv[12]$/i.test(name)) name = name.replace(/[._-]?\d+$/, "");
  const normalized = name.toLowerCase().replace(/[-_.\s]/g, "");
  for (const [kind, pattern] of Object.entries(credentialKeys))
    if (pattern.test(normalized)) return kind;
  if (
    query &&
    /^(?:code|auth|key|ticket|state|sso|nonce|otp|access|authcode|xamzcredential|xamzsecuritytoken|xgoogsignature|signature|sig|session|samlresponse|assertion|jwt|hmac|samlrequest)$/.test(
      normalized,
    )
  )
    return "TOKEN";
  // Dotted structured fields and environment variable prefixes.
  if (
    /[._-]/.test(name) &&
    /(?:[._-](?:password|passwd|pwd|secret|api[._-]?key|token|authorization|cookie|access[._-]?token|client[._-]?secret))$/i.test(
      name,
    )
  ) {
    return /pass|pwd/.test(normalized)
      ? "PASSWORD"
      : /key/.test(normalized)
        ? "API_KEY"
        : /cookie/.test(normalized)
          ? "COOKIE"
          : "TOKEN";
  }
  return "";
}

export type Emit = (
  start: number,
  end: number,
  kind: string,
  review?: string,
) => void;
export type Inspect = (text: string) => Hit[];

// Scan JSON tokens in place to preserve formatting and duplicate event keys.
// For embedded strings map the unescaped UTF-16 character ranges back to
// source offsets. A password field is never decoded for display.
export function jsonSecrets(text: string, put: Emit, inspect: Inspect) {
  if (!/^\s*[[{]/.test(text)) return false;
  try {
    JSON.parse(text);
  } catch {
    return false;
  }
  const stack: string[] = [];
  let pending = "";
  for (const token of text.matchAll(
    /"(?:[^"\\]|\\.)*"|[{}\[\]]|-?\d+(?:\.\d+)?(?:[Ee][+-]?\d+)?|true|false|null/g,
  )) {
    const raw = token[0],
      start = token.index,
      end = start + raw.length;
    if (raw === "{" || raw === "[") {
      stack.push(pending || stack.at(-1) || "");
      pending = "";
      continue;
    }
    if (raw === "}" || raw === "]") {
      stack.pop();
      pending = "";
      continue;
    }
    const quoted = raw.startsWith('"');
    if (quoted) {
      let after = end;
      while (after < text.length && /\s/.test(text[after])) after++;
      if (text[after] === ":") {
        pending = fieldKind(JSON.parse(raw));
        continue;
      }
    }
    const kind = pending || stack.at(-1);
    pending = "";
    if (kind) {
      // Skip JSON sentinels and booleans, which aren't credentials.
      if (quoted || /^-?\d/.test(raw))
        put(start + Number(quoted), end - Number(quoted), kind);
      continue;
    }
    if (!quoted || raw.length < 4) continue;
    const value: string = JSON.parse(raw);
    if (!/[:=<>%/\\\s$@]/.test(value) && value.length < 16) continue;
    const nested = inspect(value);
    if (!nested.length) continue;
    const offsets: number[] = [];
    if (raw.length !== value.length + 2) {
      for (let i = 1; i < raw.length - 1; i++) {
        offsets.push(i);
        if (raw[i] === "\\") i += raw[i + 1] === "u" ? 5 : 1;
      }
      offsets.push(raw.length - 1);
    }
    for (const hit of nested)
      put(
        start + (offsets[hit.start] ?? hit.start + 1),
        start + (offsets[hit.end] ?? hit.end + 1),
        hit.kind,
        hit.review,
      );
  }
  return true;
}

export function csvSecrets(text: string, put: Emit) {
  const first = text.split(/\r?\n/, 1)[0];
  const separator = first.includes("\t") ? "\t" : ",";
  const columns = first.split(separator);
  if (
    columns.length < 2 ||
    !columns.every((v) => /^[\p{L}\d_" .-]{1,64}$/u.test(v))
  )
    return;
  const labels = columns.map((v) => fieldKind(v.trim().replace(/^"|"$/g, "")));
  if (!labels.some(Boolean)) return;
  let column = 0,
    i = first.length;
  while (i < text.length) {
    if (text[i] === "\r" || text[i] === "\n") {
      column = 0;
      i++;
      continue;
    }
    let start = i;
    const quoted = text[i] === '"';
    if (quoted) {
      start = ++i;
      while (i < text.length) {
        if (text[i] === '"') {
          if (text[i + 1] !== '"') break;
          i++;
        }
        i++;
      }
    } else
      while (
        i < text.length &&
        text[i] !== separator &&
        text[i] !== "\r" &&
        text[i] !== "\n"
      )
        i++;
    if (labels[column]) put(start, i, labels[column]);
    if (quoted) i++;
    if (text[i] === separator) {
      i++;
      column++;
    }
  }
}

// XML tags/CDATA are treated as text, not parsed as active markup.
export function xmlSecrets(text: string, put: Emit) {
  for (const tag of text.matchAll(/<([\w.:-]{1,80})(\s[^<>]*)?>/g)) {
    const attrs = tag[2] ?? "";
    const named = /(?:^|\s)(?:name|key)\s*=\s*["']([^"']+)["']/i.exec(attrs);
    const kind =
      fieldKind(tag[1].split(":").at(-1)!) || fieldKind(named?.[1] ?? "");
    if (!kind) continue;
    const attr = /\bvalue\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(attrs);
    if (attr) {
      const raw = attr[1] ?? attr[2],
        end = tag.index + 1 + tag[1].length + attr.index + attr[0].length - 1;
      put(end - raw.length, end, kind);
    }
    if (tag[0].endsWith("/>")) continue;
    const start = tag.index + tag[0].length;
    if (text.startsWith("<![CDATA[", start)) {
      const end = text.indexOf("]]>", start + 9);
      put(start + 9, end < 0 ? text.length : end, kind);
    } else {
      const end = text.indexOf("<", start);
      put(start, end < 0 ? text.length : end, kind);
    }
  }
}
