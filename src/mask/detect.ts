import { parse } from "tldts";
import { dictionary, canon } from "./detectDictionary";
import { fields, knownFieldName } from "./detectFields";
import { associationKeys, sidHits } from "./detectSid";
import type { Hit, MaskConfig } from "./types";

const roles: Record<string, string> = {
  DC: "DC",
  ADDS: "DC",
  DCRO: "DC",
  RODC: "DC",
  SQL: "SQL",
  MSSQL: "SQL",
  MYSQL: "SQL",
  SQLSRV: "SQL",
  WEB: "WEB",
  IIS: "WEB",
  PC: "WORKSTATION",
  WS: "WORKSTATION",
  WORKSTATION: "WORKSTATION",
  DESKTOP: "WORKSTATION",
  LAPTOP: "WORKSTATION",
  WKS: "WORKSTATION",
  EXCH: "EXCHANGE",
  EXCHANGE: "EXCHANGE",
  SCCM: "SCCM",
  FILESRV: "FILESERVER",
  FILESERVER: "FILESERVER",
  FS: "FILESERVER",
  FILE: "FILESERVER",
  BACKUP: "BACKUP",
  BKP: "BACKUP",
  PROXY: "PROXY",
  FW: "FIREWALL",
  FIREWALL: "FIREWALL",
  VPN: "VPN",
  RDP: "RDS",
  RDS: "RDS",
  DNS: "DNS",
  DHCP: "DHCP",
  AV: "ANTIVIRUS",
  MAIL: "MAIL",
  FTP: "FTP",
  SW: "SWITCH",
  VDI: "VDI",
  DB: "DATABASE",
  NAS: "NAS",
  SIEM: "SIEM",
  EDR: "EDR",
  RTR: "ROUTER",
  WAF: "WAF",
  ESX: "HYPERVISOR",
  ESXI: "HYPERVISOR",
  CA: "CA",
};
function role(label: string) {
  for (const piece of label.toUpperCase().split(/[-_]/).reverse()) {
    const key = piece.replace(/\d+$/, "");
    if (Object.hasOwn(roles, key)) return roles[key];
  }
}
const filename =
  /\.(?:exe|dll|sys|bat|ps[1dm][1x]?|vbs|cmd|bin|msi|scr|drv|cpl|com_?|ocx|ini|config|conf|toml|yaml|yml|php|jsp|cs|c|cpp|java|class|jar|asp|aspx|xml|html?|js|jsx|tsx?|sh|pl|py|lnk|iso|img|zip|gz|tar|rar|7z|pdf|docx?|pptx?|xlsx?|csv|tsv|md|log|txt|evtx?|sql|jsonl?|db|dat|pcap|etl|pem|pfx|crt|png|jpe?g|svg|gif|mp[34]|wav|reg|vhdx?|tmp|dmp|bak|msg|eml|rtf|msix|jse)$/i;
const standard =
  /^(?:localhost|localhost\.localdomain|localdomain|local service|network service|system|NT AUTHORITY|anonymous logon|NT SERVICE|NT AUTHORITY\\+(?:SYSTEM|NETWORK SERVICE|LOCAL SERVICE)|BUILTIN\\+[\w ]+|ADMIN\$|IPC\$|PRINT\$|NETLOGON|SYSVOL|[A-Z]\$|N\/A|NULL|none|unknown|true|false|-)$/i;
const technical =
  /^(?:S-1-(?:\d+-)*\d+|CVE-\d{4}-\d+|T\d{4}(?:\.\d{3})?|TA\d{4}|0x[\da-f]+|[\da-f]{24,}|\d+|[a-f\d]{8}(?:-[\da-f]{4}){3}-[a-f\d]{12}|v?\d+(?:\.\d+)+|(?:hmac-?)?(?:sha|md|aes|rc|rsa)-?\d+|(?:tcp|udp|icmp|tls|ipv|http|https|base|utf|win|windows|system|syswow|powershell|regsvr|rundll|x|arm|amd|wow|ie|dotnet|w3wp|w|ps)\d+|%[a-z_]+%|(?:\w+_)?(?:IP|USER|HOST|CLIENT|DOMAIN|NET|MAC|ACCOUNT|DEVICE|SID)_\d{3,}|(?:get|add|set|new|remove|invoke|start|stop|test|import|convert|export|select|write|read|wait|register|enable|disable|out|in|clear|compare|copy|debug|enter|exit|find|format|install|join|measure|move|publish|rename|resolve|restart|save|search|send|show|split|update|use|watch)-[a-z\d]+)$/i;
const ipLike = (s: string) =>
  /^[\d.]+$/.test(canon(s)) || s.includes(":") || s.startsWith("[");
const isFile = (v: string) => filename.test(v) && !/\.com$/i.test(v);
function numbered(label: string) {
  return (
    /^[a-z][\w-]*\d[\w-]*$/i.test(label) &&
    !technical.test(label) &&
    !/^(?:[a-f\d]{8,}|(?:20\d\d|19\d\d)\b|[a-z]*\d{1,2}-\d{1,2}-\d{2,4}|[a-z]+-\d+-\d{4}-\d+)$/i.test(
      label,
    )
  );
}
const numericMissing = /^(?:\d+(?:\.\d+){2,}|0x[\da-f]+)$/i;
const localSuffix =
  /\.(?:local|corp|intranet|internal|lan|home|office|example|test|company|ad|internaldomain)$/i;

export function detect(text: string, config: MaskConfig): Hit[] {
  const hits: Hit[] = [];
  const dict = dictionary(config, text, hits);
  const namedClients = new Map(
    hits.filter((h) => h.kind === "CLIENT").map((h) => [h.start, h.end]),
  );
  const fieldList = fields(text);
  const fieldMap = new Map(fieldList.map((f) => [f.start, f]));
  const evidence = new Uint8Array(text.length);
  for (const f of fieldList) {
    if (f.kind === "EVIDENCE" && !/[\\/]/.test(f.value))
      evidence.fill(1, f.start, f.start + f.value.length);
  }
  const { relations, scopes } = associationKeys(fieldList);
  sidHits(text, fieldMap, relations, hits);

  function emit(
    start: number,
    value: string,
    kind: string,
    priority: number,
    extra: Partial<Hit> = {},
  ) {
    if (!value || (standard.test(value) && kind !== "USER")) return;
    hits.push({ start, end: start + value.length, kind, priority, ...extra });
  }
  function protect(i: number, value: string, kind: string, what: string) {
    if (dict.conflict(value))
      emit(i, value, kind, 88, {
        protected: true,
        review: what + " contains a client identifier. Review before sharing.",
      });
  }
  // CEF and LEEF reserve the first pipe-delimited fields for the product,
  // signature ID and other evidence. A backslash-escaped pipe is data.
  for (const header of text.matchAll(/\b(CEF|LEEF):\d+(?:\.\d+)?\|/gi)) {
    let pos = header.index + header[0].length,
      start = pos;
    const count = header[1].toUpperCase() === "CEF" ? 6 : 4;
    for (let n = 0; n < count; n++) {
      for (; pos < text.length && !/[\r\n|]/.test(text[pos]); pos++) {
        if (text[pos] === "\\" && /[|\\]/.test(text[pos + 1])) pos++;
      }
      if (text[pos] !== "|") break;
      evidence.fill(1, start, pos);
      protect(start, text.slice(start, pos), "EVIDENCE", "Event header");
      start = ++pos;
    }
  }
  function domain(i: number, s: string, relation?: string, priority = 58) {
    if (ipLike(s) || technical.test(s)) return;
    const name = canon(s);
    emit(i, s, "DOMAIN", priority, {
      identity: name,
      client: dict.domains.has(name) || dict.matchesClient(name),
      relation,
    });
  }
  function host(
    i: number,
    s: string,
    scope = "",
    relation?: string,
    priority = 56,
  ) {
    if (ipLike(s) || technical.test(s) || standard.test(s) || isFile(s)) return;
    const name = canon(s);
    const client =
      dict.matchesClient(name) ||
      dict.domains.has(scope) ||
      dict.matchesClient(scope);
    emit(i, s, "HOST", priority, {
      identity: scope ? name + "@" + scope : name,
      suggestion: role(name),
      client,
      relation,
    });
  }
  function hostOrDomain(i: number, value: string, forced = false) {
    const s = value.replace(/\.$/, "");
    if (!s || standard.test(s) || technical.test(s) || ipLike(s)) return;
    const name = canon(s);
    if (isFile(name) && !dict.domains.has(name)) return;
    if (!name.includes(".")) {
      if (forced) host(i, s);
      return;
    }
    if (dict.domains.has(name)) return domain(i, s);
    const labels = name.split(".");
    const configured = labels.findIndex(
      (_, j) => j > 0 && dict.domains.has(labels.slice(j).join(".")),
    );
    const internal = localSuffix.test(name);
    const parsed = !internal && configured < 0 ? parse(name) : undefined;
    if (
      !forced &&
      !internal &&
      configured < 0 &&
      !dict.matchesClient(name) &&
      !(parsed?.isIcann && parsed.domain)
    )
      return;
    // Keep a known base domain separate from the machine name. Host scope is
    // never inferred from another event merely because short names match.
    const n =
      configured > 0
        ? configured
        : parsed?.domain
          ? labels.length - parsed.domain.split(".").length
          : Math.max(0, labels.length - 2);
    if (n > 0) {
      const split = [...s.matchAll(/\[\.\]|\(\.\)|\./g)][n - 1];
      if (!split) return;
      const tail = s.slice(split.index + split[0].length);
      const relation = "fqdn:" + i;
      host(i, s.slice(0, split.index), canon(tail), relation, 61);
      domain(i + split.index + split[0].length, tail, relation, 61);
    } else domain(i, s);
  }
  function account(
    i: number,
    raw: string,
    scope: string,
    relation?: string,
    source = "user",
    confirmedService = false,
  ) {
    if (
      source !== "email" &&
      (standard.test(raw) ||
        numericMissing.test(raw) ||
        /^S-1-/i.test(raw) ||
        isFile(raw))
    )
      return;
    if (raw.endsWith("$")) {
      host(i, raw.slice(0, -1), scope, relation, 73);
      return;
    }
    const inferredSvc = /^(?:svc|service|sa)[_.-]/i.test(raw);
    emit(
      i,
      raw,
      confirmedService || inferredSvc ? "SERVICE_ACCOUNT" : "USER",
      72,
      {
        identity: source + ":" + canon(raw) + (scope ? "@" + canon(scope) : ""),
        relation,
        ...(inferredSvc && !confirmedService
          ? { review: "Possible service account. Confirm the account type." }
          : {}),
      },
    );
  }

  // Process typed fields first. Account names and domain names remain separate
  // spans so punctuation, path delimiters, and machine suffixes are untouched.
  for (const { start: i, value, kind } of fieldList) {
    const relation = relations.get(i);
    const v = value.replace(/[.,;]$/, "");
    if (standard.test(v) || !v || /^S-1-/i.test(v)) continue;
    switch (kind) {
      case "SID":
        break;
      case "EVIDENCE":
        if (!/[\\\/]/.test(v))
          protect(
            i,
            v.replace(/\.[^.]+$/, ""),
            "EVIDENCE",
            "Technical evidence",
          );
        break;
      case "HOST":
        if (/^[\p{L}\p{M}\d_][\p{L}\p{M}\d_.\-()[\]]{0,252}$/u.test(v))
          hostOrDomain(i, v, true);
        break;
      case "DOMAIN":
        domain(i, v, relation, 66);
        break;
      case "USER":
      case "SERVICE_ACCOUNT":
        if (!/[@\\\/]|^NT$|^ANONYMOUS$|^LOCAL$|^NETWORK$/i.test(v))
          account(
            i,
            v,
            scopes.get(i) ?? "",
            relation,
            "user",
            kind === "SERVICE_ACCOUNT",
          );
        break;
      case "SERVICE":
        protect(i, v, "SERVICE", "Service name");
        break;
      case "ORGANIZATION": {
        const namedEnd = namedClients.get(i);
        if (namedEnd && namedEnd >= i + v.length)
          emit(i, text.slice(i, namedEnd), "CLIENT", 63, {
            identity: "client",
            client: true,
          });
        else emit(i, v, kind, 63);
        break;
      }
      case "LOG_SOURCE":
        if (numbered(v) || canon(v).includes(".")) hostOrDomain(i, v, true);
        else emit(i, v, kind, 54);
        break;
      default:
        if (/^[:\\\/]|@|^[a-z]+:\/\//i.test(v) || /^[-*]+$/.test(v)) break;
        if (kind === "INDEX" && /^[\w.-]+\*$/.test(v))
          emit(i, v.slice(0, -1), kind, 64);
        else emit(i, v, kind, 64, { relation });
    }
  }

  // NetBIOS-qualified accounts, including the double backslashes of JSON.
  for (const m of text.matchAll(
    /(?<![\\/\p{L}\p{N}._-])([\p{L}\p{N}][\p{L}\p{N}_.-]{0,100})(\\{1,2})([\p{L}\p{N}_.-]{1,128}\$?)(?![\\/\p{L}\p{N}_.-])/gu,
  )) {
    const [, org, slashes, user] = m;
    if (
      /^(?:authority|builtin|hklm|hkcu|hkcr|hku|hkey_.*|users|service|systemroot|windows|programdata|system32|appdata|admin|ipc)$/i.test(
        org,
      ) ||
      /^(?:ADMIN|IPC|PRINT|[A-Z])\$$/i.test(user) ||
      isFile(user)
    )
      continue;
    const i = m.index;
    const link = relations.get(i) ?? "account:" + i;
    domain(i, org, link, 70);
    account(i + org.length + slashes.length, user, canon(org), link);
  }
  for (const m of text.matchAll(
    /\bnet(?:1|\.exe)?\s+user\s+(?:"([^"\r\n]{1,100})"|([^\s|/;\\"]{1,100}))/gi,
  )) {
    const value = m[1] ?? m[2];
    if (!value.startsWith("-"))
      account(m.index + m[0].length - value.length - Number(!!m[1]), value, "");
  }
  // Restrict display names to explicit address headers and quoted senders.
  for (const m of text.matchAll(
    /(?:\b(?:from|to|cc|bcc|reply-to|sent by)\b[ \t]*:?[ \t]*["']?|["'])([\p{L}\p{M}][\p{L}\p{M}.'-]{0,40}(?:[ \t][\p{L}\p{M}.'-]{1,40}){0,3})["']?[ \t]*<(?=[^<>\s]{1,125}@)/giu,
  )) {
    emit(m.index + m[0].lastIndexOf(m[1]), m[1], "PERSON", 54);
  }
  // Email aliases are not collapsed into non-email usernames automatically.
  for (const m of text.matchAll(
    /(?<![\p{L}\p{N}._+%-])([\p{L}\p{M}\p{N}_+%-][\p{L}\p{M}\p{N}._+%-]{0,127})(@|\[@\])([\p{L}\p{M}\p{N}_.\-[\]()]{1,253})/gu,
  )) {
    const [, local, at, raw] = m;
    const org = raw.replace(/[.)]+$/, "");
    if (!org || ipLike(org)) continue;
    const link = "email:" + m.index;
    account(m.index, local, canon(org), link, "email");
    domain(m.index + local.length + at.length, org, link, 70);
  }
  for (const m of text.matchAll(
    /(?:[\\\/]+(?:Users|Documents and Settings|home)[\\\/]+)([^\\\/:*?"<>|\r\n]{1,100})(?=[\\\/]|["'\r\n]|$)/gi,
  )) {
    const user = m[1].trimEnd();
    if (!/^(?:Default|Default User|Public|All Users|%[^%]+%)$/i.test(user))
      account(m.index + m[0].length - m[1].length, user, "");
  }
  for (const m of text.matchAll(/\bServices\\+([^\\/"'\s]{1,120})/gi)) {
    protect(
      m.index + m[0].length - m[1].length,
      m[1],
      "SERVICE",
      "Registry service name",
    );
  }
  // RFC 3164 and common ISO syslog headers. The sender is the logging
  // device; do not infer that it is either endpoint of the connection.
  for (const m of text.matchAll(
    /(?:\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[ ]{1,2}\d{1,2}[ ]+(?:\d{4}[ ]+)?|\d{4}-\d{2}-\d{2}[T ])\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?[ \t]+([\w.-]{1,253})(?=:?[ \t]+(?:%(?:ASA|FTD|FWSM|PIX)-|[\w.-]+(?:\[\d+\])?:))/gi,
  )) {
    hostOrDomain(m.index + m[0].length - m[1].length, m[1], true);
  }

  // Structured cloud identifiers and human contact details.
  for (const m of text.matchAll(
    /\b(?:[\da-f]{2}[:-]){5}[\da-f]{2}\b|\b[\da-f]{4}(?:\.[\da-f]{4}){2}\b/gi,
  )) {
    if (
      ["[", ":"].includes(text[m.index - 1]) ||
      text[m.index + m[0].length] === ":"
    )
      continue;
    emit(m.index, m[0], "MAC", 68, {
      identity: canon(m[0]).replace(/[.:-]/g, ""),
    });
  }
  for (const m of text.matchAll(
    /(?<![\w.-])(?:\+[1-9]\d{6,14}|\+?\d{1,3}[ -](?:\(\d{2,4}\)|\d{2,4})[ -]\d{3,4}[ -]\d{3,4}|\(\d{3}\)[ ]?\d{3}[ -]\d{4})(?![\w.-])/g,
  )) {
    emit(m.index, m[0], "PHONE", 66, { identity: m[0].replace(/\D/g, "") });
  }
  for (const m of text.matchAll(
    /(?:\/(subscriptions|resourceGroups|tenants|storageAccounts|buckets)\/|(?:s3|gs):\/\/|arn:aws(?:-cn|-us-gov)?:s3:::|arn:aws(?:-cn|-us-gov)?:[\w-]+:[\w-]*:(?=\d{12}:))([\w.-]{1,150})/gi,
  )) {
    const kind =
      /^arn:/i.test(m[0]) && !/:s3:::/i.test(m[0])
        ? "AWS_ACCOUNT"
        : ((
            {
              subscriptions: "SUBSCRIPTION",
              resourcegroups: "RESOURCE",
              tenants: "TENANT",
            } as Record<string, string>
          )[m[1]?.toLowerCase()] ?? "BUCKET");
    emit(m.index + m[0].length - m[2].length, m[2], kind, 67);
  }
  for (const m of text.matchAll(
    /(?<![\w-])(?:INC|TKT|CASE|TICKET|REQ|CHG|SR)[#_-]?\d{4,18}\b/gi,
  ))
    emit(m.index, m[0], "CASE", 63);

  // Explicit account descriptions in prose, including Arabic narratives.
  for (const m of text.matchAll(
    /(?<![\p{L}\p{N}_])(?:user(?:name)?|account|المستخدم|الحساب)[ \t]+["']?([\p{L}\p{N}_.-]{1,100})(?![\p{L}\p{N}_.\-\\@])/giu,
  )) {
    const name = m[1].replace(/\.$/, "");
    const i = m.index + m[0].length - m[1].length;
    if (
      evidence[i] ||
      /\|\s*(?:stats|table|fields|sort|dedup|rename|chart|timechart|eval|where|lookup)\b[^|\r\n]*$/i.test(
        text.slice(Math.max(0, i - 256), i),
      )
    )
      continue;
    if (
      !/^(?:name|id|sid|security|account|type|domain|activity|profile|status|credential|authentication|has|is|was|will|for|and|or|to|of|from|on|in|had|logged|signed|access|login|attempt|failed|success|logon|with|locked|disabled|created|not|number|found|an?|the)$/i.test(
        name,
      ) &&
      !/[:=]/.test(text[i + name.length] ?? "") &&
      !knownFieldName(name)
    )
      account(i, name, "");
  }

  // Avoid interpreting fragments in opaque encoded input as machines.
  const opaque = text.matchAll(/(?<![\w+/])[\w+/]{100,}={0,2}(?![\w+/])/g);
  let run = opaque.next().value;

  // Evaluate plausible tokens by context. Avoid swallowing punctuation from UNC
  // paths or converting all capitalized words in ordinary prose to hostnames.
  const lone = text.trim();
  const tokens =
    /(?<![\p{L}\p{M}\p{N}_-])[\p{L}\p{N}_][\p{L}\p{M}\p{N}_-]{0,62}(?:(?:\.|\[\.\]|\(\.\))[\p{L}\p{N}_][\p{L}\p{M}\p{N}_-]{0,62}){0,50}\$?(?![\p{L}\p{M}\p{N}_-])/gu;
  for (const m of text.matchAll(tokens)) {
    const v = m[0],
      i = m.index,
      end = i + v.length;
    while (run && run.index + run[0].length <= i) run = opaque.next().value;
    if (run && i >= run.index && /[a-z]/.test(v) && !v.includes(".")) continue;
    if (
      evidence[i] ||
      v.length > 253 ||
      standard.test(v) ||
      technical.test(v) ||
      ipLike(v) ||
      !/\p{L}/u.test(v)
    )
      continue;
    const before = text.slice(Math.max(0, i - 60), i),
      after = text.slice(end, end + 36);
    if (
      /(?:<|<\/|<Data Name=["']|%|-\w+:|\/providers\/)$/.test(before) ||
      /^(?:%|["']?[ \t]{0,15}[=]|["'][ \t]{0,15}:)/.test(after)
    )
      continue;
    if (
      (after.startsWith(":") || before.endsWith(":")) &&
      /^[a-f\d]{1,4}$/i.test(v)
    )
      continue;
    if (
      /^(?:s3|harddiskvolume\d+|remote|motor|sddl|none|anonymous|ntlmv?\d*|ntfs|sysmon|security|kernel32|sha\d+|aes\d+|ipsec|temp|windows|powershell|cmd|systemroot|username|hostname)$/i.test(
        v,
      )
    )
      continue;
    const known = fieldMap.get(i);
    if (known && !["HOST", "LOG_SOURCE"].includes(known.kind)) continue;
    // A JSON string doubles every path separator. Only accept UNC at a
    // path boundary so that C:\\Windows\\System32 is still a local path.
    const unc = /(?:^|[\s"'=,(>|])\\{2,4}$/.test(before);
    const scheme = /(?:https?|hxxps?|ftp|smb)(?::|\[:\])\/\/$/i.test(before);
    const prose =
      /(?:^|\s)(?:hostname|host|server|workstation|computer|device|machine|الجهاز|الخادم)\s+$/i.test(
        before,
      );
    const context =
      unc ||
      scheme ||
      (prose &&
        !knownFieldName(v) &&
        !/\|\s*(?:stats|table|fields|sort|dedup|rename|chart|timechart|eval|where|lookup)\b[^|\r\n]*$/i.test(
          text.slice(Math.max(0, i - 256), i),
        ));
    if (isFile(v) && !dict.domains.has(canon(v))) {
      protect(i, v.slice(0, v.lastIndexOf(".")), "FILE", "Filename");
      continue;
    }
    if (v.includes(".")) {
      if (
        !context &&
        !dict.domains.has(canon(v)) &&
        (knownFieldName(v) ||
          /^(?:source|destination|process|user|host|event|file|related|agent|winlog|network|observer|client|server|rule|threat|url|cloud|http)\.(?:name|type|id|path|address|action|domain|provider|category|url|location|ip|code|hash|port|host|process|user|target|entity|timestamp|protocol|geo|dns|executable)(?:\.|$)/i.test(
            v,
          ))
      )
        continue;
      if (/@|\[@\]$/.test(before.slice(-3))) continue;
      hostOrDomain(i, v, context);
      continue;
    }
    if (v.endsWith("$")) {
      host(i, v.slice(0, -1));
      continue;
    }
    const lower = canon(v);
    if (dict.aliases.has(lower) || dict.domains.has(lower)) {
      if (dict.domains.has(lower)) domain(i, v);
      continue;
    }
    if (
      context ||
      lone === v ||
      numbered(v) ||
      dict.prefixes.some((p) => lower.startsWith(p)) ||
      (/[-_]/.test(v) &&
        (role(v) ||
          /^(?:server|srv|desktop|laptop|host|node|workstation|jumpbox)[_-]/i.test(
            v,
          )))
    ) {
      if (!/^[A-Z]\d{1,2}$/.test(v) && !/^\d{2,4}-/.test(v)) host(i, v);
    }
  }
  return hits;
}
