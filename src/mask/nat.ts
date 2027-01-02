import type { Hit, Nat } from "./types";

type Field = { key: string; start: number; value: string };
type Event = { start: number; text: string; fields: Field[] };

// Normalize field *names*, never raw values. Include both flat and nested
// ECS, CIM, LogRhythm origin/impacted, CEF and Firepower field conventions.
const names = new Map<string, string>();
function register(key: string, ...aliases: string[]) {
  for (const name of aliases) names.set(name, key);
}
for (const [side, prefixes] of [
  ["src", ["src", "source", "origin", "initiator", "client"]],
  ["dst", ["dst", "dest", "destination", "impacted", "responder", "server"]],
] as const) {
  for (const p of prefixes) {
    register(
      side + "Host",
      p + "host",
      p + "hostname",
      p + "name",
      p + "computer",
      p + "hname",
      p + "hostnamelabel",
    );
    for (const field of [
      "ip",
      "ipaddress",
      "address",
      "",
      "port",
      "ipv4",
      "ipv6",
    ]) {
      const k = field === "port" ? "Port" : "IP";
      register(
        side + k,
        p + field,
        "original" + p + field,
        "prenat" + p + field,
        p + "original" + field,
      );
      for (const tag of ["translated", "nat", "postnat", "xlate", "nated"]) {
        register(
          side + "New" + k,
          tag + p + field,
          p + tag + field,
          p + field + tag,
        );
      }
    }
  }
}
register("srcHost", "shost", "sourcename", "originhost", "sourcehostname");
register(
  "dstHost",
  "dhost",
  "destinationname",
  "impactedhost",
  "destinationhostname",
);
register("srcPort", "sport", "spt");
register("dstPort", "dport", "dpt");
register("srcIP", "saddr", "localip", "localaddress");
register("dstIP", "daddr", "remoteip", "remoteaddress");
register("srcNewIP", "snat", "snatip", "transsrc", "transsrcip");
register("dstNewIP", "dnat", "dnatip", "transdst", "transdstip");
register("srcNewPort", "snatport", "transsrcport");
register("dstNewPort", "dnatport", "transdstport");
register(
  "host",
  "host",
  "hostname",
  "computer",
  "computername",
  "workstationname",
);
register("hostIP", "hostip", "computerip", "workstationip");
register(
  "fw",
  "firewall",
  "firewallname",
  "device",
  "devicename",
  "observername",
  "observerhostname",
  "devhostname",
  "dvchost",
  "devicehostname",
  "logsource",
  "logsourcehost",
);
register(
  "fwIP",
  "firewallip",
  "deviceip",
  "observerip",
  "deviceaddress",
  "dvc",
);
register(
  "id",
  "connectionid",
  "connid",
  "sessionid",
  "flowid",
  "networkflowid",
  "connectionuid",
  "connectionnumber",
);
register(
  "protocol",
  "protocol",
  "proto",
  "ipprotocol",
  "networktransport",
  "transport",
  "protocolname",
);
register(
  "time",
  "time",
  "timestamp",
  "eventtime",
  "eventstart",
  "starttime",
  "date",
  "eventdate",
  "eventcreated",
);
register("translation", "nattype", "translationtype", "xlatetype");
register(
  "action",
  "action",
  "eventaction",
  "eventtype",
  "status",
  "event",
  "operation",
);
const normalize = (s: string) => s.replace(/[^a-z0-9]/gi, "").toLowerCase();

// Parse JSON locations separately so object keys and the positions in the
// unmodified input are retained. A separate array item is a separate event.
function jsonRecords(text: string, start: number): Event[] | undefined {
  if (!/^\s*[[{]/.test(text)) return;
  try {
    JSON.parse(text);
  } catch {
    return;
  }
  const out: Event[] = [];
  const stack: { prefix: string; array: boolean; record: Event }[] = [];
  let key = "";
  for (const m of text.matchAll(
    /"(?:[^"\\]|\\.)*"|[[\]{}]|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null/g,
  )) {
    const token = m[0],
      current = stack.at(-1);
    if (token === "{" || token === "[") {
      const separate = !current || current.array;
      const record = separate
        ? { start: start + m.index, text: "", fields: [] }
        : current.record;
      if (separate) out.push(record);
      const prefix = separate ? "" : (current.prefix + key).slice(0, 128);
      stack.push({ prefix, array: token === "[", record });
      key = "";
    } else if (token === "}" || token === "]") {
      stack.pop();
    } else if (
      token[0] === '"' &&
      /^\s*:/.test(
        text.slice(m.index + token.length, m.index + token.length + 32),
      )
    ) {
      key = normalize(token);
    } else if (current) {
      const name = names.get(current.prefix + key);
      if (name)
        current.record.fields.push({
          key: name,
          start: start + m.index + (token[0] === '"' ? 1 : 0),
          value: token[0] === '"' ? token.slice(1, -1) : token,
        });
      key = "";
    }
  }
  return out;
}

function lineFields(line: string, start: number): Field[] {
  const fields: Field[] = [];
  for (const m of line.matchAll(
    /(?<![\w.-])([a-z@][\w.-]{0,63})["']?\s*(?:=|:|>)\s*["']?/gi,
  )) {
    const key = names.get(normalize(m[1]));
    if (!key) continue;
    const offset = m.index + m[0].length;
    const value = /^[^\s,;|<>"'{}]+/.exec(
      line.slice(offset, offset + 256),
    )?.[0];
    if (value)
      fields.push({
        key,
        value,
        start: start + offset,
      });
  }
  return fields;
}

// For delimited logs, only infer field roles from an actual header row.
function columns(line: string, sep: string) {
  const cells: { value: string; offset: number }[] = [];
  let start = 0,
    quoted = false;
  for (let i = 0; i <= line.length; i++) {
    if (line[i] === '"') quoted = !quoted;
    if (i === line.length || (!quoted && line[i] === sep)) {
      const cell = line.slice(start, i).trim(),
        value = cell.replace(/^"|"$/g, "");
      cells.push({
        value,
        offset: start + line.slice(start, i).indexOf(value),
      });
      start = i + 1;
    }
  }
  return cells;
}

function* records(text: string): Generator<Event> {
  const json = jsonRecords(text, 0);
  if (json) {
    yield* json;
    return;
  }
  let pending: Event | undefined,
    header: (string | undefined)[] | undefined,
    separator = "";
  for (const m of text.matchAll(/[^\r\n]*(?:\r\n?|\n|$)/g)) {
    const start = m.index,
      line = m[0].replace(/[\r\n]+$/, "");
    const structured = jsonRecords(line, start);
    if (structured) {
      if (pending) {
        yield pending;
        pending = undefined;
      }
      yield* structured;
      continue;
    }
    if (header) {
      const cells = columns(line, separator);
      if (cells.length === header.length) {
        const fields: Field[] = [];
        for (const [i, key] of header.entries()) {
          if (key)
            fields.push({
              key,
              value: cells[i].value,
              start: start + cells[i].offset,
            });
        }
        yield { start, text: line, fields };
        continue;
      }
      header = undefined;
    }
    if (/[,\t]/.test(line) && !/[:=]/.test(line)) {
      separator = line.includes("\t") ? "\t" : ",";
      const labels = columns(line, separator).map((c) =>
        names.get(normalize(c.value)),
      );
      if (labels.filter(Boolean).length >= 2) {
        if (pending) {
          yield pending;
          pending = undefined;
        }
        header = labels;
        continue;
      }
    }
    const fields = lineFields(line, start);
    // Group consecutive one-field-per-line records only. Never join two
    // ordinary log lines, cross a blank line, or reuse a previous field.
    const single =
      fields.length === 1 &&
      /^\s*<?[\w.-]+\s*(?:=|:|>)/.test(line) &&
      !/\s+[\w.-]+\s*[=:]/.test(line);
    if (
      pending &&
      (!single || pending.fields.some((f) => f.key === fields[0].key))
    ) {
      yield pending;
      pending = undefined;
    }
    if (single) {
      pending ??= { start, text: "", fields: [] };
      pending.fields.push(...fields);
    } else if (line.trim()) yield { start, text: line, fields };
  }
  if (pending) yield pending;
}

const timestamp =
  /\b(?:\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?|[A-Z][a-z]{2} +\d\d? \d\d:\d\d:\d\d)\b/;
const safePort = (s?: string) =>
  s && /^\d{1,5}$/.test(s) && +s <= 65535 ? s : "";
const same = (a: Hit, b: Hit) =>
  a.identity !== undefined && a.identity === b.identity;

export function relationships(text: string, hits: Hit[]) {
  const nat: Nat[] = [],
    links: [number, number][] = [],
    warnings = new Set<string>();
  const map = new Map(hits.map((h) => [h.start, h]));
  const established = new Map<string, Nat[]>();
  const find = (at: number) =>
    at < 0
      ? undefined
      : map.get(at + (text[at] === "[" && !text.startsWith("[:]", at) ? 1 : 0));
  const addr = (at: number) => {
    const h = find(at);
    return h?.kind === "IP" ? h : undefined;
  };
  const host = (at: number) => {
    const h = find(at);
    return h?.kind === "HOST" ? h : undefined;
  };
  function inlinePort(h: Hit, cisco = false) {
    if (!cisco && text[h.end] === "/") return "";
    return safePort(
      /^\]?(?:\/|:)(\d{1,5})\b/.exec(text.slice(h.end, h.end + 10))?.[1],
    );
  }
  function link(h: Hit | undefined, addresses: Hit[]) {
    if (h)
      for (const address of addresses) links.push([h.start, address.start]);
  }
  const unclear = () =>
    warnings.add(
      "Ambiguous or incomplete NAT fields. Review the original event.",
    );
  for (const event of records(text)) {
    const { fields, text: line, start } = event;
    if (!fields.length && !/(?:ASA|FTD|PIX)-\d-\d{6}/i.test(line)) continue;
    const values = new Map<string, Field[]>();
    for (const f of fields) {
      const list = values.get(f.key) ?? [];
      list.push(f);
      values.set(f.key, list);
    }
    function field(k: string) {
      const all = values.get(k);
      return all?.length === 1 ? all[0] : undefined;
    }
    const value = (k: string) => field(k)?.value ?? "";
    const ip = (k: string) => addr(field(k)?.start ?? -1);
    const computer = (k: string) => host(field(k)?.start ?? -1);
    const machine = computer("fw"),
      fwIP = ip("fwIP"),
      fw = machine ?? fwIP;
    link(machine, fwIP ? [fwIP] : []);
    link(
      computer("host"),
      (values.get("hostIP") ?? [])
        .map((f) => addr(f.start))
        .filter((h): h is Hit => !!h),
    );
    let firewall = fw?.start;
    let protocol = /^(?:tcp|udp|sctp|icmpv?6?|ip|gre|esp|\d{1,3})$/i.test(
      value("protocol"),
    )
      ? value("protocol")
      : "";
    const id = field("id");
    let connection =
      id && /^[a-z0-9._-]{1,64}$/i.test(id.value) && !map.has(id.start)
        ? id.value
        : "";
    const time =
      timestamp.exec(value("time"))?.[0] ??
      (/^\d{10,19}$/.test(value("time"))
        ? value("time")
        : (line
            .trimStart()
            .replace(/^<\d{1,3}>\s*/, "")
            .match(new RegExp("^" + timestamp.source))?.[0] ?? ""));
    let mode = /^(?:static|dynamic|pat)$/i.test(value("translation"))
      ? value("translation")
      : "";
    let teardown = /^(?:teardown|closed?|delet(?:e|ed)|end|terminated)$/i.test(
      value("action"),
    );
    const first = nat.length;
    const endpoints: Hit[] = [],
      ports: string[] = [];
    function translate(
      original: Hit,
      translated: Hit,
      side: string,
      port: string,
      newPort: string,
    ) {
      if (same(original, translated) && (!port || !newPort || port === newPort))
        return;
      const modifier = port && newPort && port !== newPort ? "PAT" : "NAT";
      const type = [
        mode && mode.toLowerCase() !== "pat" ? mode : "",
        side,
        mode.toLowerCase() === "pat" ? "PAT" : modifier,
      ]
        .filter(Boolean)
        .join(" ");
      nat.push({
        original: original.start,
        translated: translated.start,
        port,
        newPort,
        type,
        connection,
        time,
        firewall,
        protocol,
      });
    }
    for (const side of ["src", "dst"]) {
      const original = ip(side + "IP"),
        translated = ip(side + "NewIP");
      if (original) {
        endpoints.push(original);
        ports.push(safePort(value(side + "Port")) || inlinePort(original));
        link(computer(side + "Host"), [original]);
      }
      if (!values.has(side + "NewIP") && !values.has(side + "NewPort"))
        continue;
      if (
        !original ||
        !translated ||
        (values.get(side + "Port")?.length ?? 0) > 1 ||
        (values.get(side + "NewPort")?.length ?? 0) > 1
      ) {
        unclear();
        continue;
      }
      const port = safePort(value(side + "Port")) || inlinePort(original);
      const newPort =
        safePort(value(side + "NewPort")) || inlinePort(translated);
      translate(
        original,
        translated,
        side === "src" ? "Source" : "Destination",
        port,
        newPort,
      );
    }
    // Cisco ASA/FTD: explicit real and mapped pairs. The first endpoint is
    // the remote peer, so the direction determines the side of translation.
    const cisco =
      /%?(?:ASA|FTD|PIX)-\d-(?:30201[3456]|30501[12]):\s*(Built|Teardown)\s+(?:(inbound|outbound|static|dynamic)\s+)?(TCP|UDP|ICMP|IP)\s+(connection|translation)\s*(\d*)/i.exec(
        line,
      );
    if (cisco) {
      teardown = cisco[1].toLowerCase() === "teardown";
      const direction = cisco[2]?.toLowerCase();
      protocol = cisco[3];
      connection = cisco[5] || connection;
      const before = line.slice(0, cisco.index);
      const device = /([^\s]{1,255})\s+$/.exec(before);
      if (device)
        firewall ??=
          host(start + device.index)?.start ??
          addr(start + device.index)?.start;
      const peers = [
        ...line.matchAll(
          /\b(?:for|from|to)\s+[\w.-]+:([^\s()]+)(?:\s+\(([^\s()]+)\))?/gi,
        ),
      ];
      for (const [index, peer] of peers.entries()) {
        const real = addr(start + peer.index + peer[0].indexOf(":") + 1);
        if (!real) continue;
        endpoints.push(real);
        ports.push(inlinePort(real, true));
        if (!peer[2] || !direction) continue;
        const mapped = addr(start + peer.index + peer[0].indexOf("(") + 1);
        if (!mapped) {
          unclear();
          continue;
        }
        const source = index === (direction === "inbound" ? 0 : 1);
        translate(
          real,
          mapped,
          source ? "Source" : "Destination",
          inlinePort(real, true),
          inlinePort(mapped, true),
        );
      }
      if (
        cisco[4].toLowerCase() === "translation" &&
        endpoints.length === 2 &&
        nat.length === first
      ) {
        mode = direction ?? "";
        translate(
          endpoints[0],
          endpoints[1],
          "Address",
          inlinePort(endpoints[0], true),
          inlinePort(endpoints[1], true),
        );
      }
    }
    // Never use an IP or translated port alone to correlate separate events.
    // Do not carry observations across calls, firewalls, protocols or ID reuse.
    if (
      (connection ||
        (cisco?.[4]?.toLowerCase() === "translation" &&
          firewall !== undefined &&
          ports.every(Boolean))) &&
      protocol &&
      endpoints.length
    ) {
      const signature = JSON.stringify([
        firewall === undefined
          ? null
          : (map.get(firewall)?.identity ??
            text.slice(firewall, map.get(firewall)?.end)),
        connection,
        protocol.toUpperCase(),
        endpoints.map((h, i) => [h.identity, ports[i]]),
      ]);
      if (teardown) {
        const active = established.get(signature);
        if (active) {
          for (const n of active) n.teardown = time || "Teardown observed";
          // A teardown that repeats a mapping closes the same translation.
          // Retain the original event text and avoid counting it as a new NAT.
          for (let i = nat.length - 1; i >= first; i--) {
            if (
              active.some(
                (n) =>
                  n.port === nat[i].port &&
                  n.newPort === nat[i].newPort &&
                  map.get(n.original)?.identity ===
                    map.get(nat[i].original)?.identity &&
                  map.get(n.translated)?.identity ===
                    map.get(nat[i].translated)?.identity,
              )
            )
              nat.splice(i, 1);
          }
        }
        established.delete(signature);
      } else if (nat.length > first)
        established.set(signature, nat.slice(first));
    }
  }
  return { nat, links, warnings: [...warnings] };
}
