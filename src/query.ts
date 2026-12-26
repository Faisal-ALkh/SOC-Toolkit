import type { Config } from "./config";
import type { Row } from "./ioc";
import type { bounds } from "./time";
export const options = {
  mode: "Fields",
  direction: "Both",
  sub: false,
  leading: false,
  max: "",
};
export function split<T>(rows: T[], count: number, max = "") {
  const n = rows.length;
  if (!n) return [];
  if (
    !Number.isInteger(count) ||
    count < 1 ||
    count > 10 ||
    (max && (!Number.isInteger(+max) || +max < 1))
  )
    throw Error("Use 1–10 batches and a positive integer maximum");
  const k = Math.min(n, Math.max(count, max ? Math.ceil(n / +max) : 1));
  if (k > 10)
    throw Error(
      "More than ten batches required. Minimum compatible maximum is " +
        Math.ceil(n / 10),
    );
  let offset = 0;
  return Array.from({ length: k }, (_, i) => {
    const size = Math.floor(n / k) + Number(i < n % k);
    offset += size;
    return rows.slice(offset - size, offset);
  });
}
export function field(f: string, k = false) {
  if (
    !(k ? /^@?[a-z_][\w]*(?:\.[\w]+)*$/i : /^[a-z_]\w*(?:\.\w+)*$/i).test(f) ||
    /^(AND|OR|NOT|earliest|latest|index)$/i.test(f)
  )
    throw Error("Invalid field " + f);
  return f;
}
export function table(c: Config) {
  if (!c.table) return "";
  const cols = c.presets[c.preset].trim().split(/\s+/).filter(Boolean);
  if (!cols.length) return "";
  cols.forEach((f) => {
    if (f !== "index") field(f);
  });
  return (
    (c.sort === "None"
      ? ""
      : " | sort 0 " + (c.sort === "Newest" ? "-" : "+") + "_time") +
    " | table " +
    cols.join(" ")
  );
}

type Window = ReturnType<typeof bounds>;
type Match = { name?: string; value: string; wildcard?: boolean };
function matches(
  platform: "Elastic" | "Splunk",
  rows: Row[],
  c: Config,
  o: typeof options,
) {
  if (!rows.length) throw Error("Select indicators");
  const map = c[platform],
    parts: Match[] = [];
  let length = 0;
  const parse = (key: string) =>
    (map[key] || "").split(/[,\s]+/).filter(Boolean);
  for (const { type, value } of rows) {
    if (type === "Invalid" || /[\p{Cc}*]/u.test(value))
      throw Error("Correct unsupported literal in " + value.slice(0, 120));
    const ip = type.startsWith("IP"),
      directional = ip && o.direction !== "Both",
      sub = type === "Domain" && o.sub;
    if (o.mode !== "General" || directional || sub) {
      const keys = ip
        ? directional
          ? [o.direction]
          : ["Source", "Destination", "Related"]
        : [type];
      if (keys.some((x) => x !== "Related" && !parse(x).length))
        throw Error(
          platform +
            " needs " +
            keys.join("/") +
            " fields. Use General with both directions and subdomains off to fall back.",
        );
      const names = new Set(keys.flatMap(parse));
      if (names.size > 64) throw Error("Use at most 64 field alternatives");
      for (const name of names) {
        if (name.length > 256) throw Error("Field name too long");
        field(name, platform === "Elastic");
        parts.push({ name, value });
        if (sub) parts.push({ name, value, wildcard: true });
        length += (name.length + value.length + 10) * (sub ? 2 : 1);
      }
    }
    if (o.mode !== "Fields" && !directional && !sub) {
      parts.push({ value });
      length += value.length + 8;
    }
    if (length > 8000000 || parts.length > 200000)
      throw Error("Query too large. Split into smaller batches.");
  }
  return parts;
}
function quote(v: string) {
  return '"' + v.replace(/["\\]/g, "\\$&") + '"';
}
function splunk(parts: Match[], c: Config, t: Window, sep: string) {
  if (!/^(?:\*|[a-z0-9_][a-z0-9_-]{0,127})$/.test(c.index))
    throw Error("Invalid Splunk index");
  let prefix = "index=" + c.index;
  if (t)
    prefix +=
      " earliest=" +
      (t.moving && t.duration ? "-" + t.duration + "s" : t.start) +
      " latest=" +
      (t.moving ? "now" : t.end);
  const clauses = parts.map(({ name, value, wildcard }) => {
    if (/[\x60$]/.test(value))
      throw Error("Correct unsupported SPL literal in " + value.slice(0, 120));
    return (name ? name + "=" : "") + quote((wildcard ? "*." : "") + value);
  });
  return (
    prefix +
    sep +
    "(" +
    clauses.join(" OR ") +
    ")" +
    table(c).replaceAll(" |", sep + "|")
  );
}
function elastic(
  parts: Match[],
  c: Config,
  t: Window,
  sep: string,
  leading: boolean,
) {
  let prefix = "";
  if (t) {
    const f = field(c.stamp, true);
    prefix =
      f +
      ' >= "' +
      (t.moving && t.duration ? "now-" + t.duration + "s" : t.from) +
      '" AND ' +
      f +
      ' < "' +
      (t.moving ? "now" : t.to) +
      '"' +
      sep +
      "AND ";
  }
  const clauses = parts.map(({ name, value, wildcard }) => {
    if (wildcard && !leading)
      throw Error("Enable Kibana leading wildcards for subdomains");
    return (name ? name + ": " : "") + (wildcard ? "*." + value : quote(value));
  });
  return prefix + "(" + clauses.join(" OR ") + ")";
}
export function render(
  platform: "Elastic" | "Splunk",
  rows: Row[],
  c: Config,
  o: typeof options,
  t: Window,
) {
  const parts = matches(platform, rows, c, o),
    sep = c.layout === "Compact" ? " " : "\n";
  return platform === "Elastic"
    ? elastic(parts, c, t, sep, o.leading)
    : splunk(parts, c, t, sep);
}
