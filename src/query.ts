import { fields, type Config } from "./config";
import type { Row } from "./ioc";
import type { bounds } from "./time";

export function split<T>(rows: T[], count: number) {
  if (!Number.isInteger(count) || count < 1 || count > 10)
    throw Error("Choose between 1 and 10 searches.");
  const n = rows.length,
    k = Math.min(count, n);
  let offset = 0;
  return Array.from({ length: k }, (_, i) => {
    const size = Math.floor(n / k) + Number(i < n % k);
    offset += size;
    return rows.slice(offset - size, offset);
  });
}

export function table(c: Config) {
  if (!c.table) return "";
  const cols = [...new Set(c.columns)];
  if (!cols.length) throw Error("Choose at least one table column.");
  if (cols.some((name) => !Object.values(fields).includes(name)))
    throw Error("Unknown table column.");
  return "| table " + cols.join(" ");
}

export function render(
  platform: "Splunk" | "Elastic",
  rows: Row[],
  c: Config,
  t: ReturnType<typeof bounds>,
) {
  if (!rows.length) throw Error("Select indicators.");
  const spl = platform === "Splunk";
  const clauses = rows.map(({ type, value }) => {
    if (
      !value ||
      type === "Invalid" ||
      /[\p{Cc}*]/u.test(value) ||
      (spl && /[\x60$]/.test(value))
    )
      throw Error(
        "Unsupported search literal. Deselect this indicator in Review indicators or edit the input: " +
          value.slice(0, 120),
      );
    if (!spl && type === "Domain") {
      if (!/^[a-z0-9.-]+$/i.test(value)) throw Error("Invalid domain.");
      return "*" + value + "*";
    }
    return '"' + value.replace(/["\\]/g, "\\$&") + '"';
  });
  const group = "(" + clauses.join(" OR ") + ")";
  let prefix = spl ? "index=* " : "";
  if (t) {
    const relative = t.moving && t.relative;
    if (spl)
      prefix +=
        "earliest=" +
        (relative ? "-" + relative : t.start) +
        " latest=" +
        (t.moving ? "now" : t.end) +
        "\n";
    else
      prefix =
        '@timestamp >= "' +
        (relative ? "now-" + relative : t.from) +
        '" AND @timestamp < "' +
        (t.moving ? "now" : t.to) +
        '"\nAND ';
  }
  return prefix + group + (spl && c.table ? "\n" + table(c) : "");
}
