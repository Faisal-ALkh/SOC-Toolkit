import { fields, type Config } from "./config";
import type { Row } from "./ioc";
import type { bounds } from "./time";

type SweepConfig = Config & {
  index?: string;
  indexes?: string[];
  fieldNames?: Record<string, string>;
};

export function splunkIndex(input = "index=*") {
  const name = input.trim().replace(/^index\s*=\s*/i, "");
  // Accept a single name or wildcard pattern, including built-ins like _internal.
  if (!/^[a-z0-9_*][a-z0-9_*-]*$/.test(name))
    throw Error(
      "Enter one Splunk index or pattern, such as index=main or web_*.",
    );
  return "index=" + name;
}

export function splunkIndexes(inputs: string[]) {
  if (!inputs.length) throw Error("Enter a Splunk index or pattern.");
  const scopes = [...new Set(inputs.map(splunkIndex))];
  return scopes.length === 1 ? scopes[0] : "(" + scopes.join(" OR ") + ")";
}

// Input values are identifiers, never commands, macros or expressions.
// Quote display fields containing spaces as a single table column.
export function fieldName(raw: string) {
  const name = raw.trim();
  if (
    !/^[\p{L}\p{N}_][\p{L}\p{M}\p{N}_.: -]*$/u.test(name) ||
    /[\p{Cc}\p{Cf}]/u.test(raw)
  )
    throw Error(
      "Enter a field name using letters, numbers, spaces, underscores, dots, colons or hyphens.",
    );
  return name.includes(" ") ? '"' + name + '"' : name;
}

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

export function table(c: SweepConfig) {
  if (!c.table) return "";
  const cols = [...new Set(c.columns)];
  if (!cols.length) throw Error("Choose at least one table column.");
  if (cols.some((name) => !Object.values(fields).includes(name)))
    throw Error("Unknown table column.");
  const names = cols.map((name) => fieldName(c.fieldNames?.[name] ?? name));
  if (new Set(names).size !== names.length)
    throw Error(
      "Choose a different field name for each selected Splunk column.",
    );
  return "| table " + names.join(" ");
}

export function render(
  platform: "Splunk" | "Elastic",
  rows: Row[],
  c: SweepConfig,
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
  let strictEnd = "";
  let prefix = spl
    ? splunkIndexes(c.indexes ?? [c.index ?? "index=*"]) + " "
    : "";
  if (t) {
    const relative = t.moving && t.relative;
    if (spl) {
      if (relative) prefix += "earliest=-" + relative + " latest=now\n";
      else if (t.first.repeated || (!t.moving && t.last.repeated)) {
        // Splunk endtime is inclusive. Keep the same exclusive end as latest.
        if (!t.moving)
          strictEnd =
            '\n| where _time < strptime("' +
            t.last.text +
            " " +
            t.last.offset +
            '", "%m/%d/%Y:%H:%M:%S %z")';
        // Distinguish the two occurrences of the same clock time when DST ends.
        prefix +=
          'timeformat="%m/%d/%Y:%H:%M:%S %z" starttime="' +
          t.first.text +
          " " +
          t.first.offset +
          '"' +
          (t.moving
            ? " latest=now"
            : ' endtime="' + t.last.text + " " + t.last.offset + '"') +
          "\n";
      } else {
        prefix +=
          "earliest=" +
          t.first.text +
          " latest=" +
          (t.moving ? "now" : t.last.text) +
          "\n";
      }
    } else
      prefix =
        '@timestamp >= "' +
        (relative ? "now-" + relative : t.from) +
        '" AND @timestamp < "' +
        (t.moving ? "now" : t.to) +
        '"\nAND ';
  }
  return prefix + group + strictEnd + (spl && c.table ? "\n" + table(c) : "");
}
