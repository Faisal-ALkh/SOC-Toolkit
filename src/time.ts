import { Temporal } from "@js-temporal/polyfill";
export function local(date: string, zone: string, fold: string) {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::[0-5]\d(?:\.0{1,3})?)?$/.test(date))
    throw Error("Enter the local date and time to whole seconds.");
  const p = Temporal.PlainDateTime.from(date);
  const a = p.toZonedDateTime(zone, { disambiguation: "earlier" }),
    b = p.toZonedDateTime(zone, { disambiguation: "later" });
  if (!a.toPlainDateTime().equals(p)) throw Error("Nonexistent local time");
  if (
    a.epochMilliseconds !== b.epochMilliseconds &&
    !["earlier", "later"].includes(fold)
  )
    throw Error("Choose earlier or later for repeated time");
  return (fold === "later" ? b : a).epochMilliseconds / 1000;
}
export const initial = {
  range: "Start until now",
  zone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
  start: "",
  end: "",
  first: "",
  last: "",
  moving: true,
};
export function bounds(t: typeof initial, now = Math.floor(Date.now() / 1000)) {
  if (t.range === "Unrestricted") return null;
  if (
    !/^(?:15m|(?:1|6|12|24)h|(?:3|7|30|90)d|Custom|Start until now)$/.test(
      t.range,
    )
  )
    throw Error("Unknown time range");
  const relative = /^\d/.test(t.range);
  const duration =
    parseInt(t.range) * ({ h: 3600, m: 60, d: 86400 }[t.range.slice(-1)] || 1);
  const start = relative ? now - duration : local(t.start, t.zone, t.first);
  const end = t.range === "Custom" ? local(t.end, t.zone, t.last) : now;
  if (
    start >= end ||
    start < 0 ||
    !Number.isInteger(start) ||
    !Number.isInteger(end)
  )
    throw Error("Use whole seconds from 1970 and an end after the start");
  const iso = (s: number) => Temporal.Instant.fromEpochMilliseconds(s * 1000);
  const clock = (s: number) => {
    const zoned = iso(s).toZonedDateTimeISO(t.zone);
    const wall = zoned.toPlainDateTime();
    const [year, month, day] = wall.toPlainDate().toString().split("-");
    const time = wall.toPlainTime().toString({ smallestUnit: "second" });
    const instant = (disambiguation: "earlier" | "later") =>
      wall.toZonedDateTime(t.zone, { disambiguation }).epochMilliseconds;
    return {
      text: month + "/" + day + "/" + year + ":" + time,
      offset: zoned.offset.replace(":", ""),
      repeated: instant("earlier") !== instant("later"),
    };
  };
  return {
    start,
    end,
    first: clock(start),
    last: clock(end),
    from: iso(start).toString(),
    to: iso(end).toString(),
    label: [start, end]
      .map((s) => iso(s).toZonedDateTimeISO(t.zone).toString().split("[")[0])
      .join(" → "),
    moving: t.moving && t.range !== "Custom",
    relative: relative ? t.range : "",
  };
}
