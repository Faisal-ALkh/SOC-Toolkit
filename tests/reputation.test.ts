import { test } from "node:test";
import assert from "node:assert/strict";
import { snapshotResult } from "../src/reputation";
const retrieved = "2026-05-01T00:00:00Z";
const now = Date.parse(retrieved);
const ip = "192.0.2.1";
const data = {
  version: 1,
  cins: { retrieved, ips: [ip] },
  feodo: {
    retrieved,
    entries: [
      {
        ip,
        malware: "Example",
        lastOnline: "2025-01-02",
        firstSeen: "2025-01-01",
      },
    ],
  },
};
test("CINS shows exact list membership and flags stale snapshots", () => {
  assert.match(
    snapshotResult("CINS Army", data, ip, now)["List check"],
    /^Listed/,
  );
  assert.match(
    snapshotResult("CINS Army", data, "192.0.2.11", now)["List check"],
    /^No match/,
  );
  assert.match(
    snapshotResult("CINS Army", data, ip, now + 90 * 3600000).Freshness,
    /72 hours/,
  );
});
test("Old Feodo records are historical even in a new snapshot", () => {
  const hit = snapshotResult("Feodo Tracker", data, ip, now);
  assert.match(hit["List check"], /Historical/);
  assert.equal(hit.Malware, "Example");
  assert.equal(hit["Last online"], "2025-01-02");
  assert.match(hit.Freshness, /Historical/);
  const none = snapshotResult("Feodo Tracker", data, "192.0.2.5", now);
  assert.equal(none.Malware, undefined);
  assert.match(none.Freshness, /Historical/);
});
test("Missing sources cannot create a negative reputation result", () => {
  for (const value of [null, {}, { version: 1 }, { ...data, version: 2 }]) {
    for (const source of ["CINS Army", "Feodo Tracker"] as const)
      assert.throws(() => snapshotResult(source, value, ip, now));
  }
  assert.throws(() => snapshotResult("CINS Army", data, ip, now - 2 * 3600000));
  assert.equal(
    snapshotResult(
      "Feodo Tracker",
      { version: 1, feodo: { retrieved, entries: [] } },
      ip,
      now,
    )["List check"],
    "Empty snapshot",
  );
});
