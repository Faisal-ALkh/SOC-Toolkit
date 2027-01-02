import { test } from "node:test";
import assert from "node:assert/strict";
import { mask } from "../src/mask/engine";
import { emptyMemory, fresh, type Data } from "../src/mask/types";
import { revise, rebase } from "../src/mask/mapping";
import { history } from "../src/mask/session";
import { forAI, restore } from "../src/mask/context";
const withText = (text: string): Data => ({ ...fresh(), text });

test("A stable identity survives edits, new pastes and corrections without renumbering peers", () => {
  const d = withText("host=HQ-DC01 src=10.0.0.1 user=Alice");
  const m = emptyMemory();
  const a = mask(d, m);
  const [host, ip, user] = a.rows;
  assert.equal(host.suggestion, "DC");
  assert.doesNotMatch(a.context, /Domain Controller/);
  d.changes = revise(d.changes, [host.id], { role: "DC" });
  d.changes = revise(d.changes, [ip.id], {
    ip: { owner: "CLIENT_001", side: "INTERNAL", net: "NET10" },
  });
  d.changes = revise(d.changes, [user.id], { label: "OPERATOR" });
  const b = mask(d, m);
  assert.equal(
    b.text,
    "host=DC_001 src=CLIENT_001_INTERNAL_PRIVATE_IPV4_NET10_IP001 user=OPERATOR",
  );
  assert.match(b.context, /Domain Controller/);
  assert.match(
    b.context,
    /NET10 = CLIENT_001_INTERNAL_PRIVATE_IPV4_NET10_IP001/,
  );
  assert.equal(
    mask({ ...d, text: "user=Bob user=Alice" }, m).text,
    "user=USER_002 user=OPERATOR",
  );
  const c = mask({ ...d, text: "" }, m);
  assert.equal(
    restore("OPERATOR connected to DC_001.", c.reverse).output,
    "Alice connected to HQ-DC01.",
  );
  assert.equal(
    restore("OPERATOR", mask(withText("")).reverse).output,
    "OPERATOR",
  );
});

test("Keep one, keep all, reapply and undo do not affect other entities", () => {
  const d = withText("user=alice user=alice user=bob");
  const m = emptyMemory();
  const a = mask(d, m);
  const row = a.rows[0];
  const partial = {
    ...d,
    changes: { ...d.changes, once: new Map([[5, true]]) },
  };
  assert.equal(mask(partial, m).text, "user=alice user=USER_001 user=USER_002");
  const retained = {
    ...d,
    changes: revise(d.changes, [row.id], { keep: true }),
  };
  const h = history({ past: [], current: d, future: [] }, retained);
  assert.equal(mask(h.current, m).text, "user=alice user=alice user=USER_002");
  const undo = history(h, "undo");
  assert.equal(mask(undo.current, m).text, a.text);
  assert.equal(mask(history(undo, "redo").current, m).rows[0].kept, 2);
  assert.equal(rebase(partial.changes, d.text, "user=other").once.size, 0);
});

test("Merging is explicit and reversible, restores only exact known names and prompts on ambiguity", () => {
  const d = withText("EAST.local WEST.local");
  const m = emptyMemory();
  const a = mask(d, m);
  const [first, second] = a.rows;
  d.changes = revise(d.changes, [second.id], { merge: first.id });
  const merged = mask(d, m);
  assert.equal(merged.text, "DOMAIN_001 DOMAIN_001");
  assert.deepEqual(
    restore("DOMAIN_001", merged.reverse).ambiguous.get("DOMAIN_001"),
    ["EAST.local", "WEST.local"],
  );
  const restored = restore(
    "DOMAIN_001 DOMAIN_001X DOMAIN_003 [REDACTED_TOKEN]",
    merged.reverse,
    new Map([["DOMAIN_001", "WEST.local"]]),
  );
  assert.equal(
    restored.output,
    "WEST.local DOMAIN_001X DOMAIN_003 [REDACTED_TOKEN]",
  );
  assert.deepEqual(restored.unknown, ["DOMAIN_003"]);
  d.changes = revise(d.changes, [second.id], { merge: undefined });
  assert.equal(mask(d, m).text, a.text);
  d.changes = revise(d.changes, [second.id], { label: "DOMAIN_001" });
  const duplicate = mask(d, m);
  assert.ok(duplicate.blocked.length);
  assert.equal(duplicate.reverse.has("DOMAIN_001"), false);
});

test("Manual masks survive added text and are available to restore responses after clearing", () => {
  const d = withText("project Alpha");
  const m = emptyMemory();
  d.changes.manual = [
    { start: 8, end: 13, manual: "RESOURCE", kind: "CUSTOM", priority: 99 },
  ];
  assert.equal(mask(d, m).text, "project RESOURCE");
  const changes = rebase(d.changes, d.text, d.text + " in use");
  assert.equal(
    mask({ ...d, changes, text: d.text + " in use" }, m).text,
    "project RESOURCE in use",
  );
  assert.equal(
    restore("RESOURCE.", mask(withText(""), m).reverse).output,
    "Alpha.",
  );
  const aliases = withText("XYZ-Windows Servers");
  aliases.config = { ...aliases.config, aliases: ["XYZ"] };
  const r = mask(aliases);
  assert.equal(restore(r.text, r.reverse).output, aliases.text);
});
test("Existing identifiers and generated labels never cascade", () => {
  const a = mask(withText("user=alice USER_001"));
  assert.equal(a.text, "user=USER_002 USER_001");
  assert.equal(restore(a.text, a.reverse).output, "user=alice USER_001");
  const d = withText("Alpha Beta");
  d.config = { ...d.config, rules: ["Alpha => ORIGINAL", "Beta => ORIGINAL"] };
  assert.ok(mask(d).blocked.length);
});

test("Private field data cannot supply translation times, ports or account context", () => {
  const d = withText(
    'src=10.0.0.1 translatedsourceip=192.0.2.1 password=2026-04-30T12:34:56Z\nsrc=10.0.0.2 translatedsourceip=192.0.2.1 password="SourcePort=4444 TranslatedSourcePort=5555"',
  );
  const r = mask(d);
  assert.equal(r.nat.length, 2);
  assert.equal(r.nat[0].time, "");
  assert.equal(r.nat[1].port, "");
  assert.doesNotMatch(
    forAI(r.text, r.context),
    /4444|5555|2026-04-30|10\.0\.0\.|192\.0\.2/,
  );
  assert.match(r.context, /share the observed/);
  assert.deepEqual(r.blocked, []);
  const t = mask(
    withText(
      "Description=2023-01-02T03:04:05Z Timestamp=2026-04-30T12:34:56Z src=10.0.0.1 translatedsourceip=192.0.2.1",
    ),
  );
  assert.equal(t.nat[0].time, "2026-04-30T12:34:56Z");
});

test("Context is short, conditional and excludes private labels and unconfirmed memberships", () => {
  const single = mask(withText("HQ-DC01"));
  assert.equal(forAI(single.text, single.context), single.text);
  const d = withText("10.10.0.5 10.10.0.7 10.10.0.128 10.10.0.220");
  d.config = { ...d.config, subnets: ["10.10.0.0/25 = NET01"] };
  const r = mask(d);
  assert.match(r.context, /NET01 .*IP001, .*IP002/);
  assert.doesNotMatch(r.context, /IP003|IP004|NETUNKNOWN|10\.10\.0\./);
  const corrected = mask(
    { ...d, config: { ...d.config, subnets: ["10.10.0.0/25 = BRANCH"] } },
    r.memory,
  );
  assert.match(corrected.context, /BRANCH .*IP001, .*IP002/);
  const unsafe = mask({
    ...d,
    config: {
      ...d.config,
      subnets: ["10.10.0.0/25 = ABC_NET"],
      aliases: ["ABC"],
    },
  });
  assert.ok(unsafe.blocked.length);
  assert.equal(unsafe.context, "");
  assert.equal(forAI(r.text, ""), r.text);
});

test("Blank records and repeated evidence remain in source order with millisecond precision", () => {
  const line =
    "2026-04-30T12:34:56.001+03:00 EventID=4688 FileSize=12654 Image=powershell.exe user=alice pid=7854";
  const d = withText([line, "", line, line].join("\n"));
  const r = mask(d);
  assert.equal(r.text, d.text.replaceAll("alice", "USER_001"));
  assert.equal(r.spans.length, 3);
  assert.deepEqual(r.blocked, []);
  assert.equal(restore(r.text, r.reverse).output, d.text);
});
test("Large repeated inputs preserve every event", () => {
  const events = Array.from(
    { length: 3000 },
    (_, i) => "EventID=4624 user=agent" + i + " src=10.0.0.1",
  );
  const r = mask(withText(events.join("\n")));
  assert.equal(r.text.split("\n").length, 3000);
  assert.equal(r.rows.length, 3001);
  assert.equal(r.spans.length, 6000);
  assert.deepEqual(r.blocked, []);
});
test("Custom rules restore after a new paste and a corrected collision clears the copy block", () => {
  const input = withText("Alpha Bravo");
  const memory = emptyMemory();
  input.config = {
    ...input.config,
    rules: ["Alpha => REVIEW", "Bravo => REVIEW"],
  };
  assert.ok(mask(input, memory).blocked.length);
  input.config = {
    ...input.config,
    rules: ["Alpha => REVIEW", "Bravo => OTHER"],
  };
  assert.equal(mask(input, memory).text, "REVIEW OTHER");
  const cleared = mask({ ...input, text: "" }, memory);
  assert.deepEqual(cleared.blocked, []);
  assert.equal(
    restore("REVIEW and OTHER", cleared.reverse).output,
    "Alpha and Bravo",
  );
});
