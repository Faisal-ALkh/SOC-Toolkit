import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { classify } from "../src/ioc";
import { defaults } from "../src/config";
import {
  localMailbox,
  mailboxAddress,
  parseMailboxSnapshot,
} from "../src/mailbox";
import { lookup, plan, summary } from "../src/providers";
import { verdict } from "../src/verdict";

const address = "Example.Alias+test@example.org";
const row = classify("Example.Alias+test[@]EXAMPLE[.]org");
const digest = (alg: string, s: string) =>
  createHash(alg).update(s).digest("hex");
const hash = digest("md5", address);
function snapshot(now = Date.now()) {
  const sha256 = Array.from({ length: 100 }, (_, i) =>
    digest("sha256", i ? i + "@example.org" : address),
  ).sort();
  return JSON.stringify({
    source: "sefinek/Blacklisted-Emails",
    version: 1,
    synced: new Date(now).toISOString(),
    count: 100,
    sha256,
  });
}
test("Local index compares exact addresses without sending any mailbox identifier", async (t) => {
  assert.equal(mailboxAddress(row.value), address);
  assert.equal(mailboxAddress("alpha@intranet.local"), undefined);
  let body = snapshot();
  t.mock.method(globalThis, "fetch", async (url: string, init: RequestInit) => {
    assert.equal(url, "/SOC-Toolkit/network/mailbox.json");
    assert.equal(init.mode, "same-origin");
    assert.equal(init.body, undefined);
    return new Response(body);
  });
  const read = (s: string) => localMailbox(s, new AbortController().signal);
  const hit = await read(address);
  assert.equal(hit.Lookup, "Listed");
  for (const value of [
    address.toLowerCase(),
    address.replace(".", ""),
    address.replace("+test", ""),
  ])
    assert.equal((await read(value)).Lookup, "No match in this snapshot");
  const cards = [{ name: "Sefinek", status: "Listed", data: hit }];
  assert.equal(verdict(row, cards).label, "Suspicious");
  body = snapshot(Date.now() - 80 * 3600000);
  cards[0].data = await read(address);
  assert.match(cards[0].data.Freshness, /Historical/);
  assert.equal(verdict(row, cards).label, "Unknown");
  body = "{}";
  await assert.rejects(read(address), /Unavailable/);
  assert.throws(() => parseMailboxSnapshot(snapshot(Date.now() + 7200000)));
  const old = JSON.parse(snapshot());
  old.sha256[0] = old.sha256[1];
  assert.throws(() => parseMailboxSnapshot(JSON.stringify(old)));
});
test("Forum lookup uses one exact digest and never echoes the digest or mailbox", async (t) => {
  const job = plan(row, defaults).find((x) => x.name === "Stop Forum Spam")!;
  let response = Response.json({
    reported: true,
    count: 4,
    lastSeen: "2024-02-20",
    debug: address,
  });
  t.mock.method(globalThis, "fetch", async (url: string, init: RequestInit) => {
    assert.equal(
      url,
      "https://soc-toolkit-backend.faisal-alkherayef.workers.dev/v1/forum-spam",
    );
    assert.equal(init.method, "POST");
    assert.equal(init.body, hash);
    return response;
  });
  const get = () => lookup(job, new AbortController());
  const result = await get();
  assert.equal(result.data?.Reports, "4");
  assert.equal(result.data?.["Last seen"], "2024-02-20");
  assert.equal(verdict(row, [result]).label, "Suspicious");
  for (const message of [JSON.stringify(result), summary(row, [result])]) {
    assert.ok(!message.includes(hash) && !message.includes("Example.Alias"));
  }
  response = Response.json({ reported: false, count: 0 });
  assert.equal((await get()).status, "No reports");
  for (const data of [
    {},
    { reported: false, count: 2 },
    { reported: "true", count: 1 },
    { reported: true, count: -1 },
    { reported: true, count: 0 },
  ]) {
    response = Response.json(data);
    assert.equal((await get()).status, "Unavailable");
  }
  for (const status of [404, 502, 429]) {
    response = new Response("", { status });
    assert.equal(
      (await get()).status,
      status === 429 ? "Quota exceeded" : "Unavailable",
    );
  }
});
test("Each mailbox provider can be disabled and never runs on domains, internal or other inputs", () => {
  for (const s of [
    "user@private.example.org",
    "user@host.local",
    "invalid@",
    "example.org",
    "8.8.8.8",
    "https://example.org/",
  ]) {
    assert.equal(
      plan(classify(s), defaults).some((p) =>
        ["Sefinek", "Stop Forum Spam"].includes(p.name),
      ),
      false,
    );
  }
  for (const forumSpam of [true, false])
    for (const mailboxList of [true, false]) {
      const names = plan(row, { ...defaults, forumSpam, mailboxList }).map(
        (x) => x.name,
      );
      assert.equal(names.includes("Sefinek"), mailboxList);
      assert.equal(names.includes("Stop Forum Spam"), forumSpam);
    }
});
