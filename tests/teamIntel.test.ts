import test from "node:test";
import assert from "node:assert/strict";
import { teamIndex, teamSummary } from "../src/teamIntel";
import { certificateRecords } from "../src/providers";
import { classify } from "../src/ioc";
import { verdict } from "../src/verdict";
import { analyzeHeaders } from "../src/headers";

const email = "team.member+ops@example.org";
test("Exact sender records preserve local parts and distinguish reports from threat flags", () => {
  const data = teamIndex(
    "SenderFromAddress,Timestamp,ThreatTypes,DeliveryAction\n" +
      email +
      ',2024-01-01,"[""Phish""]",Blocked\n' +
      email +
      ",2024-01-15,Not malicious,Delivered\n" +
      email +
      ",2024-02-01,Not phishing,Delivered",
  );
  assert.equal(data.size, 1);
  assert.equal(data.get(email)?.flagged, 1);
  assert.match(
    teamSummary(data, email),
    /3 matching records.*1 flagged.*2024-01-01 to 2024-02-01.*Blocked/,
  );
  assert.equal(data.has("team.member@example.org"), false);
  assert.throws(() => teamIndex("subject\nA day"));
  const t = teamIndex(
    "sender,verdict,campaign\n" + email + ",phishing,Test run",
  );
  assert.equal(t.get(email)?.flagged, 1);
  assert.deepEqual(t.get(email)?.campaigns, ["Test run"]);
});
test("MISP ignores deleted attributes, recipients and unrelated text", () => {
  const a = { type: "email-src", value: email, to_ids: true };
  const map = teamIndex(
    JSON.stringify({
      response: [
        {
          Event: {
            Attribute: [
              { ...a, deleted: 1 },
              { ...a, type: "email-dst" },
            ],
            Object: [{ Attribute: [a] }],
            Tag: [{ name: 'misp-galaxy:campaign="Mail Wave"' }],
          },
        },
      ],
    }),
  );
  assert.equal(map.get(email)?.count, 1);
  assert.deepEqual(map.get(email)?.campaigns, ["Mail Wave"]);
});
test("Certificate records must cover the exact domain and have valid issuer and dates", () => {
  const cert = {
    id: "123",
    issuer: { friendly_name: "Test CA" },
    dns_names: ["example.org"],
    not_before: "2025-01-01",
    not_after: "2029-03-01",
  };
  assert.match(
    certificateRecords("example.org", [cert])["Validity periods"],
    /2025-01-01 to 2029-03-01 · Test CA/,
  );
  assert.throws(() =>
    certificateRecords("example.org", [
      { ...cert, dns_names: ["sub.example.org"] },
    ]),
  );
  assert.throws(() =>
    certificateRecords("example.org", [{ ...cert, not_after: "invalid" }]),
  );
  assert.match(certificateRecords("example.org", []).Lookup, /No unexpired/);
});
test("Older reports alone cannot confirm malicious intent and fresh corroboration leads the reason", () => {
  const sender = classify(email);
  const report = "Exact match in community reports";
  const hit = {
    name: "TweetFeed · domain",
    status: report,
    data: { "List check": report, "Last reported": "2000-03-02" },
  };
  const vt = {
    name: "VirusTotal · live",
    status: "Retrieved",
    data: { "Malicious engines": "5 / 91" },
  };
  assert.equal(verdict(sender, [hit]).label, "Unknown");
  assert.equal(verdict(sender, [hit, vt]).label, "Suspicious");
  hit.data["Last reported"] = new Date().toISOString().slice(0, 10);
  const result = verdict(
    sender,
    [hit, vt],
    analyzeHeaders("Authentication-Results: mx.example.org; dmarc=fail", email),
    teamIndex("email,verdict\n" + email + ",phish").get(email),
  );
  assert.equal(result.label, "Malicious");
  assert.match(result.reason, /VirusTotal.*TweetFeed/);
});
