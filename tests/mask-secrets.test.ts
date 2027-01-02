import { test } from "node:test";
import assert from "node:assert/strict";
import { mask } from "../src/mask/engine";
import { fresh } from "../src/mask/types";
import { secrets } from "../src/mask/secrets";

const sample = "SyntheTicTestOnly";
const b64 = Buffer.from("john.smith:" + sample).toString("base64");
function check(text: string) {
  const data = fresh();
  data.text = text;
  const r = mask(data);
  const visible = JSON.stringify([
    r.text,
    r.decoded,
    r.context,
    r.rows,
    [...r.reverse],
    [...r.memory.ids],
    r.warnings,
    r.blocked,
  ]);
  assert.doesNotMatch(visible, new RegExp(sample + "|" + b64));
  assert.deepEqual(secrets(r.text), []);
  assert.deepEqual(r.blocked, []);
  return r;
}

test("Numbered credentials stay out of copies and reversible mappings", () => {
  for (const name of [
    "API_KEY2",
    "SERVICE_API_KEY3",
    "SERVICE_API_KEY4",
    "service.api_key_12",
  ]) {
    const masked = "[REDACTED_API_KEY]";
    assert.equal(check(name + "=" + sample).text, name + "=" + masked);
    assert.equal(
      JSON.parse(check(JSON.stringify({ [name]: sample })).text)[name],
      masked,
    );
  }
  for (const name of [
    "API Key",
    "Secret Key",
    "Access Key 2",
    "Connection string",
    "NTLMv2",
  ]) {
    check(name + ": " + sample);
  }
  assert.equal(check("EventID2=4624").text, "EventID2=4624");
});

test("Credentials override confirmation, literal rules and per-occurrence keeps", () => {
  const d = fresh();
  d.text = "password=" + sample;
  d.config = {
    ...d.config,
    protectedTerms: [sample],
    rules: [sample + " => MY_LABEL"],
  };
  d.changes.once.set(9, true);
  const r = mask(d);
  assert.equal(r.text, "password=[REDACTED_PASSWORD]");
  assert.equal(r.reverse.size, 0);
  assert.ok(r.rows[0].secret);
  assert.deepEqual(r.rows[0].originals, []);
});
test("Short verification codes in account and password URLs are removed", () => {
  for (const path of [
    "confirmEmail",
    "forgot-password",
    "verifyAccount",
    "email-verification",
  ]) {
    const result = check("https://example.org/" + path + "/6543");
    assert.match(result.text, /\/\[REDACTED_TOKEN\]$/);
  }
});
test("Quoted commands, net use and SecureString mask only their sensitive arguments", () => {
  assert.match(
    check('net user test "' + sample + ' with spaces" /add').text,
    /^net user .* "\[REDACTED_PASSWORD\]" \/add$/,
  );
  assert.equal(
    check(
      'ConvertTo-SecureString "' + sample + ' with spaces" -AsPlainText -Force',
    ).text,
    'ConvertTo-SecureString "[REDACTED_PASSWORD]" -AsPlainText -Force',
  );
  assert.match(
    check("net use \\\\FILE01\\ADMIN$ " + sample + " /user:user").text,
    /\\ADMIN\$ \[REDACTED_PASSWORD\] \/user:/,
  );
  assert.match(
    check("curl -u demo:" + sample + " --token " + sample + " | jq").text,
    /curl -u \[REDACTED_CONNECTION_SECRET\] --token \[REDACTED_TOKEN\] \| jq/,
  );
  assert.match(
    check('curl -H "Authorization: Bearer ' + sample + '" --silent').text,
    /Bearer \[REDACTED_TOKEN\]" --silent$/,
  );
  assert.match(
    check('cmd --password "' + sample + ' \\"end\\"" --verbose').text,
    /--password "\[REDACTED_PASSWORD\]" --verbose/,
  );
  assert.equal(check("ssh -p 22").text, "ssh -p 22");
});

test("Encoded API keys, Basic auth, and cookies never enter decoded previews or reversible mappings", () => {
  for (const s of [
    "Authorization: Basic " + b64,
    'Cookie: session="' + b64 + '"; id=' + sample,
    'Authorization: Digest username="A", nonce="' + sample + '"',
    "base64: " + b64,
    JSON.stringify({ api_key: b64 }),
    JSON.stringify({ headers: { authorization: "Basic " + b64 } }),
    JSON.stringify({ cmd: 'curl -H "Authorization: Basic ' + b64 + '" -I' }),
  ]) {
    assert.deepEqual(check(s).decoded, []);
  }
});

test("Structured credentials support arrays, multiline fields, escaped keys and nested strings", () => {
  const inner = JSON.stringify({ api_key: sample, message: "plain text" });
  const r = check(
    JSON.stringify(
      [
        {
          password: [sample, 123456],
          payload: inner,
          credentials: { pin: sample },
        },
      ],
      null,
      2,
    ),
  );
  const parsed = JSON.parse(r.text);
  assert.deepEqual(parsed[0].password, [
    "[REDACTED_PASSWORD]",
    "[REDACTED_PASSWORD]",
  ]);
  assert.equal(JSON.parse(parsed[0].payload).api_key, "[REDACTED_API_KEY]");
  assert.equal(
    JSON.parse(check('{"pass\\u0077ord":\n"' + sample + '"}').text).password,
    "[REDACTED_PASSWORD]",
  );
  check("prefix " + JSON.stringify({ token: [sample, sample] }));
});
test("Sensitive CSV and XML fields preserve quotes, tags and escaped syntax", () => {
  assert.match(
    check('Password,EventID\n"' + sample + ',x",4624\n"' + sample + '",4625')
      .text,
    /^Password,EventID\n"\[REDACTED_PASSWORD\]",4624\n"\[REDACTED_PASSWORD\]",4625$/,
  );
  assert.equal(
    check("<Password><![CDATA[" + sample + "]]></Password>").text,
    "<Password><![CDATA[[REDACTED_PASSWORD]]]></Password>",
  );
  check('<add key="apiKey" value="' + sample + '"/>');
  check('<Data Name="Password">' + sample + "</Data>");
});
test("URL credentials and encoded keys are removed but other URL structure remains", () => {
  const s =
    "https://alice:" +
    sample +
    "@host.example/reset/" +
    sample +
    "?access%5ftoken=" +
    sample +
    "&limit=12#ok";
  const r = check(s);
  assert.match(
    r.text,
    /^https:\/\/\[REDACTED_CONNECTION_SECRET\]@.+\/reset\/\[REDACTED_TOKEN\]\?access%5ftoken=\[REDACTED_TOKEN\]&limit=12#ok$/,
  );
  check("password=[REDACTED_TOKEN]" + sample);
  assert.equal(
    check("Server=localhost;Pwd=" + sample + ";Port=443").text,
    "Server=localhost;Pwd=[REDACTED_PASSWORD];Port=443",
  );
});
test("Credential hashes, private keys and JWTs are distinct from signatures or evidence file hashes", () => {
  const digest = "abc12345".repeat(8);
  assert.equal(
    check("NTLMHash=" + digest + " SHA256=" + digest + " Signature=Valid").text,
    "NTLMHash=[REDACTED_CREDENTIAL_HASH] SHA256=" + digest + " Signature=Valid",
  );
  assert.equal(
    check(
      "-----BEGIN PRIVATE KEY-----\n" + sample + "\n-----END PRIVATE KEY-----",
    ).text,
    "[REDACTED_PRIVATE_KEY]",
  );
  assert.equal(
    check("eyJabcdefghij." + sample + ".signature").text,
    "[REDACTED_JWT]",
  );
});
test("Inspect PowerShell content without execution and sanitize decoded output independently", () => {
  const enc = Buffer.from(
    "powershell.exe -Password " + sample + " user=Alice",
    "utf16le",
  ).toString("base64");
  const r = check("powershell -enc " + enc);
  assert.equal(r.text, "powershell -enc [REDACTED_ENCODED]");
  assert.deepEqual(r.decoded, [
    "powershell.exe -Password [REDACTED_PASSWORD] user=USER_001",
  ]);
  assert.ok(check("powershell -enc invalid!").rows.some((r) => r.review));
});
