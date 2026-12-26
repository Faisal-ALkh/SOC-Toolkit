import test from "node:test";
import assert from "node:assert/strict";
import { classify, extract } from "../src/ioc.ts";
import { defaults } from "../src/config.ts";
import { options, render, isTableField } from "../src/query.ts";
import { bounds, initial, local } from "../src/time.ts";

test("Mixed logs protect URL punctuation, email local parts and colon-delimited host values", () => {
  const rows = extract(
    "12:23:01 dst:hxxps[:]//EXAMPLE[.]org:443/A(1);x,y?q=A%2fB src:[2001:db8::5]:8443 user=O'Neil+Alias@EXAMPLE[.]ORG",
    true,
  );
  assert.deepEqual(
    rows.map((x) => x.value),
    [
      "https://example.org:443/A(1);x,y?q=A%2fB",
      "2001:db8::5",
      "O'Neil+Alias@example.org",
    ],
  );
  assert.equal(
    rows[0].origins[0].original,
    "hxxps[:]//EXAMPLE[.]org:443/A(1);x,y?q=A%2fB",
  );
  assert.equal(
    extract("url='https://example.org/A;B?a=Y'", true)[0].value,
    "https://example.org/A;B?a=Y",
  );
});
test("Multiline quoted CSV keeps field punctuation and records actual start lines", () => {
  const rows = extract(
    '\uFEFF"one,\r\ntwo","https://example.org/A,b;C"\r\n"example.org","192.0.2.1"',
    false,
    "csv",
  );
  assert.equal(rows.length, 4);
  assert.deepEqual(
    rows.map((x) => x.origins[0].line),
    [1, 2, 3, 3],
  );
  assert.equal(rows[0].type, "Invalid");
  assert.equal(rows[1].value, "https://example.org/A,b;C");
});
test("JSON logs ignore keys, decode escaped string values and preserve line numbers", () => {
  const rows = extract(
    '{"key.example.org":"EXAMPLE.ORG"}\r\n{"example.com":"https:\\/\\/EXAMPLE.org\\/Path?x=A%2FB"}',
    true,
    "log",
  );
  assert.deepEqual(
    rows.map((x) => x.value),
    ["example.org", "https://example.org/Path?x=A%2FB"],
  );
  assert.deepEqual(
    rows.map((x) => x.origins[0].line),
    [1, 2],
  );
  assert.throws(() => extract('{"ip":"192.0.2.1"', true, "json"), /Malformed/);
});
test("Nonstandard numeric URL hosts never become eligible normalized public indicators", () => {
  for (const url of [
    "https://0x08080808/path",
    "http://127.1/",
    "http://0177.0.0.1",
    "https://example.org:/a",
  ]) {
    assert.equal(classify(url).type, "Invalid");
  }
  assert.equal(
    classify("https://[2001:db8::1]:9443/Case").value,
    "https://[2001:db8::1]:9443/Case",
  );
});
test("Ambiguous wall time requires a valid fold, malformed wall times and unknown presets fail", () => {
  assert.throws(
    () => local("2026-11-01T01:10", "America/New_York", "unknown"),
    /earlier/,
  );
  for (const value of [
    "2026-01-01",
    "2026-01-31T11:31:60",
    "2026-01-31T11:31:59.3",
    "2026-01-31T11:31+03:00",
  ])
    assert.throws(() => local(value, "UTC", ""));
  assert.throws(() => bounds({ ...initial, range: "15weeks" }));
});
test("Directional searches reject raw, shared, and opposing field mappings", () => {
  for (const platform of ["Splunk", "Elastic"] as const) {
    for (const Source of [
      "_raw",
      "message",
      "related.ip",
      "dest_ip",
      defaults[platform].Destination,
    ]) {
      assert.throws(() =>
        render(
          platform,
          [classify("192.0.2.1")],
          { ...defaults, [platform]: { ...defaults[platform], Source } },
          { ...options, direction: "Source", mode: "Combined" },
          null,
        ),
      );
    }
  }
});
test("Elastic text phrase annotation is stripped and incompatible mappings fail closed", () => {
  function search(Domain: string, sub = false) {
    return render(
      "Elastic",
      [classify("example.org")],
      { ...defaults, Elastic: { ...defaults.Elastic, Domain } },
      { ...options, sub, leading: true },
      null,
    );
  }
  assert.equal(search("~event.original"), '(event.original: "example.org")');
  for (const name of [
    "message",
    "@timestamp",
    "source.ip",
    "related.ip",
    "~dns.question.name",
    "~message,message",
  ])
    assert.throws(() => search(name));
  for (const name of ["url.full", "~message", "~event.original"])
    assert.throws(() => search(name, true));
});
test("Splunk table and search field validation distinguish index metadata from a search filter", () => {
  for (const name of ["index", "_time", "custom.value", "src_ip"])
    assert.equal(isTableField(name), true);
  for (const name of [
    "earliest",
    "AND",
    "file..hash",
    "trailing.",
    "x".repeat(257),
  ])
    assert.equal(isTableField(name), false);
  assert.throws(
    () =>
      render(
        "Splunk",
        [classify("example.org")],
        { ...defaults, Splunk: { ...defaults.Splunk, Domain: "index" } },
        options,
        null,
      ),
    /Domain/,
  );
});
test("Only authority separators end bare URLs, path and query punctuation stay intact", () => {
  const rows = extract(
    "https://example.org,8.8.8.8;https://example.com;https://example.net/a,b;c?x=1;2",
  );
  assert.deepEqual(
    rows.map((x) => x.value),
    [
      "https://example.org",
      "8.8.8.8",
      "https://example.com",
      "https://example.net/a,b;c?x=1;2",
    ],
  );
});
test("Log timestamps are skipped and host ports remain traceable", () => {
  const rows = extract(
    "2026-12-12T01:23:56Z host=EXAMPLE.org:443 user='Me@EXAMPLE(.)org'",
    true,
  );
  assert.deepEqual(
    rows.map((x) => x.value),
    ["example.org", "Me@example.org"],
  );
  assert.equal(rows[0].origins[0].original, "EXAMPLE.org:443");
});

test("A hidden timestamp field cannot block untimed KQL", () => {
  const c = { ...defaults, stamp: defaults.Elastic.Domain };
  const rows = [classify("example.org")];
  assert.equal(
    render("Elastic", rows, c, options, null),
    render("Elastic", rows, defaults, options, null),
  );
  assert.throws(
    () =>
      render("Elastic", rows, c, options, bounds({ ...initial, range: "1h" })),
    /compatible searchable field/,
  );
});
