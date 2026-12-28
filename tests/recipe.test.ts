import assert from "node:assert/strict";
import { test } from "node:test";
import { bake, maxSteps } from "../src/recipe.ts";
import { extract } from "../src/ioc.ts";

test("recipes chain, skip, reverse and preserve Unicode", () => {
  const sample = "hello 🙂\n";
  assert.equal(bake(sample, []).text, sample);
  assert.equal(
    bake(sample, [
      { op: "To Hex" },
      { op: "From Hex" },
      { op: "Reverse" },
      { op: "Uppercase", disabled: true },
    ]).text,
    "\n🙂 olleh",
  );
  assert.equal(
    bake(sample, [
      { op: "To Base64", charset: "UTF-16LE" },
      { op: "From Base64", charset: "UTF-16LE" },
    ]).text,
    sample,
  );
  assert.equal(
    bake("a → b", [{ op: "URL Encode" }, { op: "URL Decode" }]).text,
    "a → b",
  );
  const res = bake("a", [{ op: "To Base64" }]);
  assert.equal(res.text, "YQ==");
  assert.equal(new TextDecoder().decode(res.bytes), res.text);
});
test("recipes support bounded nested decoding, cleanup and clear errors", () => {
  assert.equal(
    bake(btoa(btoa("  Abc\0 ")), [
      { op: "Auto Decode", depth: 2 },
      { op: "Remove NUL" },
      { op: "Trim spaces" },
    ]).text,
    "Abc",
  );
  assert.equal(
    bake("https://example.org", [{ op: "Defang" }]).text,
    "hxxps://example[.]org",
  );
  assert.equal(
    bake("b\na\nb", [{ op: "Unique lines" }, { op: "Sort lines" }]).text,
    "a\nb",
  );
  assert.throws(
    () => bake("x!".repeat(10), [{ op: "Uppercase" }, { op: "From Hex" }]),
    /Step 2.*Invalid hex/,
  );
  assert.throws(() => bake("x".repeat(500001), []), /500,000/);
  assert.throws(
    () => bake("x", Array(maxSteps + 1).fill({ op: "Reverse" })),
    /20 steps/,
  );
});

test("Defang preserves URLs for IOC extraction and Sweep handoff", () => {
  const url = "https://example.org/report.csv?id=1.2#section.3";
  const result = bake(url, [{ op: "Defang" }]).text;
  assert.equal(result, "hxxps://example[.]org/report.csv?id=1.2#section.3");
  assert.deepEqual(
    extract(result, true).map((row) => row.value),
    [url],
  );
  const pair =
    "https://a.b:pass.word@example.org:443/path[.]v1,https://example.net/v.2";
  const protectedPair =
    "hxxps://a.b:pass.word@example[.]org:443/path[.]v1,hxxps://example[.]net/v.2";
  assert.equal(bake(pair, [{ op: "Defang" }]).text, protectedPair);
  assert.equal(bake(protectedPair, [{ op: "Refang" }]).text, pair);
  assert.equal(
    bake("hxxps[:]//example[.]org/x example(.)net 192[.]0[.]2[.]1", [
      { op: "Refang" },
    ]).text,
    "https://example.org/x example.net 192.0.2.1",
  );
});

test("Binary step passes bytes to encoders and rejects incompatible text operations", () => {
  const binary = { op: "From Hex", charset: "Binary" };
  assert.equal(bake("FF", [binary, { op: "To Base64" }]).text, "/w==");
  assert.equal(bake("FF", [binary, { op: "To Base64URL" }]).text, "_w");
  assert.equal(
    bake("/wAA/g==", [
      { op: "From Base64", charset: "Binary" },
      { op: "To Hex" },
    ]).text,
    "ff 00 00 fe",
  );
  const encoded = bake("00 ff 41 20", [
    binary,
    { op: "Reverse", disabled: true },
    { op: "URL Encode" },
  ]);
  assert.equal(encoded.text, "%00%FFA%20");
  assert.equal(new TextDecoder().decode(encoded.bytes), encoded.text);
  assert.throws(
    () => bake("FF", [binary, { op: "Uppercase" }]),
    /Step 2.*Binary output/,
  );
});
