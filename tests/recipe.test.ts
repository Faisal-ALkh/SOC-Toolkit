import assert from "node:assert/strict";
import { test } from "node:test";
import { bake, maxSteps } from "../src/recipe.ts";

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
