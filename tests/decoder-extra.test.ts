import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { clean, decode } from "../src/codec.ts";
import { Code } from "../src/ui.tsx";

test("quoted PowerShell arguments can contain whitespace or a trailing delimiter", () => {
  const value = "Write-Host 'اللغة العربية 🙂'\0\\x00";
  const b64 = Buffer.from(value, "utf16le").toString("base64");
  const wrapped = b64.slice(0, 12) + "\r\n" + b64.slice(12);
  for (const option of [
    '-EncodedCommand "' + wrapped + '"',
    "-ENC '" + wrapped + "'",
    "-enc " + b64,
  ]) {
    const result = decode("pwsh.exe " + option + "; next");
    assert.equal(result.text, value);
    assert.deepEqual(Buffer.from(result.bytes), Buffer.from(value, "utf16le"));
  }
  assert.throws(() => decode('pwsh -enc "QQ=='));
});

test("binary override preserves undecodable bytes and every zero byte", () => {
  assert.equal(decode("pwsh -enc QQAA", "Auto", "Binary").text, "41 00 00");
  assert.throws(() => decode("/wAA/g==", "Base64", "UTF-8"), /Binary/);
  const r = decode("/wAA/g==", "Base64", "Binary", 5);
  assert.deepEqual([...r.bytes], [255, 0, 0, 254]);
  assert.equal(r.text, "ff 00 00 fe");
  assert.equal(r.history.length, 1);
});

test("plain text cleanup is explicit and preserves literal escapes", () => {
  const original = "  abc\t \0\\x00 \r\n  %41   ";
  const r = decode(original, "Plain text", "Auto", 5);
  assert.equal(r.text, original);
  assert.equal(
    clean(r.text, ["Remove NUL", "Trim spaces", "Normalize EOL"]),
    "abc \\x00\n%41",
  );
  assert.equal(clean("A\r\nB\nC", ["Join lines"]), "A B C");
  assert.deepEqual(Buffer.from(r.bytes), Buffer.from(original));
});

test("Base64URL uses the URL alphabet and swap round-trips UTF-16BE", () => {
  const input = "🙂 + Ε";
  const encoded = decode(input, "Encode Base64URL", "UTF-16BE");
  assert.doesNotMatch(encoded.text, /[+/=]/);
  assert.equal(decode(encoded.text, "Base64URL", "UTF-16BE").text, input);
  assert.throws(() => decode("/w", "Base64URL", "Binary"));
  assert.throws(() => decode("A".repeat(500001), "Base64"));
});

test("code renderer highlights whole keywords, escapes HTML and identifies truncated previews", () => {
  const render = (text: string) =>
    renderToStaticMarkup(createElement(Code, { text, lines: true }));
  const html = render(
    'index=* (domain="example.org" OR host="x") | table _time\nWrite-Host "<img src=x>"',
  );
  for (const word of ["index", "OR", "table", "Write-Host"])
    assert.ok(html.includes('<span class="accent">' + word + "</span>"));
  assert.match(html, /class="literal"/);
  assert.match(html, /&lt;img src=x&gt;/);
  assert.doesNotMatch(html, /<img/);
  assert.doesNotMatch(render("X\n".repeat(1199) + "Y"), /Preview limited/);
  assert.match(render("X\n".repeat(1200) + "Y"), /Preview limited/);
});
