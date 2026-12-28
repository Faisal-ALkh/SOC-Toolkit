export const encodings = ["Auto", "UTF-8", "UTF-16LE", "UTF-16BE", "ASCII"];
function encode(s: string, e: string) {
  if (e === "ASCII" && /[^\x00-\x7f]/.test(s))
    throw Error("Non-ASCII character");
  if (!e.startsWith("UTF-16")) return new TextEncoder().encode(s);
  const b = new Uint8Array(s.length * 2),
    v = new DataView(b.buffer);
  for (let i = 0; i < s.length; i++)
    v.setUint16(i * 2, s.charCodeAt(i), e.endsWith("LE"));
  return b;
}
const hexTable = Array.from({ length: 256 }, (_, x) =>
  x.toString(16).padStart(2, "0"),
);
export function hex(b: Uint8Array) {
  const chunks: string[] = [];
  for (let i = 0; i < b.length; i += 8192)
    chunks.push(
      Array.from(b.subarray(i, i + 8192), (x) => hexTable[x]).join(" "),
    );
  return chunks.join(" ");
}
function base(b: Uint8Array) {
  let s = "";
  for (let i = 0; i < b.length; i += 16384)
    s += String.fromCharCode(...b.subarray(i, i + 16384));
  return btoa(s);
}
export function encodeBytes(bytes: Uint8Array, format: string) {
  if (format === "Encode Hex") return hex(bytes);
  if (format === "URL Encode") {
    return Array.from(bytes, (n) =>
      n < 128
        ? encodeURIComponent(String.fromCharCode(n))
        : "%" + hexTable[n].toUpperCase(),
    ).join("");
  }
  if (format === "Encode Base64URL")
    return base(bytes)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
  if (format === "Encode Base64") return base(bytes);
  throw Error(
    "Binary output needs an encoding step or a text character encoding.",
  );
}
function one(input: string, f: string, e: string) {
  if (f === "Plain text") {
    return {
      bytes: new TextEncoder().encode(input),
      text: input,
      step: "Plain text · UTF-8",
    };
  }
  if (f.startsWith("Encode")) {
    const bytes = encode(input, e);
    return { bytes, text: encodeBytes(bytes, f), step: f };
  }
  const ps =
    (f === "Auto" || f === "Base64") &&
    input.match(
      /(?:^|\s)-(?:enc|encodedcommand)\s+(?:"([a-z\d+/=\s]+)"|'([a-z\d+/=\s]+)'|([a-z\d+/=]+))(?=[\s;|)]|$)/i,
    );
  let s = (ps ? ps[1] || ps[2] || ps[3] : input).replace(/\s/g, "");
  if (ps) {
    if (e !== "Binary") e = "UTF-16LE";
    f = "Base64";
  }
  if (f === "Auto")
    f = /%[\da-f]{2}/i.test(input)
      ? "URL"
      : /^(?:[\da-f]{2})+$/i.test(s)
        ? "Hex"
        : /[-_]/.test(s)
          ? "Base64URL"
          : "Base64";
  let bytes: Uint8Array;
  if (f === "URL") {
    const data = new TextEncoder().encode(input);
    let index = 0;
    for (let i = 0; i < data.length; i++) {
      if (data[i] !== 37) {
        data[index++] = data[i];
        continue;
      }
      const code = String.fromCharCode(data[i + 1], data[i + 2]);
      if (!/^[\da-f]{2}$/i.test(code)) throw Error("Invalid percent escape");
      data[index++] = parseInt(code, 16);
      i += 2;
    }
    bytes = data.slice(0, index);
  } else if (f === "Hex") {
    if (!/^(?:[\da-f]{2})+$/i.test(s)) throw Error("Invalid hex");
    bytes = Uint8Array.from(s.match(/../g)!, (x) => parseInt(x, 16));
  } else {
    if (f === "Base64URL") {
      if (/[+/]/.test(s)) throw Error("Invalid Base64URL alphabet");
      s = s.replace(/-/g, "+").replace(/_/g, "/");
    }
    if (
      !/^[a-z\d+/]+={0,2}$/i.test(s) ||
      s.length % 4 === 1 ||
      (s.includes("=") && s.length % 4)
    )
      throw Error("Invalid Base64");
    bytes = Uint8Array.from(atob(s), (x) => x.charCodeAt(0));
    if (base(bytes).replace(/={1,2}$/, "") !== s.replace(/={1,2}$/, ""))
      throw Error("Invalid Base64 padding");
  }
  if (e === "Binary") {
    return { bytes, text: hex(bytes), step: f + " → Binary hex" };
  }
  if (e === "Auto") {
    const even = bytes.length % 2 === 0;
    if (bytes[0] === 255 && bytes[1] === 254) e = "UTF-16LE";
    else if (bytes[0] === 254 && bytes[1] === 255) e = "UTF-16BE";
    else if (even && bytes[1] === 0 && bytes[3] === 0 && bytes[0] && bytes[2])
      e = "UTF-16LE";
    else if (even && bytes[0] === 0 && bytes[2] === 0 && bytes[1] && bytes[3])
      e = "UTF-16BE";
    else e = "UTF-8";
  }
  if (e === "ASCII" && bytes.some((x) => x > 127))
    throw Error("Non-ASCII byte");
  let text: string;
  try {
    text = new TextDecoder(e === "ASCII" ? "utf-8" : e, { fatal: true }).decode(
      bytes,
    );
  } catch {
    throw Error(
      "Invalid " +
        e +
        " bytes. Choose another encoding or Binary to inspect the bytes.",
    );
  }
  return { bytes, text, step: (ps ? "PowerShell · " : "") + f + " → " + e };
}
export function decode(s: string, f = "Auto", e = "Auto", depth = 1) {
  if (!s || s.length > 500000) throw Error("Enter 1–500,000 characters");
  let result = one(s, f, e);
  const history = [result.step];
  while (
    !f.startsWith("Encode") &&
    f !== "Plain text" &&
    e !== "Binary" &&
    history.length < Math.min(Math.floor(depth), 5)
  ) {
    try {
      const next = one(result.text, "Auto", e);
      if (next.text === result.text) break;
      result = next;
      history.push(next.step);
    } catch {
      break;
    }
  }
  return { ...result, history };
}
export function clean(s: string, flags: string[]) {
  if (flags.includes("Remove NUL")) s = s.replace(/\u0000/g, "");
  if (flags.includes("Normalize EOL")) s = s.replace(/\r\n?/g, "\n");
  if (flags.includes("Trim spaces"))
    s = s.replace(/[ \t]+/g, " ").replace(/^ | $/gm, "");
  if (flags.includes("Join lines")) s = s.replace(/[\r\n]+/g, " ");
  if (flags.includes("Show hidden"))
    s = s.replace(/[\p{Cc}\p{Cf}]/gu, (x) =>
      x === "\n"
        ? "↵\n"
        : "⟨U+" + x.codePointAt(0)!.toString(16).padStart(4, "0") + "⟩",
    );
  return s;
}
