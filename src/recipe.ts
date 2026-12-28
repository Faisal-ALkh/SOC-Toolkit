import { clean, decode, encodeBytes } from "./codec";

export const groups = {
  Decode: [
    "Auto Decode",
    "From Base64",
    "From Base64URL",
    "From Hex",
    "URL Decode",
  ],
  Encode: ["To Base64", "To Base64URL", "To Hex", "URL Encode"],
  Cleanup: [
    "Remove NUL",
    "Normalize EOL",
    "Trim spaces",
    "Join lines",
    "Show hidden",
  ],
  Text: [
    "Plain text",
    "Reverse",
    "Uppercase",
    "Lowercase",
    "Sort lines",
    "Unique lines",
    "Readable strings",
    "Defang",
    "Refang",
  ],
};

export const formats: Record<string, string> = {
  "Auto Decode": "Auto",
  "From Base64": "Base64",
  "From Base64URL": "Base64URL",
  "From Hex": "Hex",
  "URL Decode": "URL",
  "To Base64": "Encode Base64",
  "To Base64URL": "Encode Base64URL",
  "To Hex": "Encode Hex",
};
export const maxSteps = 20;
export type Step = {
  op: string;
  charset?: string;
  depth?: number;
  disabled?: boolean;
};
export function strings(text: string) {
  return (text.match(/[^\p{Cc}\p{Cf}\p{Cs}\uFFFD]{4,}/gu) || []).join("\n");
}
function changeIndicators(text: string, defang: boolean) {
  const dot = defang ? "[.]" : ".";
  // Sweep restores separators in the host only. Keep credentials, paths,
  // queries and fragments intact, including literal "[.]" in a path.
  return text.replace(
    /\bh(?:tt|xx)p(s?)(?::|\[:\])\/\/([^\s"<>/?#,;]+)([/?#](?:[^\s"<>;,]|[,;](?!h(?:tt|xx)ps?(?::|\[:\])\/\/))*)?|\[\.\]|\(\.\)|\./gi,
    (_, secure, authority, suffix = "") => {
      if (!authority) return dot;
      const start = authority.lastIndexOf("@") + 1;
      const host = authority.slice(start).replace(/\[\.\]|\(\.\)|\./g, dot);
      return (
        (defang ? "hxxp" : "http") +
        secure +
        "://" +
        authority.slice(0, start) +
        host +
        suffix
      );
    },
  );
}
function transform(s: string, op: string) {
  if (groups.Cleanup.includes(op)) return clean(s, [op]);
  switch (op) {
    case "Plain text":
      return s;
    case "URL Encode":
      return encodeURIComponent(s);
    case "Reverse":
      return Array.from(s).reverse().join("");
    case "Uppercase":
      return s.toUpperCase();
    case "Lowercase":
      return s.toLowerCase();
    case "Sort lines":
      return s.split(/\r?\n/).sort().join("\n");
    case "Unique lines":
      return [...new Set(s.split(/\r?\n/))].join("\n");
    case "Readable strings":
      return strings(s);
    case "Defang":
    case "Refang":
      return changeIndicators(s, op === "Defang");
    default:
      throw Error("Unknown operation");
  }
}
export function bake(input: string, steps: Step[]) {
  if (input.length > 500000) throw Error("Enter up to 500,000 characters.");
  if (steps.length > maxSteps) throw Error("Use up to 20 steps.");
  let text = input,
    bytes: Uint8Array = new TextEncoder().encode(input),
    step = "Plain text";
  const history: string[] = [];
  for (const [i, item] of steps.entries()) {
    if (item.disabled) continue;
    const op = item.op;
    try {
      if (step.endsWith("Binary hex")) {
        // The hexadecimal preview is only a display of the previous bytes.
        step = formats[op] ?? op;
        text = encodeBytes(bytes, step);
        bytes = new TextEncoder().encode(text);
        history.push(step);
        continue;
      }
      if (text.length > 500000)
        throw Error("The previous step produced more than 500,000 characters.");
      if (Object.hasOwn(formats, op)) {
        const r = decode(text, formats[op], item.charset, item.depth);
        text = r.text;
        bytes = formats[op].startsWith("Encode")
          ? new TextEncoder().encode(text)
          : r.bytes;
        step = r.step;
        history.push(...r.history);
      } else {
        text = transform(text, op);
        bytes = new TextEncoder().encode(text);
        history.push(op);
        step = op;
      }
    } catch (e) {
      throw Error(
        "Step " + (i + 1) + " · " + op + " — " + (e as Error).message,
      );
    }
  }
  return {
    text,
    bytes,
    step,
    history: history.length ? history : ["Plain text"],
  };
}
