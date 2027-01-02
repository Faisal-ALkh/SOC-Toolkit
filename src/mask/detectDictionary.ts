import type { Hit, MaskConfig } from "./types";
const escapeTerm = (s: string) => s.replace(/[.*+?^\${}()|[\]\\]/g, "\\$&");
export const canon = (s: string) =>
  s.replace(/\[\.\]|\(\.\)/g, ".").toLowerCase();
function pattern(terms: string[], boundary = true) {
  const values = [...new Set(terms.map((s) => s.trim()).filter(Boolean))].sort(
    (a, b) => b.length - a.length,
  );
  if (!values.length) return;
  const body = values.map(escapeTerm).join("|");
  return new RegExp(
    boundary
      ? "(?<![\\p{L}\\p{M}\\p{N}])(?:" + body + ")(?![\\p{L}\\p{M}\\p{N}])"
      : body,
    "giu",
  );
}

// All analyst terms are literal text, never patterns supplied to the regexp engine.
export function dictionary(config: MaskConfig, text: string, hits: Hit[]) {
  const aliases = new Set(config.aliases.map(canon));
  const domains = new Set(
    [...config.domains, ...config.publicDomains].map((x) =>
      canon(
        x
          .trim()
          .replace(/^(?:\*\.)?\.?/, "")
          .replace(/\.$/, ""),
      ),
    ),
  );
  const prefixes = config.prefixes.map(canon).filter(Boolean);
  const conflict = pattern([...aliases, ...config.keywords, ...domains], false);
  function matchesClient(value: string) {
    const v = canon(value);
    return (
      aliases.has(v) ||
      v.split(/[-._]/).some((part) => aliases.has(part)) ||
      prefixes.some((p) => v.startsWith(p))
    );
  }
  function dictionaryHits(terms: string[], kind: string, priority: number) {
    const re = pattern(terms);
    if (!re) return;
    for (const m of text.matchAll(re)) {
      const start = m.index,
        end = start + m[0].length;
      if (
        /^(?:["']?[ \t]{0,20}[:=]|>)/.test(text.slice(end, end + 25)) &&
        /["'<]/.test(text[start - 1] ?? "")
      )
        continue;
      hits.push({
        start,
        end,
        kind,
        priority,
        ...(kind === "CLIENT"
          ? { identity: "client", client: true }
          : kind === "PROTECTED"
            ? { protected: true }
            : {}),
      });
    }
  }
  dictionaryHits(config.aliases, "CLIENT", 25);
  dictionaryHits(config.keywords, "KEYWORD", 48);
  dictionaryHits(config.protectedTerms, "PROTECTED", 90);
  return {
    aliases,
    domains,
    prefixes,
    matchesClient,
    conflict: (value: string) => {
      if (!conflict) return false;
      conflict.lastIndex = 0;
      return conflict.test(value);
    },
  };
}
