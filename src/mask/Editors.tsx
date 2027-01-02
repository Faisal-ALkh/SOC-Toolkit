import { useMemo, useRef, useState, useEffect, type RefObject } from "react";
import {
  Maximize2,
  Minimize2,
  Search,
  ChevronLeft,
  ChevronRight,
  ScanEye,
} from "lucide-react";
import type { Span } from "./types";
type Range = { start: number; end: number };
export type Focus = { id?: string; index?: number };
function hitIndex(spans: Span[], offset: number, out: boolean) {
  let lo = 0,
    hi = spans.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1,
      s = spans[mid];
    if ((out ? s.outEnd : s.end) <= offset) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}
function markers(s: string, ranges: Range[], active?: Range) {
  const content: React.ReactNode[] = [];
  let last = 0;
  for (const r of ranges) {
    content.push(
      s.slice(last, r.start),
      <mark key={r.start} className={r === active ? "current" : ""}>
        {s.slice(r.start, r.end)}
      </mark>,
    );
    last = r.end;
  }
  return [...content, s.slice(last), "\n"];
}
function reveal(el: HTMLTextAreaElement | null, value: string, r?: Range) {
  if (!el || !r) return;
  const before = value.slice(0, r.start);
  el.scrollTop = Math.max(
    0,
    (before.split("\n").length - 1) * 23 - el.clientHeight / 2 + 24,
  );
  el.scrollLeft = Math.max(
    0,
    (r.start - before.lastIndexOf("\n")) * 8.4 - el.clientWidth / 2,
  );
}
export function Editors({
  text,
  out,
  spans,
  set,
  focus,
  select,
  manual,
  busy,
}: {
  text: string;
  out: string;
  spans: Span[];
  set: (s: string) => void;
  focus: Focus;
  select: (f: Focus) => void;
  manual: (start: number, end: number) => void;
  busy: boolean;
}) {
  const a = useRef<HTMLTextAreaElement>(null),
    b = useRef<HTMLTextAreaElement>(null);
  const [expanded, expand] = useState(""),
    [search, find] = useState(""),
    [position, go] = useState(0);
  const [range, choose] = useState<Range>();
  const indexed = useMemo(() => {
    const left: Range[] = [],
      right: Range[] = [],
      indices: number[] = [];
    if (search) {
      const subject = text.toLowerCase(),
        needle = search.toLowerCase();
      let i = 0;
      while ((i = subject.indexOf(needle, i)) !== -1) {
        const index = hitIndex(spans, i, false),
          hit = spans[index],
          prev = spans[index - 1];
        const exact = hit && hit.start < i + needle.length;
        const start = i + (prev ? prev.outEnd - prev.end : 0);
        left.push({ start: i, end: i + needle.length });
        right.push(
          exact
            ? { start: hit.outStart, end: hit.outEnd }
            : { start, end: start + needle.length },
        );
        indices.push(exact ? index : -1);
        i += needle.length;
      }
    } else if (focus.id) {
      spans.forEach((s, index) => {
        if (s.id === focus.id) {
          left.push(s);
          right.push({ start: s.outStart, end: s.outEnd });
          indices.push(index);
        }
      });
    }
    return { left, right, indices };
  }, [text, focus.id, search, spans]);
  const pos = search
    ? position
    : Math.max(0, indexed.indices.indexOf(focus.index ?? -1));
  useEffect(() => {
    reveal(a.current, text, indexed.left[pos]);
    reveal(b.current, out, indexed.right[pos]);
  }, [pos, indexed, focus, out, text, expanded]);
  useEffect(() => {
    if (focus.id) find("");
  }, [focus]);
  useEffect(() => {
    choose(undefined);
    go(0);
  }, [text]);
  function move(n: number) {
    const target = (pos + n + indexed.left.length) % indexed.left.length;
    if (search) go(target);
    else select({ id: focus.id, index: indexed.indices[target] });
  }
  function editor(
    input: RefObject<HTMLTextAreaElement | null>,
    other: RefObject<HTMLTextAreaElement | null>,
    label: string,
    original: boolean,
  ) {
    const value = original ? text : out,
      ranges = original ? indexed.left : indexed.right;
    const lines = value.split("\n").length;
    const open = expanded === label;
    return (
      <div className="mxPane" hidden={!!expanded && !open}>
        <div className="mxBar">
          <h2>{label}</h2>
          <small>
            {lines.toLocaleString()} {lines === 1 ? "line" : "lines"}
          </small>
          <button
            aria-label={(open ? "Collapse " : "Expand ") + label}
            onClick={() => expand(open ? "" : label)}
          >
            {open ? <Minimize2 /> : <Maximize2 />}
          </button>
        </div>
        <div className="mxCode">
          <div className="mxLines" aria-hidden>
            {Array.from({ length: lines }, (_, i) => i + 1).join("\n") + "\n"}
          </div>
          <div className="mxMarks" aria-hidden>
            {ranges.length
              ? markers(
                  value,
                  ranges.filter(
                    (x, j) => j === 0 || x.start >= ranges[j - 1].end,
                  ),
                  ranges[pos],
                )
              : null}
          </div>
          <textarea
            ref={input}
            aria-label={label}
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            autoComplete="off"
            wrap="off"
            readOnly={!original}
            value={value}
            placeholder={
              original
                ? "Paste a hostname, log, command or text…"
                : busy
                  ? "Masking…"
                  : "Masked text will appear here"
            }
            onChange={(e) => {
              if (original) {
                find("");
                set(e.target.value);
              }
            }}
            onScroll={(e) => {
              const el = e.currentTarget,
                under = el.previousElementSibling as HTMLElement;
              under.scrollTop = el.scrollTop;
              under.scrollLeft = el.scrollLeft;
              under.previousElementSibling!.scrollTop = el.scrollTop;
              if (
                other.current &&
                !expanded &&
                Math.abs(other.current.scrollTop - el.scrollTop) > 1 &&
                other.current.scrollHeight === el.scrollHeight
              )
                other.current.scrollTop = el.scrollTop;
            }}
            onSelect={(e) => {
              const { selectionStart: start, selectionEnd: end } =
                e.currentTarget;
              if (original) choose(end > start ? { start, end } : undefined);
              const i = hitIndex(spans, start, !original),
                s = spans[i];
              if (s && (original ? s.start : s.outStart) <= start)
                select({ id: s.id, index: i });
              else if (!search) select({});
            }}
          />
        </div>
      </div>
    );
  }
  return (
    <>
      <div className={"mxEditors" + (expanded ? " expanded" : "")}>
        {editor(a, b, "Original Text", true)}
        {editor(b, a, "Sanitized Text", false)}
      </div>
      <div className="mxBar mxSearch">
        <Search />
        <input
          aria-label="Search original text"
          type="search"
          placeholder="Find in original text"
          value={search}
          onChange={(e) => {
            select({});
            go(0);
            find(e.target.value);
          }}
        />
        <small>
          {indexed.left.length
            ? pos + 1 + " / " + indexed.left.length
            : search
              ? "No matches"
              : "Select a value to trace it"}
        </small>
        <button
          aria-label="Previous occurrence"
          disabled={!indexed.left.length}
          onClick={() => move(-1)}
        >
          <ChevronLeft />
        </button>
        <button
          aria-label="Next occurrence"
          disabled={!indexed.left.length}
          onClick={() => move(1)}
        >
          <ChevronRight />
        </button>
        <button
          disabled={!range || busy}
          onClick={() => range && manual(range.start, range.end)}
        >
          <ScanEye />
          Mask selection
        </button>
      </div>
    </>
  );
}
