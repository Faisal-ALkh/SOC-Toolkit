import { useState, useMemo } from "react";
import { RotateCcw } from "lucide-react";
import { Clip } from "../ui";
import { restore } from "./context";
export function Restore({ reverse }: { reverse?: Map<string, string[]> }) {
  const [text, set] = useState(""),
    [choices, pick] = useState(new Map<string, string>());
  const basic = useMemo(
    () => restore(text, reverse ?? new Map()),
    [text, reverse],
  );
  const result = useMemo(
    () => restore(text, reverse ?? new Map(), choices),
    [text, reverse, choices],
  );
  return (
    <details className="mxPanel">
      <summary>
        <RotateCcw /> Restore Response
      </summary>
      <div className="mxRestore">
        <label>
          AI response
          <textarea
            aria-label="AI response"
            value={text}
            placeholder="Paste a response containing masked identifiers"
            autoComplete="off"
            onChange={(e) => {
              set(e.target.value);
              pick(new Map());
            }}
          />
        </label>
        <label>
          Restored response
          <textarea
            aria-label="Restored response"
            readOnly
            value={reverse ? result.output : ""}
            placeholder="Known identifiers are restored locally"
          />
        </label>
      </div>
      {[...basic.ambiguous].map(([id, values]) => (
        <label key={id}>
          Choose an original for {id}
          <select
            value={choices.get(id) ?? ""}
            onChange={(e) => pick(new Map(choices).set(id, e.target.value))}
          >
            <option value="">Leave masked</option>
            {values.map((v) => (
              <option key={v}>{v}</option>
            ))}
          </select>
        </label>
      ))}
      {result.unknown.length > 0 && (
        <p>Unknown identifiers left unchanged · {result.unknown.join(", ")}</p>
      )}
      <div className="mxBar">
        <Clip
          label="Copy Restored Response"
          data={reverse ? result.output : ""}
        />
        <button
          disabled={!text}
          onClick={() => {
            set("");
            pick(new Map());
          }}
        >
          Clear response
        </button>
      </div>
    </details>
  );
}
