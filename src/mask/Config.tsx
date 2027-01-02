import { useState } from "react";
import { X, SlidersHorizontal } from "lucide-react";
import type { MaskConfig } from "./types";
const fields: [keyof MaskConfig, string, string][] = [
  ["aliases", "Client names & aliases", "One client · English or Arabic"],
  ["domains", "Internal domains", "corp.example, branch.local"],
  ["publicDomains", "Public domains", "company.example"],
  ["prefixes", "Hostname prefixes", "BR-, HQ-"],
  ["owned", "Client-owned public IPs & ranges", "IP address or CIDR"],
  ["internal", "Internal ranges", "Network ownership only"],
  ["subnets", "Confirmed subnets", "10.0.0.0/25 = NET01"],
  ["keywords", "Sensitive keywords", "Projects, products, locations"],
  ["rules", "Custom replacements", "Original text => LABEL"],
  ["protectedTerms", "Protected terms", "Keep as evidence, except credentials"],
];
function Tags({
  label,
  hint,
  values,
  set,
}: {
  label: string;
  hint: string;
  values: string[];
  set: (s: string[]) => void;
}) {
  const [draft, write] = useState("");
  function commit(value: string) {
    const parts = value
      .split(/[,\n،\t]+/)
      .map((x) => x.trim())
      .filter(Boolean);
    if (parts.length) set([...new Set([...values, ...parts])]);
    write("");
  }
  return (
    <div>
      <label>
        {label}
        <input
          autoComplete="off"
          value={draft}
          placeholder={hint}
          onChange={(e) =>
            /[،,]/.test(e.target.value)
              ? commit(e.target.value)
              : write(e.target.value)
          }
          onBlur={(e) => commit(e.target.value)}
          onPaste={(e) => {
            const value = e.clipboardData.getData("text");
            if (/[\n،,\t]/.test(value)) {
              e.preventDefault();
              commit(draft + value);
            }
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              commit(draft);
            }
          }}
        />
      </label>
      <div className="mxTags">
        {values.map((v, i) => (
          <span key={v} className="chip">
            <button
              title="Edit"
              onClick={() => {
                write(v);
                set(values.filter((_, n) => n !== i));
              }}
            >
              {v}
            </button>
            <button
              aria-label={"Remove " + v}
              onClick={() => set(values.filter((_, n) => n !== i))}
            >
              <X />
            </button>
          </span>
        ))}
      </div>
    </div>
  );
}
export function Configuration({
  config,
  set,
}: {
  config: MaskConfig;
  set: (c: MaskConfig) => void;
}) {
  return (
    <details className="mxPanel">
      <summary>
        <SlidersHorizontal /> Client Configuration <small>Optional</small>
      </summary>
      <p>
        Press Enter or paste a list. Separate values with commas or new lines.
        Select a tag to edit it. Use a different label for each confirmed
        subnet.
      </p>
      <div className="mxGrid">
        {fields.map(([key, label, hint]) => (
          <Tags
            key={key}
            values={config[key]}
            label={label}
            hint={hint}
            set={(values) => set({ ...config, [key]: values })}
          />
        ))}
      </div>
    </details>
  );
}
