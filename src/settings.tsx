import { useState } from "react";
import {
  choices,
  defaults,
  preferences,
  validate,
  type Config,
} from "./config";
import { Input, Select, Toggle, Save, Code } from "./ui";
import { table, isTableField } from "./query";
export type Props = { c: Config; patch: (x: Partial<Config>) => void };
export function Mappings({ c, patch }: Props) {
  return (
    <details>
      <summary>Field mappings</summary>
      {(["Splunk", "Elastic"] as const)
        .filter((p) => c.siem !== (p === "Splunk" ? "Elastic" : "Splunk"))
        .map((p) => (
          <fieldset key={p}>
            <legend className="font-semibold">{p}</legend>
            <p>
              {p === "Splunk"
                ? "Check field extractions. Try src, source_ip, dest, destination_ip, query, http_host or file_hash."
                : "Use searchable keyword or IP fields. Alternatives include client.ip, server.ip, related.ip, url.domain, destination.domain, host.name and process.hash.sha256. Verify your data view first. Prefix analyzed text fields with ~ for phrase semantics, for example ~message. Use ~event.original only if indexed. Domain trees and directional IPs require dedicated fields."}{" "}
              Separate alternatives with commas. Related applies only to both
              directions.
            </p>
            <div className="grid sm:grid-cols-3 gap-3">
              {Object.entries(c[p]).map(([key, v]) => (
                <Input
                  key={key}
                  label={key}
                  value={v}
                  set={(x) => patch({ [p]: { ...c[p], [key]: x } })}
                />
              ))}
            </div>
          </fieldset>
        ))}
    </details>
  );
}
export function Table({ c, patch }: Props) {
  const [warn, warning] = useState("");
  const [q, setQ] = useState(""),
    [custom, setCustom] = useState(""),
    [drag, setDrag] = useState(-1);
  if (c.siem === "Elastic") return null;
  const cols = c.presets[c.preset].split(" ").filter(Boolean);
  function save(a: string[]) {
    patch({ presets: { ...c.presets, [c.preset]: [...new Set(a)].join(" ") } });
  }
  function move(i: number, j: number) {
    if (i < 0 || j < 0 || j >= cols.length) return;
    cols.splice(j, 0, ...cols.splice(i, 1));
    save(cols);
  }
  let preview = "";
  try {
    preview = table(c);
  } catch {
    preview = "Invalid table field";
  }
  return (
    <div>
      <h3>Splunk</h3>
      <Toggle
        label="Include Results Table"
        value={c.table}
        set={(table) => patch({ table })}
      />
      {c.table && (
        <>
          <div className="row">
            <Select
              label="Preset"
              list={Object.keys(c.presets)}
              value={c.preset}
              set={(preset) => patch({ preset })}
            />
            <Select
              label="Sort by time"
              list={["None", "Newest", "Oldest"]}
              value={c.sort}
              set={(sort) => patch({ sort })}
            />
          </div>
          <p>
            Sort 0 processes every event and can be expensive. SIEM limits still
            apply.
          </p>
          <details>
            <summary>Choose and map columns</summary>
            {warn && <p role="alert">{warn}</p>}
            <div className="row">
              <Input label="Find column" value={q} set={setQ} />
              <button
                onClick={() => save([...cols, ...Object.values(c.fields)])}
              >
                Select all
              </button>
              <button onClick={() => save([])}>Clear</button>
            </div>
            {Object.entries(c.fields)
              .filter((x) =>
                x.join(" ").toLowerCase().includes(q.toLowerCase()),
              )
              .map(([key, v]) => (
                <div key={key} className="row">
                  <Toggle
                    label={key}
                    value={cols.includes(v)}
                    set={(x) =>
                      save(x ? [...cols, v] : cols.filter((y) => y !== v))
                    }
                  />
                  <input
                    aria-label={"Map " + key}
                    defaultValue={v}
                    key={v}
                    spellCheck={false}
                    autoComplete="off"
                    maxLength={256}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") e.currentTarget.blur();
                      if (e.key === "Escape") {
                        e.currentTarget.value = v;
                        e.currentTarget.blur();
                      }
                    }}
                    onBlur={(e) => {
                      const x = e.target.value.trim();
                      if (x === v) return;
                      if (
                        !isTableField(x) ||
                        Object.values(c.fields).includes(x) ||
                        Object.values(c.presets).some((s) =>
                          s.split(" ").includes(x),
                        )
                      ) {
                        e.target.value = v;
                        warning(
                          "Use a unique field name without spaces or operators.",
                        );
                        return;
                      }
                      warning("");
                      patch({
                        fields: { ...c.fields, [key]: x },
                        presets: Object.fromEntries(
                          Object.entries(c.presets).map(([name, s]) => [
                            name,
                            s
                              .split(" ")
                              .map((f) => (f === v ? x : f))
                              .join(" "),
                          ]),
                        ),
                      });
                    }}
                  />
                </div>
              ))}
          </details>
          <div className="row">
            <Input label="Custom field" value={custom} set={setCustom} />
            <button
              disabled={!isTableField(custom) || cols.includes(custom)}
              onClick={() => {
                save([...cols, custom]);
                setCustom("");
              }}
            >
              Add column
            </button>
            {custom && (!isTableField(custom) || cols.includes(custom)) && (
              <small role="status">
                {cols.includes(custom)
                  ? "Already selected."
                  : "Enter a valid Splunk field name."}
              </small>
            )}
          </div>
          <div className="row">
            {cols.map((v, i) => (
              <span
                className="chip"
                key={v}
                draggable
                onDragStart={(e) => {
                  e.dataTransfer.setData("text/plain", v);
                  setDrag(i);
                }}
                onDragEnd={() => setDrag(-1)}
                onDragOver={(e) => e.preventDefault()}
                onDrop={(e) => {
                  e.preventDefault();
                  move(drag, i);
                  setDrag(-1);
                }}
              >
                {v}
                <button
                  aria-label={"Move " + v + " left"}
                  disabled={i === 0}
                  onClick={() => move(i, i - 1)}
                >
                  ←
                </button>
                <button
                  aria-label={"Move " + v + " right"}
                  disabled={i === cols.length - 1}
                  onClick={() => move(i, i + 1)}
                >
                  →
                </button>
                <button
                  aria-label={"Remove " + v}
                  onClick={() => save(cols.filter((x) => x !== v))}
                >
                  ×
                </button>
              </span>
            ))}
          </div>
          <Code text={preview || "No table command"} />
        </>
      )}
    </div>
  );
}
export function Settings({
  c,
  patch,
  clear,
}: Props & {
  clear: () => void;
}) {
  const [status, setStatus] = useState("");
  return (
    <>
      <section>
        <h2>Workspace defaults</h2>
        <div className="grid sm:grid-cols-3 gap-4">
          {Object.entries(choices).map(([key, list], i) => (
            <Select
              key={key}
              label={
                [
                  "Theme",
                  "Preferred SIEM",
                  "Time zone",
                  "Time preset when enabled",
                  "Decoder format",
                  "Query formatting",
                ][i]
              }
              list={list}
              value={String(c[key as keyof Config])}
              set={(x) => patch({ [key]: x })}
            />
          ))}
          <Input
            label="Batches"
            type="number"
            value={c.count}
            set={(x) =>
              patch({ count: Math.min(10, Math.max(1, Math.floor(+x))) })
            }
          />
          <Input
            label="Splunk index"
            value={c.index}
            set={(index) => patch({ index })}
          />
          <Input
            label="Advisory characters"
            type="number"
            value={c.threshold}
            set={(x) => patch({ threshold: Math.max(1, +x) })}
          />
        </div>
        <Mappings c={c} patch={patch} />
        {c.siem !== "Elastic" && (
          <details>
            <summary>Splunk table presets</summary>
            <Table c={c} patch={patch} />
          </details>
        )}
      </section>
      <section>
        <h2>Provider preferences</h2>
        <div className="row">
          <Toggle
            label="GeoJS location & ASN"
            value={c.geo}
            set={(geo) => patch({ geo })}
          />
          <Toggle
            label="DB-IP Lite ranges"
            value={c.database}
            set={(database) => patch({ database })}
          />
          <Toggle
            label="IPinfo Lite ranges"
            value={c.ipinfo}
            set={(ipinfo) => patch({ ipinfo })}
          />
          <Toggle
            label="IPsum, CINS Army and Feodo Tracker"
            value={c.ipsum}
            set={(ipsum) => patch({ ipsum })}
          />
          <Toggle
            label="Domain lists"
            value={c.domainLists}
            set={(domainLists) => patch({ domainLists })}
          />
          <Toggle
            label="Full URL lists"
            value={c.urlLists}
            set={(urlLists) => patch({ urlLists })}
          />
          <Toggle
            label="File hash lists"
            value={c.hashLists}
            set={(hashLists) => patch({ hashLists })}
          />
          <Toggle
            label="Google Public DNS"
            value={c.dns}
            set={(dns) => patch({ dns })}
          />
          <Toggle
            label="Registry RDAP"
            value={c.rdap}
            set={(rdap) => patch({ rdap })}
          />
        </div>
      </section>
      <section>
        <h2>Preferences</h2>
        <p>
          Save or export workspace defaults and provider switches. Index, field
          names, table presets and threshold last for this session only.
        </p>
        <div className="row">
          <button
            onClick={() => {
              try {
                localStorage.setItem(
                  "soc.preferences",
                  JSON.stringify(preferences(c)),
                );
                setStatus("Preferences saved");
              } catch {
                setStatus("Storage unavailable");
              }
            }}
          >
            Save preferences
          </button>
          <Save
            label="Export settings"
            file="preferences.json"
            data={JSON.stringify(preferences(c), null, 2)}
          />
          <label>
            Import settings
            <input
              type="file"
              accept=".json"
              onChange={async (e) => {
                const f = e.target.files?.[0];
                e.target.value = "";
                if (!f) return;
                try {
                  if (f.size > 4096) throw Error();
                  patch(preferences(validate(await f.text())));
                  setStatus("Imported for this session");
                } catch {
                  setStatus("Invalid settings file");
                }
              }}
            />
          </label>
          <button
            onClick={() => {
              patch(defaults);
              try {
                localStorage.removeItem("soc.preferences");
                setStatus("Settings reset");
              } catch {
                setStatus("Storage unavailable");
              }
            }}
          >
            Reset Settings
          </button>
          <button onClick={clear}>Clear All</button>
        </div>
        <p role="status">{status}</p>
      </section>
    </>
  );
}
