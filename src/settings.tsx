import { useState } from "react";
import {
  choices,
  defaults,
  preferences,
  validate,
  type Config,
} from "./config";
import { Input, Select, Toggle, Save, Code } from "./ui";
import { table } from "./query";
export type Props = { c: Config; patch: (x: Partial<Config>) => void };
export function Mappings({ c, patch }: Props) {
  return (
    <details>
      <summary>Field mappings</summary>
      {(["Splunk", "Elastic"] as const)
        .filter((p) => c.siem !== (p === "Splunk" ? "Elastic" : "Splunk"))
        .map((p) => (
          <div key={p}>
            <h3>{p}</h3>
            <p>
              {p === "Splunk"
                ? "Check field extractions. Try src, source_ip, dest, destination_ip, query, http_host or file_hash."
                : "Use searchable keyword or IP fields. Alternatives include client.ip, server.ip, related.ip, url.domain, destination.domain, host.name and process.hash.sha256. Analyzed text such as event.original, when searchable, may only match phrases."}{" "}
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
          </div>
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
              <button onClick={() => save(Object.values(c.fields))}>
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
                    onBlur={(e) => {
                      const x = e.target.value.trim();
                      if (x === v) return;
                      if (
                        !/^[a-z_]\w*(?:\.\w+)*$/i.test(x) ||
                        Object.values(c.fields).includes(x)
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
              disabled={!/^[a-z_][\w.]*$/i.test(custom)}
              onClick={() => {
                save([...cols, custom]);
                setCustom("");
              }}
            >
              Add column
            </button>
          </div>
          <div className="row">
            {cols.map((v, i) => (
              <span
                className="chip"
                key={i}
                draggable
                onDragStart={() => setDrag(i)}
                onDragOver={(e) => e.preventDefault()}
                onDrop={() => move(drag, i)}
              >
                {v}
                <button
                  aria-label={"Move " + v + " left"}
                  onClick={() => move(i, i - 1)}
                >
                  ←
                </button>
                <button
                  aria-label={"Move " + v + " right"}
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
  token,
  setToken,
  clear,
}: Props & {
  token: string;
  setToken: (s: string) => void;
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
                  "Time range",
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
        <Table c={c} patch={patch} />
      </section>
      <section>
        <h2>Provider preferences</h2>
        <div className="row">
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
          <Toggle
            label="IPinfo Lite"
            value={c.lite}
            set={(lite) => patch({ lite })}
          />
        </div>
        <label>
          IPinfo Lite token
          <input
            type="password"
            autoComplete="off"
            value={token}
            onChange={(e) => setToken(e.target.value.trim())}
          />
        </label>
        <p>VirusTotal and AbuseIPDB provide report links only.</p>
      </section>
      <section>
        <h2>Preferences</h2>
        <p>
          Save or export workspace defaults and provider switches. Index, field
          names, table presets, threshold and token last for this session only.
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
              setToken("");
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
