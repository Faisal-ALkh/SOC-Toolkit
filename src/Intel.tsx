import { useEffect, useRef, useState } from "react";
import { Search, ExternalLink } from "lucide-react";
import { classify, extract, type Row } from "./ioc";
import {
  sensitive,
  plan,
  lookup,
  defang,
  summary,
  csv,
  inspect,
  type Evidence,
  type Card,
} from "./providers";
import { Code, Clip, Save, Select } from "./ui";
import type { Config } from "./config";
function Facts({ data }: { data: Evidence }) {
  return (
    <dl>
      {Object.entries(data).map(([key, v]) => (
        <div key={key}>
          <dt>{key}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}
export function Intel({
  c,
  token,
  send,
  reset,
}: {
  c: Config;
  token: string;
  send: (x: string) => void;
  reset: () => void;
}) {
  const [value, setValue] = useState(""),
    [scope, setScope] = useState("Domain only"),
    [row, setRow] = useState<Row>(),
    [cards, setCards] = useState<Card[]>([]),
    [choices, setChoices] = useState<Row[]>([]),
    [error, setError] = useState("");
  const ref = useRef<AbortController | null>(null);
  useEffect(() => () => ref.current?.abort(), []);
  function clear() {
    ref.current?.abort();
    setCards([]);
    setRow(undefined);
    setError("");
    setChoices([]);
  }
  function analyze(x?: Row) {
    clear();
    if (!x) {
      const raw = value.trim(),
        candidate = classify(raw);
      if (
        candidate.type !== "Invalid" &&
        !/[,;](?:https?|hxxps?):/i.test(raw) &&
        candidate.type !== "Email"
      )
        x = candidate;
      else {
        let rows: Row[] = [];
        try {
          rows = extract(raw, true).filter(
            (x) => !["Invalid", "Email"].includes(x.type),
          );
        } catch {
          return setError("Check the input format");
        }
        if (!rows.length)
          return setError("Enter one IP, domain, URL or file hash.");
        setChoices(rows);
        return;
      }
    }
    const ctrl = new AbortController();
    ref.current = ctrl;
    setRow(x);
    const plans = plan(x, c, token, scope === "Full public URL");
    setCards(plans.map(({ name, status, link }) => ({ name, status, link })));
    plans.forEach((p, i) => {
      if (p.get)
        lookup(p, ctrl).then((result) => {
          if (!ctrl.signal.aborted)
            setCards((old) => old.map((v, j) => (i === j ? result : v)));
        });
    });
  }
  const info = row ? inspect(row) : {},
    report = row ? summary(row, cards) : "";
  const restricted = row?.type === "URL" && sensitive(row.value);
  const indicator = restricted ? row?.host : row?.value;
  const exportInfo = restricted
    ? { Type: "URL", Hostname: row!.host!, Scope: row!.scope }
    : info;
  const exportSummary = restricted
    ? defang(row!.host!) +
      " · URL details omitted" +
      report.slice(report.indexOf("\n"))
    : report;
  return (
    <>
      <section>
        <h2>Investigate an indicator</h2>
        <textarea
          className="short"
          spellCheck={false}
          autoComplete="off"
          maxLength={12000}
          aria-label="Indicator"
          value={value}
          onChange={(e) => {
            clear();
            setValue(e.target.value);
            setScope("Domain only");
          }}
          placeholder="Enter an IP, domain, URL or file hash"
        />
        <div className="row">
          {/h(?:tt|xx)ps?(?::|\[:\])/i.test(value) && (
            <Select
              label="URL scope"
              value={scope}
              set={(x) => {
                clear();
                setScope(x);
              }}
              list={["Domain only", "Full public URL"]}
            />
          )}
          <button
            className="primary"
            disabled={!value.trim()}
            onClick={() => analyze()}
          >
            <Search />
            Analyze
          </button>
          <button
            onClick={() => {
              clear();
              reset();
            }}
          >
            Reset
          </button>
        </div>
        {error && <p role="alert">{error}</p>}
        {!!choices.length && (
          <>
            <p>Select one indicator to analyze</p>
            {choices.map((x) => (
              <button
                key={x.value}
                onClick={() => {
                  setValue(x.value);
                  analyze(x);
                }}
              >
                {defang(x.value)}
              </button>
            ))}
          </>
        )}
      </section>
      {row && (
        <>
          <section>
            <h2>Investigation summary</h2>
            <Code text={report} />
            <Facts data={info} />
            <details>
              <summary>Original value</summary>
              <Code text={row.origins[0].original} />
            </details>
            <div className="row">
              <Clip label="Copy IOC" data={row.value} />
              <Clip
                label="Copy Provider Links"
                data={cards
                  .map((x) => x.link)
                  .filter(Boolean)
                  .join("\n")}
              />
              <Clip label="Copy Summary" data={exportSummary} />
              {restricted && <small>Exports omit sensitive URL details.</small>}
              <Save
                label="JSON"
                file="investigation.json"
                data={JSON.stringify(
                  { indicator, info: exportInfo, report: exportSummary, cards },
                  null,
                  2,
                )}
              />
              <Save
                label="CSV"
                file="investigation.csv"
                data={csv([
                  ["Source", "Field", "Value"],
                  ["Local", "Indicator", indicator || ""],
                  ...Object.entries(exportInfo).map(([k, v]) => [
                    "Local",
                    k,
                    v,
                  ]),
                  ...cards.flatMap((x) =>
                    Object.entries({
                      status: x.status,
                      time: x.time || "",
                      link: x.link || "",
                      ...x.data,
                    }).map(([k, v]) => [x.name, k, v]),
                  ),
                ])}
              />
              <button onClick={() => send(row.value)}>Send to IOC Sweep</button>
            </div>
          </section>
          <div className="grid xl:grid-cols-3 gap-4" aria-live="polite">
            {cards.map((x) => (
              <section key={x.name}>
                <h3>{x.name}</h3>
                <p className="accent">{x.status}</p>
                {x.time && (
                  <small>Response time {x.time} · Analysis date unknown</small>
                )}
                {x.data && <Facts data={x.data} />}
                {x.link && (
                  <a href={x.link} rel="noreferrer noopener" target="_blank">
                    {x.name === "IPinfo Lite"
                      ? "IP data by IPinfo"
                      : x.name === "VirusTotal · URL"
                        ? "Provider search"
                        : "Open source"}{" "}
                    <ExternalLink />
                  </a>
                )}
              </section>
            ))}
          </div>
        </>
      )}
    </>
  );
}
