import { useEffect, useRef, useState } from "react";
import { parseReport, ReportDetails } from "./Reports";
import {
  Search,
  ExternalLink,
  Layers,
  MapPin,
  Network,
  ListChecks,
  CircleAlert,
  Clock,
  CircleCheck,
} from "lucide-react";
import { classify, extract, type Row } from "./ioc";
import {
  eligible,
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

function Overview({ cards }: { cards: Card[] }) {
  const get = (name: string) => cards.find((x) => x.name === name);
  const location = [get("GeoJS"), get("IPinfo Lite"), get("DB-IP Lite")].find(
    (x) => x?.data?.country,
  );
  const owner = [get("DB-IP Lite"), get("IPinfo Lite"), get("GeoJS")].find(
    (x) => x?.data?.asn,
  );
  const feed = get("IPsum");
  const geo = location?.data;
  const block = feed?.data;
  return (
    <div className="intelOverview" aria-live="polite">
      {owner && (
        <div>
          <small>
            <Network /> Network · {owner.name}
          </small>
          <strong>
            {owner.data?.asn} {owner.data?.["as name"]}
          </strong>
          <span>{owner.data?.range}</span>
        </div>
      )}
      {geo && (
        <div>
          <small>
            <MapPin /> Estimated location · {location?.name}
          </small>
          <strong>
            {geo.Flag}{" "}
            {[geo.city, geo.region !== geo.city ? geo.region : "", geo.country]
              .filter(Boolean)
              .join(", ")}
          </strong>
          <span>
            {[
              geo.continent,
              geo["Accuracy radius"] && geo["Accuracy radius"] + " radius",
            ]
              .filter(Boolean)
              .join(" · ")}
          </span>
        </div>
      )}
      {feed && (
        <div>
          <small>
            <ListChecks /> IPsum · IPv4
          </small>
          <strong>{feed.status}</strong>
          <span>
            {block?.["Feed updated"]?.slice(0, 10)}{" "}
            {block?.Freshness || (block ? "· Not a safety verdict" : "")}
          </span>
        </div>
      )}
    </div>
  );
}
function Source({ card: x }: { card: Card }) {
  const manual =
    !x.name.includes("supplied report") &&
    !x.time &&
    !!x.link &&
    x.status !== "Loading";
  const Icon =
    x.status === "Loading"
      ? Clock
      : manual
        ? ExternalLink
        : x.data && Object.keys(x.data).length
          ? CircleCheck
          : CircleAlert;
  return (
    <section className="source">
      <h3>{x.name}</h3>
      <p className="accent">
        <Icon /> {x.status}
      </p>
      {x.time && (
        <small>Checked {x.time.slice(0, 19).replace("T", " ")} UTC</small>
      )}
      {x.name === "GeoJS" && x.data && (
        <p>
          IP geolocation is approximate. It cannot identify a person’s physical
          location.
        </p>
      )}
      {x.name === "DB-IP Lite" && x.data && (
        <p>
          Network ranges are database assignments. They can differ from routing
          prefixes.
        </p>
      )}
      {x.name === "Reverse DNS" && x.status === "No records" && (
        <p>No PTR record returned.</p>
      )}
      {x.name === "IPinfo Lite" && x.status.includes("Token") && (
        <p>Optional enrichment. Other enabled checks run without a key.</p>
      )}
      {manual && x.name.startsWith("VirusTotal") && (
        <p>
          Public API usage restrictions apply. No engine verdict was retrieved.
        </p>
      )}
      {manual && x.name === "AbuseIPDB" && (
        <p>
          Browser access is restricted. No abuse confidence score was retrieved.
        </p>
      )}
      {x.data && <Facts data={x.data} />}
      {x.link && (
        <a href={x.link} rel="noreferrer noopener" target="_blank">
          {x.name === "DB-IP Lite"
            ? "IP Geolocation by DB-IP"
            : x.name === "IPinfo Lite"
              ? "IP data by IPinfo"
              : x.name === "VirusTotal · URL"
                ? "Provider search"
                : x.name === "CIRCL hashlookup"
                  ? "Check known file"
                  : x.name === "IPsum"
                    ? "Feed source"
                    : x.name === "GeoJS" || x.name === "Reverse DNS"
                      ? "Open record"
                      : "Open report"}{" "}
          <ExternalLink />
        </a>
      )}
      {x.name === "CIRCL hashlookup" && (
        <a
          href="https://www.circl.lu/services/hashlookup/"
          target="_blank"
          rel="noopener noreferrer"
        >
          Data by CIRCL
        </a>
      )}
    </section>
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
  const [attached, setAttached] = useState<ReturnType<typeof parseReport>>();
  const ref = useRef<AbortController | null>(null);
  useEffect(() => () => ref.current?.abort(), []);
  function clear() {
    ref.current?.abort();
    setAttached(undefined);
    setCards([]);
    setRow(undefined);
    setError("");
    setChoices([]);
  }
  function analyze(x?: Row) {
    clear();
    if (!x) {
      const raw = value.trim();
      if (raw.startsWith("{")) {
        let obj;
        try {
          obj = JSON.parse(raw);
        } catch {
          return setError(
            "Invalid JSON. Check the original report or enter one indicator.",
          );
        }
        if (obj?.data?.attributes || obj?.data?.ipAddress || obj?.data?.type) {
          try {
            const local = parseReport(raw);
            setAttached(local);
            setRow(local.row);
            setCards([local.card]);
            setValue(local.row.value);
            return;
          } catch {
            return setError(
              "Unsupported report. Paste a single VirusTotal v3 object or AbuseIPDB v2 check response.",
            );
          }
        }
      }
      if (raw.length > 12000)
        return setError(
          "Enter one indicator or an authorized provider report.",
        );
      const candidate = classify(raw);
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
  if (attached?.card.data?.["Digital signature"])
    info["Digital signature"] = attached.card.data["Digital signature"];
  const restricted =
    row &&
    ((row.type === "URL" && sensitive(row.value)) ||
      (row.scope === "Public" && !eligible(row)));
  const indicator = restricted
    ? eligible(row)
      ? row.host
      : "[redacted]"
    : row?.value;
  const exportInfo = restricted
    ? { Type: "URL", Hostname: indicator!, Scope: row!.scope }
    : info;
  const exportSummary = restricted
    ? defang(indicator!) +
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
          maxLength={1000000}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey && value.trim()) {
              e.preventDefault();
              analyze();
            }
          }}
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
          {!value.trim().startsWith("{") &&
            /h(?:tt|xx)ps?(?::|\[:\])/i.test(value) && (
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
        <details>
          <summary>View an existing report</summary>
          <p>
            Paste an authorized VirusTotal v3 or AbuseIPDB v2 check response
            into the same field to view it locally.
          </p>
        </details>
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
            {row.type.startsWith("IP") && !attached && (
              <Overview cards={cards} />
            )}
            {row.type.startsWith("IP") &&
            !attached &&
            row.scope === "Public" ? (
              <>
                <h3>
                  {row.value} · {row.type}
                </h3>
                {report
                  .split("\n")
                  .filter((x) => x.includes("Sources disagree"))
                  .map((x) => (
                    <p key={x}>{x}</p>
                  ))}
                <details>
                  <summary>Investigation notes</summary>
                  <Code text={report} />
                </details>
              </>
            ) : (
              <Code text={report} />
            )}
            {(!row.type.startsWith("IP") || row.scope !== "Public") && (
              <Facts data={info} />
            )}
            {row.type === "URL" && (
              <details>
                <summary>Original value</summary>
                <Code text={row.origins[0].original} />
              </details>
            )}
            <div className="row">
              <Clip label="Copy IOC" data={row.value} />
              <Clip
                label="Copy Provider Links"
                data={cards
                  .map((x) => x.link)
                  .filter(Boolean)
                  .join("\n")}
              />
              {!attached && (
                <>
                  <Clip label="Copy Summary" data={exportSummary} />
                  {restricted && (
                    <small>Exports omit sensitive URL details.</small>
                  )}
                  <Save
                    label="JSON"
                    file="investigation.json"
                    data={JSON.stringify(
                      {
                        indicator,
                        info: exportInfo,
                        report: exportSummary,
                        cards,
                      },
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
                </>
              )}
              <button onClick={() => send(row.value)}>Send to IOC Sweep</button>
            </div>
          </section>
          {attached && <ReportDetails details={attached.details} />}
          <h2>
            <Layers /> Sources
          </h2>
          <div className="sources" aria-live="polite">
            {[...cards]
              .sort(
                (a, b) =>
                  Number(
                    ["VirusTotal", "IPinfo Lite", "AbuseIPDB"].includes(a.name),
                  ) -
                  Number(
                    ["VirusTotal", "IPinfo Lite", "AbuseIPDB"].includes(b.name),
                  ),
              )
              .map((x) => (
                <Source key={x.name} card={x} />
              ))}
          </div>
        </>
      )}
    </>
  );
}
