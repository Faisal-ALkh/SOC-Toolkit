import { useEffect, useRef, useState } from "react";
import { ReportFiles } from "./ReportFiles";
import { parseReport, ReportDetails } from "./Reports";
import {
  Search,
  ExternalLink,
  Layers,
  MapPin,
  Network,
  ShieldAlert,
  TriangleAlert,
  CircleHelp,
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
import { verdict, listed, reputationFeeds } from "./verdict";
import "./intel.css";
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
  const owner = [get("IPinfo Lite"), get("DB-IP Lite"), get("GeoJS")].find(
    (x) => x?.data?.asn,
  );
  const geo = location?.data;

  const live = cards.filter((x) => x.name.endsWith(" · live"));
  if (!owner && !geo && !live.length) return null;
  return (
    <div className="intelOverview" aria-live="polite">
      {live.map(({ name, data, status }) => (
        <div key={name}>
          <h3>{name.split(" · ")[0]}</h3>
          {data?.["Match scope"] === "URL host only" && (
            <small>URL host only</small>
          )}
          {!data ? (
            <strong>{status === "Loading" ? "Checking…" : status}</strong>
          ) : data["Abuse confidence"] ? (
            <>
              <strong>{data["Abuse confidence"]} abuse confidence</strong>
              <span>
                {data.Reports} {data.Reports === "1" ? "report" : "reports"} ·{" "}
                {data["Report window"]}
              </span>
            </>
          ) : (
            <>
              <strong>{data["Malicious engines"]} malicious</strong>
              <span>
                {data["Suspicious engines"]} suspicious
                {data["Last analysis"] &&
                  " · " + data["Last analysis"].slice(0, 10)}
              </span>
            </>
          )}
        </div>
      ))}
      {owner && (
        <div>
          <small>
            <Network /> Network · {owner.name}
          </small>
          <strong>
            {owner.data?.asn} {owner.data?.["as name"]}
          </strong>
          <span>{owner.data?.range || owner.data?.["as domain"]}</span>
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
    </div>
  );
}

function Assessment({ result }: { result: ReturnType<typeof verdict> }) {
  const Icon = {
    Malicious: ShieldAlert,
    Suspicious: TriangleAlert,
    Unknown: CircleHelp,
    Checking: Clock,
  }[result.label];
  return (
    <div
      className="intelVerdict"
      data-verdict={result.label}
      role="status"
      aria-atomic="true"
    >
      <Icon aria-hidden />
      <div>
        <h3>{result.label}</h3>
        <p>{result.reason}</p>
        {result.note && <small>{result.note}</small>}
      </div>
    </div>
  );
}

function Source({ card: x }: { card: Card }) {
  const credit = x.name === "IPinfo Lite" && x.data?.dataset;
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
        : listed(x)
          ? CircleAlert
          : x.data && Object.keys(x.data).length
            ? CircleCheck
            : CircleAlert;
  return (
    <section className={listed(x) ? "source listed" : "source"}>
      <div className={"finding" + (listed(x) ? " listed" : "")}>
        <h3>{x.name}</h3>
        <p className="accent">
          <Icon /> {x.status}
          {x.data?.Freshness ? " · Historical" : ""}
          {credit && (
            <>
              {" · "}
              <a
                href="https://ipinfo.io/"
                rel="noreferrer noopener"
                target="_blank"
              >
                IP data by IPinfo
              </a>
            </>
          )}
        </p>
      </div>
      {(x.data || x.time || x.link) && (
        <details>
          <summary>
            Details<span className="sr-only"> for {x.name}</span>
          </summary>
          {x.time && (
            <small>Checked {x.time.slice(0, 19).replace("T", " ")} UTC</small>
          )}
          {x.name === "GeoJS" && x.data && (
            <p>
              IP geolocation is approximate. It cannot identify a person’s
              physical location.
            </p>
          )}
          {x.name === "DB-IP Lite" && x.data && (
            <p>
              Network ranges are database assignments. They can differ from
              routing prefixes.
            </p>
          )}
          {x.name === "Reverse DNS" && x.status === "No records" && (
            <p>No PTR record returned.</p>
          )}
          {x.data && <Facts data={x.data} />}
          {x.link && !credit && (
            <a href={x.link} rel="noreferrer noopener" target="_blank">
              {x.name === "DB-IP Lite"
                ? "IP Geolocation by DB-IP"
                : x.name.startsWith("IPinfo")
                  ? "IP data by IPinfo"
                  : reputationFeeds.includes(x.name)
                    ? "Feed source"
                    : x.name === "GeoJS" || x.name === "Reverse DNS"
                      ? "Open record"
                      : "Open report"}{" "}
              <ExternalLink />
            </a>
          )}
        </details>
      )}
    </section>
  );
}
export function Intel({
  c,
  send,
  reset,
}: {
  c: Config;
  send: (x: string) => void;
  reset: () => void;
}) {
  const [value, setValue] = useState(""),
    [scope, setScope] = useState("Domain only"),
    [row, setRow] = useState<Row>(),
    [cards, setCards] = useState<Card[]>([]),
    [choices, setChoices] = useState<Row[]>([]),
    [error, setError] = useState("");
  const [attached, setAttached] = useState<ReturnType<typeof parseReport>[]>();
  const [resetKey, invalidate] = useState(0);
  const ref = useRef<AbortController | null>(null);
  useEffect(() => () => ref.current?.abort(), []);
  function clear(importing = false) {
    ref.current?.abort();
    if (!importing) invalidate((n) => n + 1);
    setAttached(undefined);
    setCards([]);
    setRow(undefined);
    setError("");
    setChoices([]);
  }
  function showReports(reports: ReturnType<typeof parseReport>[]) {
    setAttached(reports);
    setRow(reports[0].row);
    setCards(reports.map((x) => x.card));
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
        if (
          obj?.data?.attributes ||
          obj?.data?.ipAddress ||
          obj?.data?.type ||
          (obj &&
            Object.hasOwn(obj, "ip") &&
            [
              "country",
              "country_code",
              "asn",
              "org",
              "loc",
              "bogon",
              "as_domain",
              "continent_code",
              "hostname",
            ].some((k) => Object.hasOwn(obj, k)))
        ) {
          try {
            const local = parseReport(raw);
            showReports([local]);
            return;
          } catch {
            return setError(
              "Unsupported report. Use VirusTotal v3, AbuseIPDB v2 or IPinfo JSON.",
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
        !/[,;](?:https?|hxxps?)(?::|\[:\])/i.test(raw) &&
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
    const plans = plan(x, c, scope === "Full public URL");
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
  const signature = attached?.find((x) => x.card.data?.["Digital signature"])
    ?.card.data?.["Digital signature"];
  if (signature) info["Digital signature"] = signature;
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
    ? { Type: row!.type, Hostname: indicator!, Scope: row!.scope }
    : info;
  const result = row && verdict(row, cards);
  const decision = result
    ? [result.label, result.reason, result.note].filter(Boolean).join(" · ")
    : "";
  const safeReport = restricted
    ? defang(indicator!) +
      " · Sensitive details omitted" +
      report.slice(report.indexOf("\n"))
    : report;
  const exportSummary = decision + "\n" + safeReport;
  const links = attached
    ? cards.filter((x) => x.link)
    : cards.filter(
        (x) =>
          [
            "VirusTotal",
            "IPinfo",
            "AbuseIPDB",
            "VirusTotal · file",
            "VirusTotal · domain",
            "VirusTotal · URL",
            "CIRCL hashlookup",
          ].includes(x.name) && x.link,
      );
  const checks = attached
    ? []
    : cards.filter((x) => !links.includes(x) && !x.name.endsWith(" · live"));
  const ipServices = [
    c.abuseLive && "AbuseIPDB",
    c.ipinfoLive && "IPinfo",
    c.geo && "GeoJS",
    c.dns && "Google DNS",
  ].filter(Boolean);
  const domainServices = [c.dns && "Google DNS", c.rdap && "registries"].filter(
    Boolean,
  );
  const disclose =
    !attached &&
    (c.vtLive || ipServices.length > 0 || domainServices.length > 0);
  const notice = disclose ? "intelDisclosure" : undefined;
  return (
    <>
      <section className="intelInput">
        <div className="intelEntry">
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
            aria-describedby={notice}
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
              aria-describedby={notice}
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
        </div>
        {disclose && (
          <small className="ipDisclosure" id="intelDisclosure">
            {c.vtLive && (
              <strong>
                Analyze sends eligible IPs, domains, URL hosts and file hashes
                to VirusTotal. Queries can trigger scanning and appear in its
                public dataset. Do not enter confidential indicators.{" "}
              </strong>
            )}
            {!row && (ipServices.length > 0 || domainServices.length > 0) && (
              <>
                Analyze shares{" "}
                {[
                  ipServices.length > 0 &&
                    "public IPs with " + ipServices.join(", "),
                  domainServices.length > 0 &&
                    "domains with " + domainServices.join(" and "),
                ]
                  .filter(Boolean)
                  .join(" and ")}
                .{" "}
              </>
            )}
            <a href="#settings">Manage live lookups</a>
          </small>
        )}
        {!row && /^h(?:tt|xx)ps?(?::|\[:\])/i.test(value.trim()) && (
          <p>
            {scope === "Domain only"
              ? "Select Full public URL to check the exact address against phishing lists."
              : "Full URL matching runs in your browser. Sensitive URLs use hostname checks only."}
          </p>
        )}
        <details key={resetKey}>
          <summary>View existing reports</summary>
          <p>
            Open VirusTotal, AbuseIPDB and IPinfo JSON files for the same IP
            together, or paste a single report above. Files stay in this
            browser.
          </p>
          <ReportFiles
            resetKey={resetKey}
            onStart={() => {
              clear(true);
              setValue("");
              setScope("Domain only");
            }}
            onLoad={(reports) => {
              clear();
              setValue("");
              setScope("Domain only");
              showReports(reports);
            }}
          />
        </details>
        {error && <p role="alert">{error}</p>}
        {!!choices.length && (
          <>
            <p>Select one indicator to analyze</p>
            {choices.map((x) => (
              <button
                key={x.value}
                aria-describedby={notice}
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
      {row && result && (
        <>
          <section className="intelSummary">
            <div className="intelTitle">
              <h2>Investigation summary</h2>
              <span>
                {row.type} · {defang(indicator!)}
              </span>
            </div>
            <Assessment result={result} />
            {!attached && <Overview cards={cards} />}
            {report
              .split("\n")
              .filter((x) => x.startsWith("Sources disagree"))
              .map((x) => (
                <p key={x}>{x}</p>
              ))}
            {(!row.type.startsWith("IP") || row.scope !== "Public") &&
              (row.type === "URL" || row.type === "Domain" ? (
                <details>
                  <summary>{row.type} details</summary>
                  <Facts data={info} />
                </details>
              ) : (
                <Facts data={info} />
              ))}
            <details>
              <summary>Investigation notes</summary>
              <Code text={safeReport} />
            </details>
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
              <Clip label="Copy Summary" data={exportSummary} />
              {restricted && <small>Exports omit sensitive details.</small>}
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
                  ["Local", "Verdict", decision],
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
          {attached && (
            <div className="suppliedGrid">
              {attached.map((x) => (
                <ReportDetails key={x.card.name} details={x.details} />
              ))}
            </div>
          )}
          {checks.length > 0 && (
            <>
              <h2>
                <Layers /> Sources
              </h2>
              <div className="sources intelSources">
                {checks.map((x) => (
                  <Source key={x.name} card={x} />
                ))}
              </div>
            </>
          )}
          {links.length > 0 && (
            <section className="reportLinks">
              <h3>External reports</h3>
              <div className="row">
                {links.map((x) => (
                  <a
                    key={x.name}
                    href={x.link}
                    rel="noreferrer noopener"
                    target="_blank"
                  >
                    {x.name === "VirusTotal · URL"
                      ? "VirusTotal search"
                      : x.name === "VirusTotal · domain"
                        ? "VirusTotal domain"
                        : x.name.split(" · ")[0]}{" "}
                    <ExternalLink />
                  </a>
                ))}
              </div>
            </section>
          )}
        </>
      )}
    </>
  );
}
