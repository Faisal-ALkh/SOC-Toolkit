import { useEffect, useRef, useState } from "react";
import { parseReport, ReportDetails } from "./Reports";
import {
  Search,
  ExternalLink,
  Layers,
  ChevronDown,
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
  sameCountry,
  inspect,
  type Evidence,
  type Card,
} from "./providers";
import { Code, Select } from "./ui";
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

const reportLabels: Record<string, string> = {
  VirusTotal: "VirusTotal",
  "VirusTotal · file": "VirusTotal",
  "VirusTotal · domain": "VirusTotal",
  "VirusTotal · URL": "VirusTotal search",
  AbuseIPDB: "AbuseIPDB",
  "IPinfo · report": "IPinfo",
  "CIRCL hashlookup": "CIRCL hashlookup",
};

function ProviderLink({ label, href }: { label: string; href?: string }) {
  if (!href) return <>{label}</>;
  return (
    <a
      className="providerLink"
      href={href}
      target="_blank"
      rel="noreferrer noopener"
    >
      {label}
      <ExternalLink aria-hidden="true" />
    </a>
  );
}

function Overview({
  cards,
  reports,
}: {
  cards: Card[];
  reports: Map<string, string>;
}) {
  const get = (name: string) => cards.find((x) => x.name === name);
  const ipinfo = get("IPinfo");
  const geo = get("GeoJS");
  const db = get("DB-IP Lite");
  const country = [ipinfo, geo, db].find((x) => x?.data?.country);
  const owner = [ipinfo, db, geo].find((x) => x?.data?.asn);
  const locality =
    country?.data && geo?.data && sameCountry(country.data, geo.data)
      ? [geo.data.city, geo.data.region]
          .filter((value, index, all) => value && all.indexOf(value) === index)
          .join(", ")
      : "";
  const ipNetwork = owner?.name === "IPinfo";
  const ipLocation = !ipNetwork && country?.name === "IPinfo";
  const sameSource = !!owner && country === owner;
  const association = (
    get("VirusTotal · live") || get("VirusTotal · supplied report")
  )?.data;
  const live = cards
    .filter((x) => x.name.endsWith(" · live"))
    .map((card) => ({
      ...card,
      name: card.name.split(" · ")[0],
    }));
  const standalone = [...reports].filter(([name]) => {
    if (name === "IPinfo") return !ipNetwork && !ipLocation;
    if (name === "VirusTotal search")
      return !live.some((x) => x.name === "VirusTotal");
    return !live.some((x) => x.name === name);
  });
  if (
    !owner &&
    !country &&
    !live.length &&
    !standalone.length &&
    !association?.["Registered organization"] &&
    !association?.["Certificate domain"]
  )
    return null;
  return (
    <div className="intelOverview" aria-live="polite">
      {live.map(({ name, data, status }) => (
        <div
          key={name}
          className={name === "VirusTotal" ? "intelVirus" : "intelAbuse"}
        >
          <h3>
            <ProviderLink label={name} href={reports.get(name)} />
          </h3>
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
          {name === "VirusTotal" && reports.has("VirusTotal search") && (
            <ProviderLink
              label="VirusTotal search"
              href={reports.get("VirusTotal search")}
            />
          )}
        </div>
      ))}
      {(owner || country) && (
        <div className="intelNetwork">
          {owner && (
            <div className="intelOperator">
              <small>
                <Network aria-hidden />{" "}
                {sameSource ? "Network & country" : "Network"} ·{" "}
                <ProviderLink
                  label={owner.name}
                  href={ipNetwork ? reports.get("IPinfo") : undefined}
                />
              </small>
              <strong>{owner.data?.["as name"] || owner.data?.asn}</strong>
              <span>
                {[
                  owner.data?.["as name"] && owner.data?.asn,
                  owner.data?.["as domain"] || owner.data?.range,
                ]
                  .filter(Boolean)
                  .join(" · ")}
              </span>
            </div>
          )}
          {country?.data && (
            <div className="intelCountry">
              {!sameSource && (
                <small>
                  <MapPin aria-hidden /> Country ·{" "}
                  <ProviderLink
                    label={country.name}
                    href={ipLocation ? reports.get("IPinfo") : undefined}
                  />
                </small>
              )}
              <strong>
                {sameSource && <MapPin aria-hidden />}
                {country.data.country}
              </strong>
              {locality && (
                <span>
                  <span className="sr-only">Estimated city or region </span>
                  {locality} · GeoJS
                </span>
              )}
            </div>
          )}
        </div>
      )}
      {(association?.["Registered organization"] ||
        association?.["Certificate domain"]) && (
        <div className="intelAffiliation">
          {association["Registered organization"] && (
            <div>
              <small>Registered organization · VirusTotal WHOIS</small>
              <strong>{association["Registered organization"]}</strong>
            </div>
          )}
          {association["Certificate domain"] && (
            <div>
              <small>
                Certificate domain · VirusTotal
                {association["Certificate observed"] &&
                  " · " + association["Certificate observed"]}
              </small>
              <strong>{association["Certificate domain"]}</strong>
              <span>
                CN {association["Certificate CN"]} · Ownership unconfirmed
              </span>
            </div>
          )}
        </div>
      )}
      {standalone.length > 0 && (
        <p className="manualReports">
          {standalone.map(([label, href]) => (
            <ProviderLink key={label} label={label} href={href} />
          ))}
        </p>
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

function Source({ card: x, report }: { card: Card; report?: string }) {
  const credit = x.name === "IPinfo" && x.data?.dataset;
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
        <h3>
          <ProviderLink label={x.name} href={report} />
        </h3>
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
          {x.link && !credit && !report && (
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
export function Intel({ c, reset }: { c: Config; reset: () => void }) {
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
            setAttached(local);
            setRow(local.row);
            setCards([local.card]);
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
  const signature = attached?.card.data?.["Digital signature"];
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
  const result = row && verdict(row, cards);
  const safeReport = restricted
    ? defang(indicator!) +
      " · Sensitive details omitted" +
      report.slice(report.indexOf("\n"))
    : report;
  const reports = new Map<string, string>();
  const checks: Card[] = [];
  for (const card of cards) {
    const label = attached
      ? card.name.split(" · ")[0]
      : reportLabels[card.name];
    if (label && card.link) reports.set(label, card.link);
    else if (
      !attached &&
      !card.name.endsWith(" · live") &&
      card.status !== "Ineligible address or name"
    )
      checks.push(card);
  }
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
            {(ipServices.length > 0 || domainServices.length > 0) && (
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
            <Overview cards={cards} reports={reports} />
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
          </section>
          {attached && (
            <div className="suppliedGrid">
              <ReportDetails details={attached.details} />
            </div>
          )}
          {checks.length > 0 && (
            <details className="intelSourcePanel" key={row.value}>
              <summary>
                <Layers aria-hidden /> Sources
                <span aria-hidden>{checks.length}</span>
                <ChevronDown aria-hidden />
              </summary>
              <div className="sources intelSources">
                {checks.map((x) => (
                  <Source
                    key={x.name}
                    card={x}
                    report={
                      x.name === "IPinfo" ? reports.get("IPinfo") : undefined
                    }
                  />
                ))}
              </div>
            </details>
          )}
        </>
      )}
    </>
  );
}
