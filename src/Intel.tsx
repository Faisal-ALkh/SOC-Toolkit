import { useLayoutEffect, useRef, useState } from "react";
import { analyzeHeaders, type HeaderAnalysis } from "./headers";
import { MailHeaders } from "./MailHeaders";
import { teamSummary, type TeamData } from "./teamIntel";
import { parseReport, ReportDetails, Searchable } from "./Reports";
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
import { classify, extract, indicatorCategory, type Row } from "./ioc";
import {
  eligible,
  sensitive,
  plan,
  lookup,
  defang,
  summary,
  sameCountry,
  inspect,
  additionalFileFacts,
  type Evidence,
  type Card,
} from "./providers";
import { Code } from "./ui";
import { EngineResults, UrlResults } from "./VirusResults";
import { analyzeUrl } from "./urlAnalysis";
import type { UrlCache } from "./providers";
import { sources, type Config, type Source } from "./config";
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

function CirclResult({ card, vt }: { card: Card; vt?: Evidence }) {
  const extra = additionalFileFacts(card.data || {}, vt);
  const score = extra["Trust score"];
  const source = extra.Source;
  delete extra["Trust score"];
  delete extra.Source;
  return (
    <div className="intelCircl" aria-live="polite">
      <div className="circlLine">
        <ProviderLink label={card.name} href={card.link} />
        <strong>
          {card.data
            ? "Known file"
            : card.status === "Loading"
              ? "Checking…"
              : card.status}
        </strong>
        {source && <span>{source}</span>}
        {score && (
          <span>
            Trust score · <b>{score}</b>
            {score === "50/100" && " (neutral)"}
          </span>
        )}
      </div>
      {Object.keys(extra).length > 0 && <Facts data={extra} />}
      {card.data && (
        <small>A known-file match alone cannot establish safety.</small>
      )}
    </div>
  );
}

function FileProfile({ data: d }: { data: Evidence }) {
  const names = d["Other names"]?.split("\n") || [];
  const signer = d.Signers?.split("\n")[0];
  const details: Evidence = {};
  for (const key of [
    "Verification result",
    "Signer certificate",
    "Signers",
    "Counter signers",
    "Company",
    "Copyright",
  ]) {
    if (d[key] && d[key] !== d["Digital signature"] && d[key] !== signer)
      details[key] = d[key];
  }
  return (
    <div className="intelProfile">
      <div className="profileGrid">
        <div>
          <small>File name · VirusTotal</small>
          <strong>{d["File name"] || "Unknown"}</strong>
          {d.Product && <span>{d.Product}</span>}
        </div>
        <div>
          <small>Digital signature · VirusTotal</small>
          <strong>{d["Digital signature"]}</strong>
          {signer && (
            <span>
              {["Signed", "Verified by provider"].includes(
                d["Digital signature"],
              )
                ? "Signed by"
                : "Reported signer"}{" "}
              <b>{signer}</b>
            </span>
          )}
          {d["Date signed"] && <span>Date signed · {d["Date signed"]}</span>}
        </div>
      </div>
      {d["Signer certificate"] && !/^valid$/i.test(d["Signer certificate"]) && (
        <p className="signerNote">
          Signer certificate · {d["Signer certificate"]}
        </p>
      )}
      {!!Object.keys(details).length && (
        <details>
          <summary>Signature &amp; file details</summary>
          <Facts data={details} />
        </details>
      )}
      {!!names.length && <Searchable label="Other names" items={names} />}
    </div>
  );
}

function AddressList({
  label,
  addresses,
}: {
  label: string;
  addresses: string[];
}) {
  if (!addresses.length) return null;
  return (
    <div>
      <small>{label}</small>
      <strong className="profileAddresses">
        {addresses.slice(0, 3).join("\n")}
      </strong>
      {addresses.length > 3 && (
        <details>
          <summary>
            {addresses.length - 3} more {addresses.length === 4 ? "IP" : "IPs"}
          </summary>
          <span className="profileAddresses">
            {addresses.slice(3).join("\n")}
          </span>
        </details>
      )}
    </div>
  );
}

function HostProfile({ cards }: { cards: Card[] }) {
  const get = (name: string) => cards.find((x) => x.name === name)?.data;
  const vt = get("VirusTotal · live") || {};
  const dns = get("Google Public DNS");
  const network = get("Host network · IPinfo");
  const registrant =
    vt["Registered organization"] || get("Registry RDAP")?.registrantOrg;
  const subject = vt["Certificate organization"];
  const current = [
    ...new Set(
      [dns?.A, dns?.AAAA].flatMap(
        (answer, i) =>
          answer
            ?.split("\n")
            .filter(
              (ip) =>
                /^[a-f0-9:.]+$/i.test(ip) &&
                classify(ip).type === (i ? "IPv6" : "IPv4"),
            ) || [],
      ),
    ),
  ];
  const historical =
    vt["Observed IPs"]?.split("\n").filter((ip) => !current.includes(ip)) || [];
  const certificate = vt["Certificate CN"];
  const issuer = vt["Certificate issuer"];
  const dates = [vt["Valid from"], vt["Valid until"]].map((x) =>
    x?.slice(0, 10),
  );
  if (
    !registrant &&
    !subject &&
    !issuer &&
    !certificate &&
    !current.length &&
    !historical.length
  )
    return null;
  return (
    <div className="intelProfile">
      <div className="profileGrid">
        <div>
          <small>
            {registrant
              ? "Registered organization · " +
                (vt["Registered organization"]
                  ? "VirusTotal WHOIS"
                  : "Registry RDAP")
              : subject
                ? "Certificate organization · VirusTotal"
                : "Registered organization"}
          </small>
          <strong>{registrant || subject || "Not disclosed"}</strong>
          {network?.address && (network["as name"] || network.asn) && (
            <span>
              Network ·{" "}
              <ProviderLink
                label="IPinfo"
                href={"https://ipinfo.io/" + network.address}
              />
              <br />
              {network["as name"] || network.asn} · {network.address}
            </span>
          )}
        </div>
        {(certificate || issuer || subject) && (
          <div>
            <small>TLS certificate · VirusTotal</small>
            {certificate && <strong>{certificate}</strong>}
            {registrant && subject && (
              <span>Subject organization · {subject}</span>
            )}
            {issuer && <span>Issuer · {issuer}</span>}
            {dates[0] && dates[1] && (
              <span>Validity · {dates.join(" – ")}</span>
            )}
            {vt["Certificate observed"] && (
              <span>Observed · {vt["Certificate observed"]}</span>
            )}
          </div>
        )}
        <AddressList label="Current IPs · Google DNS" addresses={current} />
        <AddressList
          label="Other observed IPs · VirusTotal"
          addresses={historical}
        />
      </div>
    </div>
  );
}

function Overview({
  cards,
  reports,
  isHost,
}: {
  cards: Card[];
  reports: Map<string, string>;
  isHost: boolean;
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
  const association = isHost
    ? undefined
    : (get("VirusTotal · live") || get("VirusTotal · supplied report"))?.data;
  const live = cards
    .filter((x) => x.name.endsWith(" · live") && !x.target)
    .map((card) => ({
      ...card,
      name: card.name.split(" · ")[0],
    }));
  const standalone = [...reports].filter(([name]) => {
    if (name === "VirusTotal" && cards.some((x) => x.target)) return false;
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
          ) : data["Engine results"] ? (
            <strong>{data["Engine results"]}</strong>
          ) : data["Abuse confidence"] ? (
            <>
              <strong>{data["Abuse confidence"]} abuse confidence</strong>
              <span>
                {data.Reports} {data.Reports === "1" ? "report" : "reports"} ·{" "}
                {data["Report window"]}
              </span>
            </>
          ) : (
            <EngineResults data={data} />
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

function Assessment({
  result,
  heading,
}: {
  result: ReturnType<typeof verdict>;
  heading?: string;
}) {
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
      data-policy={heading?.startsWith("Limited") ? "limited" : undefined}
      role="status"
      aria-atomic="true"
    >
      <Icon aria-hidden />
      <div>
        <h3>{heading || result.label}</h3>
        <p>{result.reason}</p>
        {result.note && <small>{result.note}</small>}
      </div>
    </div>
  );
}

function Source({ card: x, report }: { card: Card; report?: string }) {
  const credit = x.name.endsWith("IPinfo") && x.data?.dataset;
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
          {x.name === "Stop Forum Spam" && (
            <p>
              Community reports cover forum and blog activity.{" "}
              <a
                href="https://www.stopforumspam.com/license"
                rel="noreferrer noopener"
                target="_blank"
              >
                Stop Forum Spam license
              </a>
            </p>
          )}
          {x.data && <Facts data={x.data} />}
          {x.link && !credit && !report && (
            <a href={x.link} rel="noreferrer noopener" target="_blank">
              {x.name === "DB-IP Lite"
                ? "IP Geolocation by DB-IP"
                : x.name.endsWith("IPinfo")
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
  reset,
  team,
}: {
  c: Config;
  reset: () => void;
  team?: TeamData;
}) {
  const [pasted, setPasted] = useState("");
  const [gateway, setGateway] = useState("");
  const [headers, setHeaders] = useState<HeaderAnalysis>();
  const extras = useRef<HTMLDetailsElement>(null);
  const [value, setValue] = useState(""),
    [row, setRow] = useState<Row>(),
    [cards, setCards] = useState<Card[]>([]),
    [choices, setChoices] = useState<Row[]>([]),
    [error, setError] = useState("");
  const [attached, setAttached] = useState<ReturnType<typeof parseReport>>();
  const raw = value.trim();
  const preview = /^h(?:tt|xx)ps?(?::|\[:\])/i.test(raw)
    ? classify(raw)
    : undefined;
  const scopeHint =
    preview?.type === "URL" && eligible(preview) && c.vtLive
      ? analyzeUrl(preview)
      : undefined;
  const cache = useRef<UrlCache>(new Map());
  const sender = raw.includes("@") ? classify(raw) : undefined;
  const emailInput = sender?.type === "Email";
  const ref = useRef<AbortController | null>(null);
  // Settings can change while DNS is still waiting to start an IPinfo lookup.
  const enabled = (Object.keys(sources) as Source[])
    .filter((key) => c[key])
    .join(",");
  useLayoutEffect(() => {
    cache.current.clear();
    if (ref.current) clear();
    return () => ref.current?.abort();
  }, [enabled, team]);
  function clear() {
    ref.current?.abort();
    ref.current = null;
    setAttached(undefined);
    setHeaders(undefined);
    setCards([]);
    setRow(undefined);
    setError("");
    setChoices([]);
  }
  function analyze(x?: Row) {
    clear();
    if (!x) {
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
      const candidate = sender ?? classify(raw);
      if (
        candidate.type !== "Invalid" &&
        !/[,;](?:https?|hxxps?)(?::|\[:\])/i.test(raw)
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
          return setError(
            "Enter one IP, Domain/URL, file hash or sender email.",
          );
        setChoices(rows);
        return;
      }
    }
    if (x.type === "Email" && pasted.trim()) {
      const parsed = analyzeHeaders(pasted, x.value, gateway);
      if (parsed.error) {
        if (extras.current) extras.current.open = true;
        setError(parsed.error);
        return;
      }
      setHeaders(parsed);
    }
    if (extras.current) extras.current.open = false;
    const ctrl = new AbortController();
    ref.current = ctrl;
    setRow(x);
    const plans = plan(x, c, cache.current);
    setCards(
      plans.map(({ name, status, link, target }) => ({
        name,
        status,
        link,
        target,
      })),
    );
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
  const fileData = cards.find(
    (x) => x.name === "VirusTotal · live" && x.data?.["Digital signature"],
  )?.data;
  const isHost =
    !!row &&
    !attached &&
    (row.type === "Domain" ||
      (row.type === "URL" &&
        !!row.host &&
        classify(row.host).type === "Domain"));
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
  const result = row && verdict(row, cards, headers, team?.get(row.value));
  const emailResult = row?.type === "Email";
  const heading =
    emailResult && result?.label === "Unknown"
      ? cards
          .find((x) => x.name === "Google Public DNS")
          ?.data?.["Spoofing protection"]?.startsWith("Limited")
        ? "Limited spoofing protection"
        : cards.find((x) => x.name === "Sender domain")?.data?.Provider
          ? "Recognized email provider"
          : "Sender unverified"
      : undefined;
  const safeReport = restricted
    ? defang(indicator!) +
      " · Sensitive details omitted" +
      report.slice(report.indexOf("\n"))
    : report;
  const reports = new Map<string, string>();
  const circl = cards.find((x) => x.name === "CIRCL hashlookup");
  const checks: Card[] = [];
  for (const card of cards) {
    if (card === circl || card.target) continue;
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
  const notice = attached ? undefined : "intelDisclosure";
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
              if (e.key === "Enter" && !e.shiftKey && raw) {
                e.preventDefault();
                analyze();
              }
            }}
            aria-label="Indicator"
            aria-describedby={notice}
            value={value}
            onChange={(e) => {
              clear();
              setPasted("");
              setGateway("");
              if (extras.current) extras.current.open = false;
              setValue(e.target.value);
            }}
            placeholder="Enter an IP, Domain/URL, file hash or sender email"
          />
          <div className="row">
            <button
              className="primary"
              aria-describedby={notice}
              disabled={!raw}
              onClick={() => analyze()}
            >
              <Search />
              Analyze
            </button>
            <button
              onClick={() => {
                clear();
                cache.current.clear();
                reset();
              }}
            >
              Reset
            </button>
          </div>
        </div>
        {emailInput && (
          <details className="mailExtras" ref={extras}>
            <summary>
              Email headers{" "}
              <span>
                {pasted.trim() ? "Added · edit or remove" : "Optional"}
              </span>
            </summary>
            <small>
              Paste the original headers only. They stay in this tab. Check a
              reported relay separately to share just its public IP.
            </small>
            <textarea
              aria-label="Email headers"
              value={pasted}
              spellCheck={false}
              autoComplete="off"
              placeholder="From, Reply-To, Received, Authentication-Results…"
              onChange={(e) => {
                clear();
                setPasted(e.target.value);
              }}
            />
            <div className="row">
              <label>
                Receiving gateway ID (optional)
                <input
                  maxLength={253}
                  placeholder="Filter by authentication service ID"
                  value={gateway}
                  autoComplete="off"
                  spellCheck={false}
                  onChange={(e) => {
                    clear();
                    setGateway(e.target.value);
                  }}
                />
              </label>
              <button
                onClick={() => {
                  clear();
                  setGateway("");
                  setPasted("");
                  if (extras.current) extras.current.open = false;
                }}
              >
                Remove headers
              </button>
            </div>
          </details>
        )}
        {notice && (
          <small className="ipDisclosure" id={notice}>
            {emailInput &&
              c.forumSpam &&
              eligible(sender) &&
              "Stop Forum Spam receives a hash of the full address. "}
            {scopeHint &&
              (scopeHint.scope.kind === "Full URL"
                ? "VirusTotal may publish the full URL and related lookups. "
                : scopeHint.scope.kind === "Sanitized URL"
                  ? "VirusTotal may publish the sanitized URL and related lookups. "
                  : "Only public hostnames and eligible destinations go to VirusTotal. ")}
            {!scopeHint &&
              c.vtLive &&
              choices.some((x) => x.type === "URL") &&
              "VirusTotal may publish public URLs and related lookups. "}
            Change or disable lookup sources in <a href="#settings">Settings</a>
            .
          </small>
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
              <h2>
                {row.type === "Email"
                  ? "Sender assessment"
                  : "Investigation summary"}
              </h2>
              <span>
                {row.type === "Email"
                  ? defang(row.host!)
                  : indicatorCategory(row.type) + " · " + defang(indicator!)}
              </span>
            </div>
            <Assessment result={result} heading={heading} />
            {headers && <MailHeaders info={headers} c={c} />}
            {emailResult && team && (
              <p className="teamMatch">
                Team history · {teamSummary(team, row.value)}
              </p>
            )}
            {cards.some((x) => x.target) && <UrlResults cards={cards} />}
            {row.type === "Email" ? (
              eligible(row) && (
                <SenderOverview
                  key={row.host}
                  cards={cards}
                  reports={reports}
                  history={teamSummary(team, row.value)}
                />
              )
            ) : (
              <Overview cards={cards} reports={reports} isHost={isHost} />
            )}
            {fileData && <FileProfile key={row.value} data={fileData} />}
            {circl && <CirclResult card={circl} vt={fileData} />}
            {isHost && <HostProfile key={row.value} cards={cards} />}
            {report
              .split("\n")
              .filter((x) => x.startsWith("Sources disagree"))
              .map((x) => (
                <p key={x}>{x}</p>
              ))}
            {row.type !== "Email" &&
              !fileData &&
              (!row.type.startsWith("IP") || row.scope !== "Public") &&
              (row.type === "URL" || row.type === "Domain" ? (
                <details>
                  <summary>{indicatorCategory(row.type)} details</summary>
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
function SenderOverview({
  cards,
  reports,
  history,
}: {
  cards: Card[];
  reports: Map<string, string>;
  history: string;
}) {
  const find = (name: string) => cards.find((c) => c.name === name);
  const vt = find("VirusTotal · live"),
    rdap = find("Registry RDAP"),
    host = find("Host network · IPinfo"),
    abuse = find("Host IP · AbuseIPDB"),
    local = find("Sender domain"),
    dns = find("Google Public DNS"),
    urls = find("URL history"),
    certs = find("Cert Spotter"),
    disposable = find("Disposable Email Domains");
  const status = (card?: Card) =>
    !card
      ? "Disabled"
      : card.status === "Loading"
        ? "Checking…"
        : card.status === "Retrieved" || card.status === "Use ICANN Lookup"
          ? "Not reported"
          : card.status;
  const reg = rdap?.data?.registration
    ? rdap
    : vt?.data?.registration
      ? vt
      : rdap;
  const age = reg?.data?.["Age (days)"];
  const date = reg?.data?.registration?.slice(0, 10);
  const company =
    rdap?.data?.registrantOrg || vt?.data?.["Registered organization"];
  const address = host?.data?.address || abuse?.data?.address;
  const ips = [dns?.data?.A, dns?.data?.AAAA]
    .filter((v) => v && v !== "Unavailable")
    .join("\n");
  const ratio = vt?.data?.["Malicious engines"];
  const rep = ratio
    ? ratio +
      " malicious" +
      (parseInt(vt?.data?.["Suspicious engines"] || "0") > 0
        ? " · " + vt?.data?.["Suspicious engines"] + " suspicious"
        : "")
    : vt?.data?.["Engine results"] || status(vt);
  const score = abuse?.data?.["Abuse confidence"];
  const network = [
    host?.data?.["as name"] || host?.data?.asn,
    host?.data?.country,
  ]
    .filter(Boolean)
    .join(" · ");
  const profile = disposable?.data?.["Disposable email"]?.startsWith("Listed")
    ? "Disposable domain"
    : local?.data?.["Provider type"];
  const companyName = local?.data?.Provider;
  const provider = [companyName, local?.data?.["Provider country"]]
    .filter(Boolean)
    .join(" · ");
  const policy = dns?.data?.["Spoofing protection"];
  const user = local?.data?.Username;
  const forum = find("Stop Forum Spam"),
    localList = find("Sefinek");
  const forumState =
    forum?.data?.Lookup === "Reported"
      ? forum.data.Reports +
        (forum.data.Reports === "1" ? " report" : " reports") +
        (forum.data["Last seen"]
          ? " · last seen " + forum.data["Last seen"]
          : "")
      : status(forum);
  const listState = localList?.data?.Freshness
    ? localList.data.Lookup === "Listed"
      ? "Historical match"
      : "Outdated snapshot"
    : localList?.data?.Lookup === "No match in this snapshot"
      ? "Not listed"
      : status(localList);
  const checks = [
    ["Stop Forum Spam", forumState],
    [
      "Sefinek",
      listState +
        (localList?.data?.["Last synced"]
          ? " · synced " + localList.data["Last synced"].slice(0, 10)
          : ""),
    ],
    ["Team history", history],
    ["Provider", provider || "Not identified"],
    ...["Username", "Username impersonation", "Domain similarity"].map((k) => [
      k,
      local?.data?.[k] || status(local),
    ]),
    ...["Domain existence", "Mail infrastructure", "Spoofing protection"].map(
      (k) => [k, dns?.data?.[k] || status(dns)],
    ),
    [
      "URL history",
      [
        urls?.data?.["URL history"] || status(urls),
        urls?.data?.Freshness,
        urls?.data?.["Last reported"],
      ]
        .filter(Boolean)
        .join(" · "),
    ],
    [
      "Campaign tags",
      urls?.data?.Tags ||
        find("TweetFeed · domain")?.data?.["Reported tags"] ||
        "None reported",
    ],
    ["Certificate history", certs?.data?.["Validity periods"] || status(certs)],
    [
      "VirusTotal certificate",
      [
        vt?.data?.["Certificate CN"],
        vt?.data?.["Certificate issuer"],
        vt?.data?.["Certificate observed"],
      ]
        .filter(Boolean)
        .join(" · ") || status(vt),
    ],
    ["VirusTotal", rep],
    ...["HaGeZi TIF Mini", "TweetFeed · domain"].map((name) => [
      name,
      status(find(name)),
    ]),
    [
      "Registration",
      date
        ? date +
          (age !== undefined ? " · " + age + " days" : "") +
          " · " +
          (reg === vt ? "VirusTotal" : "RDAP")
        : status(reg),
    ],
    [
      "Registered organization",
      company || (!rdap?.data && !vt?.data ? status(rdap) : "Not disclosed"),
    ],
    [
      "Disposable email",
      disposable?.data?.["Disposable email"] || status(disposable),
    ],
    [
      "Domain IPs",
      ips
        ? ips.split("\n").join(", ")
        : dns?.data?.A === "Unavailable" || dns?.data?.AAAA === "Unavailable"
          ? "Unavailable"
          : dns?.data
            ? "No public address"
            : status(dns),
    ],
    ...["MX", "SPF", "DMARC"].map((name) => [
      name,
      dns?.data?.[name] || status(dns),
    ]),
    ["IPinfo", network || status(host)],
    [
      "AbuseIPDB",
      score
        ? score + " · " + abuse?.data?.Reports + " reports · " + address
        : status(abuse),
    ],
    ...["Brand impersonation", "Suspicious characters", "Provider type"].map(
      (name) => [name, local?.data?.[name] || status(local)],
    ),
  ];
  return (
    <>
      <div
        className="exactAddress"
        role="group"
        aria-label="Exact email address checks"
      >
        <strong>Exact address</strong>
        <div data-hit={forum?.data?.Lookup === "Reported"}>
          <ProviderLink label="Stop Forum Spam" href={forum?.link} />{" "}
          <span>{forumState}</span>
        </div>
        <div data-hit={localList?.data?.Lookup === "Listed"}>
          <ProviderLink label="Sefinek" href={localList?.link} />{" "}
          <span>{listState}</span>
        </div>
      </div>
      <div className="intelOverview emailOverview">
        <div className="intelVirus">
          <h3>
            <ProviderLink label="VirusTotal" href={reports.get("VirusTotal")} />
          </h3>
          {ratio && vt?.data ? (
            <EngineResults data={vt.data} />
          ) : (
            <>
              <strong>{rep}</strong>
              <span>Domain reputation</span>
            </>
          )}
        </div>
        <div className="intelNetwork">
          <h3>
            <ProviderLink
              label={companyName ? "Email provider" : "Registration"}
              href={
                companyName
                  ? undefined
                  : reg === vt
                    ? reports.get("VirusTotal")
                    : rdap?.link
              }
            />
          </h3>
          <strong>{provider || date || status(reg)}</strong>
          <span>
            {!provider && age !== undefined ? age + " days · " : ""}
            {provider ? profile : company || profile || status(local)}
          </span>
        </div>
        <div className="intelAbuse">
          <h3>
            <ProviderLink label="AbuseIPDB" href={abuse?.link} /> · Domain IP
          </h3>
          <strong>{score ? score + " abuse confidence" : status(abuse)}</strong>
          <span>
            {address && <ProviderLink label={address} href={host?.link} />}
            {network && " · " + network}
          </span>
        </div>
      </div>
      <div className="mailPolicy">
        {["Username", "SPF", "DMARC", "Protection", "MX", "URL history"].map(
          (k) => {
            const val =
              k === "Username"
                ? user || status(local)
                : k === "Protection"
                  ? policy?.split(" · ")[0] || status(dns)
                  : k === "URL history"
                    ? urls?.data?.Freshness
                      ? "Historical match"
                      : urls?.data?.["URL history"] || status(urls)
                    : dns?.data?.[k] || status(dns);
            return (
              <div key={k}>
                <b>{k}</b>
                <span title={val}>
                  {k === "MX" && val.includes(", ")
                    ? val.split(", ").length + " mail servers"
                    : val}
                </span>
              </div>
            );
          },
        )}
      </div>
      <details className="emailChecks">
        <summary>All sender checks · {checks.length}</summary>
        <ul>
          {checks.map(([label, val]) => (
            <li data-email-check key={label}>
              <span>{label}</span>
              <strong>{val}</strong>
            </li>
          ))}
        </ul>
        <small>
          These lists cover reported activity. A missing report cannot verify a
          sender. DNS describes published policies. MX handles incoming mail.
          The domain IP may be shared. Provider country describes the service.
          Certificate history covers recent unexpired records.{" "}
          {certs?.link && (
            <a
              href={
                "https://crt.sh/?q=" +
                new URL(certs.link).searchParams.get("domain")
              }
              rel="noreferrer noopener"
              target="_blank"
            >
              Full history on crt.sh
            </a>
          )}{" "}
          <a href="#settings">Manage team history</a>
        </small>
      </details>
    </>
  );
}
