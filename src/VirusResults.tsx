import type { Evidence, Card } from "./providers";
import { defang } from "./providers";
import { ExternalLink, ChevronDown } from "lucide-react";

export function EngineResults({ data }: { data: Evidence }) {
  const red = parseInt(data["Malicious engines"], 10) > 0;
  const amber = parseInt(data["Suspicious engines"], 10) > 0;
  const date = data["Last analysis"]?.slice(0, 10);
  const groups = ["malicious", "suspicious"].filter(
    (kind) => data[kind + " vendors"],
  );
  return (
    <>
      <div className="engineScores">
        {data["Malicious engines"] && (
          <strong className={red ? "vtBad" : ""}>
            {data["Malicious engines"]} malicious
          </strong>
        )}
        {amber && (
          <strong className="vtWarning">
            {data["Suspicious engines"]} suspicious
          </strong>
        )}
        {date && <time dateTime={date}>{date}</time>}
      </div>
      {groups.length > 0 && (
        <details className="vendorList">
          <summary>
            Flagged vendors <ChevronDown aria-hidden />
          </summary>
          {groups.map((kind) => (
            <div key={kind}>
              <b className={kind === "malicious" ? "vtBad" : "vtWarning"}>
                {kind === "malicious" ? "Malicious" : "Suspicious"}
              </b>
              <span>{data[kind + " vendors"].split("\n").join(" · ")}</span>
            </div>
          ))}
        </details>
      )}
    </>
  );
}

export function UrlResults({ cards }: { cards: Card[] }) {
  return (
    <div className="urlResults intelOverview" aria-label="VirusTotal reports">
      <div className="intelVirus">
        <h3>VirusTotal</h3>
        {cards.map(
          ({ target, link, status, data }) =>
            target && (
              <div className="vtRow" key={target.value}>
                <div className="vtTarget">
                  {link ? (
                    <a
                      className="providerLink"
                      target="_blank"
                      rel="noreferrer noopener"
                      href={link}
                    >
                      {target.label} <ExternalLink aria-hidden />
                    </a>
                  ) : (
                    <b>{target.label}</b>
                  )}
                  <span title={defang(target.value)}>
                    {defang(target.value)}
                  </span>
                </div>
                {data?.["Malicious engines"] ? (
                  <EngineResults data={data} />
                ) : (
                  <span className="vtState">
                    {status === "Loading"
                      ? "Checking…"
                      : data?.["Engine results"] || status}
                  </span>
                )}
              </div>
            ),
        )}
      </div>
    </div>
  );
}
