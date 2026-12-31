import { useLayoutEffect, useRef, useState } from "react";
import type { HeaderAnalysis } from "./headers";
import { classify } from "./ioc";
import { eligible, plan, lookup, type Card } from "./providers";
import { EngineResults } from "./VirusResults";
import type { Config } from "./config";

function Relay({ ip, c }: { ip: string; c: Config }) {
  const [results, setResults] = useState<Card[]>();
  const controller = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => controller.current?.abort(), []);
  const row = classify(ip);
  if (!row.type.startsWith("IP") || !eligible(row)) return null;
  // Only a separate button can initiate reputation checks of the reported peer.
  const jobs = plan(row, c).filter(
    (p) =>
      p.get &&
      ["IPinfo", "VirusTotal · live", "AbuseIPDB · live"].includes(p.name),
  );
  function run() {
    const ctrl = new AbortController();
    controller.current = ctrl;
    setResults([]);
    void Promise.all(jobs.map((p) => lookup(p, ctrl))).then((cards) => {
      if (!ctrl.signal.aborted) setResults(cards);
    });
  }
  return (
    <div className="mailRelay">
      <span>
        Reported relay <b>{ip}</b>
      </span>
      {jobs.length === 0 ? (
        <small>IP lookups disabled</small>
      ) : !results ? (
        <button
          onClick={run}
          title="Send only this IP to enabled IPinfo, VirusTotal and AbuseIPDB sources"
        >
          Check relay IP
        </button>
      ) : !results.length ? (
        <small role="status">Checking…</small>
      ) : (
        results.map(({ name, data, status }) =>
          data?.["Malicious engines"] ? (
            <div key={name}>
              VirusTotal <EngineResults data={data} />
            </div>
          ) : (
            <span key={name}>
              {name.replace(" · live", "")}{" "}
              <b>
                {data?.["Abuse confidence"]
                  ? data["Abuse confidence"] + " abuse confidence"
                  : [data?.["as name"], data?.country]
                      .filter(Boolean)
                      .join(" · ") || status}
              </b>
            </span>
          ),
        )
      )}
    </div>
  );
}
export function MailHeaders({ info, c }: { info: HeaderAnalysis; c: Config }) {
  if (info.error) return <p role="alert">{info.error}</p>;
  const fields = [
    ["From", info.from],
    ["Reply-To", info.replyTo],
    ["Return-Path", info.returnPath],
    ["Reporting gateway", info.authservId],
  ];
  return (
    <div className="mailReport">
      <div className="mailAuth">
        <strong>Reported authentication</strong>
        {(["spf", "dkim", "dmarc"] as const).map((k) => (
          <span key={k} data-result={info[k]}>
            {k.toUpperCase()} <b>{info[k]}</b>
          </span>
        ))}
      </div>
      {info.sendingIp && <Relay ip={info.sendingIp} c={c} />}
      {info.warnings
        .filter((w) => w.includes("Reply-To"))
        .map((w) => (
          <p className="mailWarning" key={w}>
            {w}
          </p>
        ))}
      <details>
        <summary>
          Addresses and routing
          {info.warnings.length
            ? " · " + info.warnings.length + " to review"
            : ""}
        </summary>
        {info.warnings
          .filter((w) => !w.includes("Reply-To"))
          .map((w, i) => (
            <p key={i} className="mailWarning">
              {w}
            </p>
          ))}
        <dl>
          {fields.map(([k, v]) => (
            <div key={k}>
              <dt>{k}</dt>
              <dd>{v || "Not reported"}</dd>
            </div>
          ))}
        </dl>
        {info.hops.length > 0 && (
          <details>
            <summary>
              Reported route · newest first ({info.hops.length})
            </summary>
            <ol>
              {info.hops.map((h, i) => (
                <li key={i}>{h}</li>
              ))}
            </ol>
          </details>
        )}
        {info.notes.map((n, i) => (
          <small key={i}>{n}</small>
        ))}
      </details>
    </div>
  );
}
