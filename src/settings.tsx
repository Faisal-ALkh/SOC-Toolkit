import { Database, Globe } from "lucide-react";
import { sources, type Source, type Config } from "./config";
import { Toggle } from "./ui";
import { useLayoutEffect, useRef, useState } from "react";
import { teamIndex, type TeamData } from "./teamIntel";

type Props = {
  c: Config;
  patch: (x: Partial<Config>) => void;
  team?: TeamData;
  setTeam: (v?: TeamData) => void;
};
export function Settings({ c, patch, team, setTeam }: Props) {
  const [error, setError] = useState("");
  const seq = useRef(0);
  useLayoutEffect(
    () => () => {
      seq.current++;
    },
    [],
  );
  async function loadTeam(file: File) {
    const request = ++seq.current;
    setError("");
    try {
      if (file.size > 5000000) throw Error("Use a file under 5 MB.");
      const text = await file.text();
      if (request === seq.current) setTeam(teamIndex(text));
    } catch (e) {
      if (request === seq.current)
        setError(
          e instanceof Error ? e.message : "Could not read this export.",
        );
    }
  }
  const list = (names: Source[]) => (
    <div className="grid sm:grid-cols-2 gap-x-6 gap-y-2 mt-3">
      {names.map((name) => (
        <Toggle
          key={name}
          label={sources[name]}
          value={c[name]}
          set={(value) => patch({ [name]: value })}
        />
      ))}
    </div>
  );
  return (
    <>
      <section>
        <h2>
          <Database />
          Local checks
        </h2>
        <p>
          These checks compare indicators in your browser using lists from this
          site.
        </p>
        {list([
          "ipinfo",
          "database",
          "ipsum",
          "domainLists",
          "disposable",
          "mailboxList",
          "urlLists",
          "hashLists",
        ])}
      </section>
      <section>
        <h2>
          <Globe />
          Live lookups
        </h2>
        <p>
          VirusTotal queries for public IPs, domains, URLs, embedded
          destinations and file hashes can trigger scanning and appear in its
          public dataset. Cloudflare handles these checks and sends public IPs
          to AbuseIPDB and IPinfo. GeoJS can receive public IPs, Google can
          receive IPs or hostnames, and registries can receive domains. With DNS
          and live IPinfo enabled, IPinfo checks the first public IP resolved
          for a hostname. CIRCL checks MD5, SHA-1 and SHA-256 hashes against
          known files. URL checks remove recognized sensitive fields or use only
          the host. Automatic filtering may miss private data. Keep confidential
          links out of live lookups. Files stay local. Stop Forum Spam receives
          an MD5 hash of the complete address through Cloudflare. This hash can
          identify the address. Sefinek checks run in the browser. Enabled
          sources can receive the domain and its first resolved public IP.
          AbuseIPDB checks that IP when DNS is enabled. Cert Spotter receives
          the sender domain. Headers stay local. Checking a reported relay IP
          separately sends only that IP to enabled IP services.
        </p>
        {list([
          "vtLive",
          "circlLive",
          "abuseLive",
          "ipinfoLive",
          "geo",
          "dns",
          "rdap",
          "certs",
          "forumSpam",
        ])}
      </section>
      <section className="teamImport">
        <details open={!!team || !!error}>
          <summary>Team sender history {team && " · " + team.size}</summary>
          <p>
            Match a sender against an authorized Defender EmailEvents CSV, MISP
            JSON or SIEM CSV. Up to 5 MB. Records stay in this tab until Clear
            All or reload.
          </p>
          <p>
            For a SIEM export, use a sender or email column. Optional columns
            include date, verdict, action and campaign. A match alone does not
            prove who sent the message.
          </p>
          <label>
            Local sender export
            <input
              type="file"
              accept=".csv,.json"
              onChange={(e) => {
                const f = e.currentTarget.files?.[0];
                e.currentTarget.value = "";
                if (f) void loadTeam(f);
              }}
            />
          </label>
          {error && <p role="alert">{error}</p>}
          {team && (
            <div className="row">
              <span role="status">
                {team.size} {team.size === 1 ? "address" : "addresses"} loaded
              </span>
              <button
                onClick={() => {
                  seq.current++;
                  setError("");
                  setTeam();
                }}
              >
                Remove history
              </button>
            </div>
          )}
        </details>
      </section>
    </>
  );
}
