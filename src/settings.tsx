import { Database, Globe } from "lucide-react";
import { sources, type Source, type Config } from "./config";
import { Toggle } from "./ui";

type Props = { c: Config; patch: (x: Partial<Config>) => void };
export function Settings({ c, patch }: Props) {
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
          VirusTotal queries for public IPs, hostnames and file hashes can
          trigger scanning and appear in its public dataset. Cloudflare handles
          these checks and sends public IPs to AbuseIPDB and IPinfo. GeoJS can
          receive public IPs, Google can receive IPs or hostnames, and
          registries can receive domains. With DNS and live IPinfo enabled,
          IPinfo checks the first public IP resolved for a hostname. CIRCL
          checks MD5, SHA-1 and SHA-256 hashes against known files. URL paths
          and files stay local. Sender checks keep the mailbox name in your
          browser. Enabled sources can receive the domain and its first resolved
          public IP. AbuseIPDB checks that IP when DNS is enabled.
        </p>
        {list([
          "vtLive",
          "circlLive",
          "abuseLive",
          "ipinfoLive",
          "geo",
          "dns",
          "rdap",
        ])}
      </section>
    </>
  );
}
