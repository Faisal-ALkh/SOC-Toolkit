export const fields: Record<string, string> = {
  "Event time": "_time",
  "Source IP": "src_ip",
  "Destination IP": "dest_ip",
  Action: "action",
  Host: "host",
  Username: "user",
  Domain: "domain",
  URL: "url",
  "Source port": "src_port",
  "Destination port": "dest_port",
  Protocol: "protocol",
  "HTTP method": "http_method",
  "HTTP status": "status",
  "DNS query": "query",
  "File hash": "file_hash",
  Filename: "file_name",
  Process: "process",
  "Raw event": "_raw",
};

export const sources = {
  ipinfo: "IPinfo ranges",
  database: "DB-IP Lite ranges",
  ipsum: "IPsum, CINS Army and Feodo Tracker",
  domainLists: "Domain lists",
  disposable: "Disposable email domains",
  mailboxList: "Sefinek · exact email",
  forumSpam: "Stop Forum Spam · exact email",
  urlLists: "Full URL lists",
  hashLists: "File hash lists",
  vtLive: "VirusTotal live",
  circlLive: "CIRCL hashlookup",
  abuseLive: "AbuseIPDB live",
  ipinfoLive: "IPinfo live",
  geo: "GeoJS location & ASN",
  dns: "Google Public DNS",
  rdap: "Registry RDAP",
  certs: "Cert Spotter · sender domains",
};
export type Source = keyof typeof sources;
export const defaults = {
  theme: "Dark",
  siem: "Both",
  count: 1,
  table: false,
  columns: ["_time", "src_ip", "dest_ip", "action", "host"],
  ...(Object.fromEntries(Object.keys(sources).map((k) => [k, true])) as Record<
    Source,
    boolean
  >),
};
export type Config = typeof defaults;
export const formats = [
  "Auto",
  "Base64",
  "Base64URL",
  "Hex",
  "URL",
  "Encode Base64",
  "Encode Base64URL",
  "Encode Hex",
];

// Keep previously disabled providers off. Retired settings never enter the workspace.
export function sessionDefaults(saved: string | null): Config {
  if (!saved || saved.length > 4096) return defaults;
  try {
    const old = JSON.parse(saved);
    if (!old || typeof old !== "object" || Array.isArray(old)) return defaults;
    const c = { ...defaults };
    for (const name of Object.keys(sources) as Source[])
      if (old[name] === false) c[name] = false;
    if (!c.ipinfo || !c.geo) c.ipinfoLive = false;
    if (!c.rdap || !c.dns || !c.domainLists) c.certs = false;
    if (!c.ipsum || !c.ipinfoLive || !c.database) {
      c.vtLive = false;
      c.abuseLive = false;
    }
    if (!c.hashLists || !c.domainLists || !c.dns || !c.rdap || old.vt === false)
      c.vtLive = false;
    if (old.abuse === false) c.abuseLive = false;
    if (!c.vtLive || old.circl === false) c.circlLive = false;
    if (!c.certs || !c.vtLive || !c.abuseLive) c.forumSpam = false;
    return c;
  } catch {
    return defaults;
  }
}
