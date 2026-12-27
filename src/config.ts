export const presets: Record<string, string> = {
  Firewall: "_time src_ip dest_ip action http_method uri request_id host _raw",
  Network:
    "_time src_ip dest_ip src_port dest_port protocol app bytes_in bytes_out",
  "Web Proxy": "_time url http_method status uri request_id user_agent",
  DNS: "_time src_ip query domain dest_ip",
  Windows: "_time host user EventCode process parent_process",
  EDR: "_time process parent_process CommandLine file_name file_hash",
  Authentication: "_time user src_ip host action",
  Custom: "",
};
export const fields: Record<string, string> = Object.fromEntries(
  "Event time|Source IP|Destination IP|Source port|Destination port|Action|Protocol|Application|HTTP method|HTTP status|Requested URL|Request URI|Request ID|Domain|DNS query|User agent|Username|Host|Source hostname|Destination hostname|Firewall rule|Event ID|Process|Parent process|Command line|Filename|Hash|Bytes in|Bytes out|Index|Source|Sourcetype|Raw event"
    .split("|")
    .map((x, i) => [
      x,
      "_time src_ip dest_ip src_port dest_port action protocol app http_method status url uri request_id domain query user_agent user host src_host dest_host rule EventCode process parent_process CommandLine file_name file_hash bytes_in bytes_out index source sourcetype _raw".split(
        " ",
      )[i],
    ]),
);
export const ranges = [
  "15m",
  "1h",
  "6h",
  "12h",
  "24h",
  "3d",
  "7d",
  "30d",
  "90d",
  "Custom",
  "Start until now",
  "Unrestricted",
];
export const defaults = {
  theme: "Dark",
  siem: "Both",
  zone: "Asia/Riyadh",
  range: "24h",
  count: 1,
  format: "Auto",
  layout: "Formatted",
  dns: true,
  rdap: true,
  geo: true,
  database: true,
  ipinfo: true,
  ipsum: true,
  domainLists: true,
  urlLists: true,
  hashLists: true,
  index: "*",
  stamp: "@timestamp",
  threshold: 10000,
  table: false,
  sort: "None",
  preset: "Firewall",
  presets,
  fields,
  Splunk: {
    Source: "src_ip",
    Destination: "dest_ip",
    Related: "",
    Domain: "domain",
    URL: "url",
    Email: "email",
    MD5: "md5",
    "SHA-1": "sha1",
    "SHA-256": "sha256",
    "SHA-512": "sha512",
  } as Record<string, string>,
  Elastic: {
    Source: "source.ip",
    Destination: "destination.ip",
    Related: "",
    Domain: "dns.question.name",
    URL: "url.full",
    Email: "email.from.address",
    MD5: "file.hash.md5",
    "SHA-1": "file.hash.sha1",
    "SHA-256": "file.hash.sha256",
    "SHA-512": "file.hash.sha512",
  } as Record<string, string>,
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
export const zones = [
  ...new Set(["UTC", "Asia/Riyadh", ...Intl.supportedValuesOf("timeZone")]),
];
export const choices = {
  theme: ["Dark", "Light"],
  siem: ["Both", "Splunk", "Elastic"],
  zone: zones,
  range: ranges.slice(0, 9),
  format: formats,
  layout: ["Formatted", "Compact"],
};
export function preferences(c: Config) {
  const {
    theme,
    siem,
    zone,
    range,
    count,
    format,
    layout,
    dns,
    rdap,
    geo,
    database,
    ipinfo,
    ipsum,
    domainLists,
    urlLists,
    hashLists,
  } = c;
  return {
    theme,
    siem,
    zone,
    range,
    count,
    format,
    layout,
    dns,
    rdap,
    geo,
    database,
    ipinfo,
    ipsum,
    domainLists,
    urlLists,
    hashLists,
  };
}
export function validate(s: string) {
  if (s.length > 4096) throw Error("Settings too large");
  const obj = JSON.parse(s);
  if (!obj || typeof obj !== "object" || Array.isArray(obj))
    throw Error("Invalid settings");
  // Older preferences used this value to disable time filters. Sweeps now always start untimed.
  if (obj.range === "Unrestricted") obj.range = defaults.range;
  // Ignore the retired provider switch in previously saved preferences.
  if (typeof obj.lite === "boolean") delete obj.lite;
  for (const [k, v] of Object.entries(obj)) {
    const list = choices[k as keyof typeof choices];
    if (
      !(Object.hasOwn(choices, k)
        ? list.includes(String(v)) && typeof v === "string"
        : k === "count"
          ? Number.isInteger(v) && Number(v) >= 1 && Number(v) <= 10
          : [
              "dns",
              "rdap",
              "geo",
              "database",
              "ipinfo",
              "ipsum",
              "domainLists",
              "urlLists",
              "hashLists",
            ].includes(k) && typeof v === "boolean")
    )
      throw Error("Invalid settings entry");
  }
  return { ...defaults, ...obj } as Config;
}
