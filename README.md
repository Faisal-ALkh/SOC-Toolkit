# SOC Toolkit

[Open SOC Toolkit](https://faisal-alkh.github.io/SOC-Toolkit/) · [Deployment history](https://github.com/Faisal-ALkh/SOC-Toolkit/actions/workflows/pages.yml)

A static React and TypeScript workbench for reviewing indicators, generating Splunk SPL and Kibana KQL, and decoding text. The browser handles extraction, query generation and decoding. No analyst account, SIEM connection, application server or provider key is required for these operations. The toolkit produces query text. Analysts decide where and when to execute it.

## Run locally

Use Node.js 24 and npm from the project root.

```sh
npm ci
npm run dev
```

Open the development server at `/SOC-Toolkit/`. Use a recent browser with Web Workers, `AbortSignal.any`, `AbortSignal.timeout` and `Intl.supportedValuesOf`. The app bundles Tailwind CSS, Inter, Lucide icons and the public suffix data in `tldts`. Vite development tooling is local. Deploy only the production build.

```sh
npm run lint
npm test
npm run build
npx playwright install chromium
npm run e2e
npx vite preview
```

For a deployed-site check, run `SOC_LIVE=1 npm run e2e` from a POSIX shell. In PowerShell, set `$env:SOC_LIVE="1"` before running `npm run e2e` and remove the variable afterward. This exercises the public Pages build with synthetic data. Provider fixtures intercept external requests during intelligence tests.

On a clean Linux runner use `npx playwright install --with-deps chromium`. On Windows the tests use installed Microsoft Edge, so skip the Chromium download there. The build runs `tsc` before Vite and writes `dist/`. Leave port 4173 free for Playwright. Preview the printed local origin under `/SOC-Toolkit/`. Opening `dist/index.html` directly from disk bypasses the required project path and worker origin.

## Generate and review a sweep

1. Open **IOC Sweep Generator** with Alt+1. Paste one value per line for the least ambiguous input. For event text, enable **Mixed logs**. Supported local file extensions are TXT, LOG, CSV and JSON, up to 2,000,000 bytes. Use quoted CSV for fields containing commas. Valid URLs can themselves contain commas and semicolons.
2. Choose **Extract IOCs**. Review original lines, counts, ambiguous candidates and exclusions before generating. Hash length and hexadecimal syntax do not establish that a file exists. A dotted number can be a version. Hostnames derived from emails and URLs require separate inclusion.
3. Select a platform, direction and search mode. Choose **Fields** for mapped comparisons. **General** uses phrases whose behavior depends on tokenization and searchable fields. **Combined** includes both. Directional IP and subdomain searches still require field mappings to constrain their scope.
4. Set a time range, batch count and optional size cap. Generate the queries, then copy each batch into the matching product. Combined downloads separate queries with blank lines. The length warning is advisory. Check the limits of the destination environment.

**Example field mappings**

| Indicator | Splunk extraction examples | Elastic searchable field examples |
| --- | --- | --- |
| Source IP | `src_ip,src,source_ip` | `source.ip,client.ip` |
| Destination IP | `dest_ip,dest,destination_ip` | `destination.ip,server.ip` |
| Either direction | Leave Related empty for just the two directions | `related.ip` if appropriate |
| Domain | `domain,query,http_host` | `dns.question.name,url.domain,destination.domain,host.name` |
| URL | `url` | `url.full` |
| Email | `email` | `email.from.address` |
| File hash | `file_hash` or `md5`, `sha1`, `sha256`, `sha512` | `file.hash.md5`, `file.hash.sha1`, `file.hash.sha256`, `process.hash.sha256` or a configured SHA-512 field |

Enter comma-separated alternatives within a mapping. Check the actual Splunk extractions and Elastic data view. Some fields require custom indexing. Use keyword or IP mappings for exact values. Analyzed text can tokenize punctuation. An unindexed `event.original` cannot be searched. The toolkit cannot discover mapping types or leading-wildcard settings. Descendant matching adds a wildcard after a label boundary, for example `*.example.org`, alongside the apex. Enable it in KQL only when Kibana permits leading wildcards.

**Time and output example**

For two synthetic indicators, use **Both**, **Fields**, the default IP and domain mappings, a custom Asia/Riyadh interval from 15 December 2026 00:00 to 18 December 2026 00:00, and the Splunk Firewall preset with no sorting. The start is inclusive and the end exclusive.

```text
index=* earliest=1797282000 latest=1797541200
(src_ip="192.0.2.10" OR dest_ip="192.0.2.10" OR domain="example.org")
| table _time src_ip dest_ip action http_method uri request_id host _raw
```

```text
@timestamp >= "2026-12-14T21:00:00Z" AND @timestamp < "2026-12-17T21:00:00Z"
AND (source.ip: "192.0.2.10" OR destination.ip: "192.0.2.10" OR dns.question.name: "example.org")
```

Relative durations use elapsed seconds. The default freezes a common interval for every batch. **Moving now** reevaluates relative expressions at execution. Resolve repeated wall times with the earlier or later offset. Nonexistent local times are rejected. **Unrestricted** omits embedded time conditions. The Kibana Discover time picker can further narrow results. Splunk's `sort 0` avoids the default sort count cap and can be expensive. Other platform limits still apply. See [Splunk time modifiers](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.6/time-format-variables-and-modifiers/time-modifiers) and the [Elastic KQL reference](https://www.elastic.co/docs/reference/query-languages/kql).

## IOC Intelligence

Use Alt+2, enter an indicator and choose **Analyze**. Choose one candidate if the input contains multiple indicators. The app performs local classification and starts eligible, enabled requests together. Each card has independent status. An HTTP 429 indicates a quota limit. A missing report, authentication failure, timeout or unavailable response provides no detection count. Retrieval time describes the lookup. Source analysis dates may be unknown.

### Provider boundaries

| Provider | What the app can show | Access, quotas and reuse |
| --- | --- | --- |
| [IP data by IPinfo](https://ipinfo.io/) | Optional inline Lite lookup of one eligible public IP, with a direct report link. Country, continent, ASN, AS name and AS domain depend on the response. Lite does not promise city, region, hostnames, proxy status, alternate locations or anycast. | [Lite terms and limits](https://support.ipinfo.io/hc/en-us/articles/34121895556242-Legacy-Free-API-vs-IPinfo-Lite) describe unlimited free requests with attribution. Set a personal token in Settings for the [Bearer-authenticated endpoint](https://ipinfo.io/developers). Preserve attribution when sharing data. |
| [Google Public DNS](https://developers.google.com/speed/public-dns/docs/doh/json) | Up to five JSON GET requests for A, AAAA, MX, TXT and CNAME records of the selected hostname. No follow-up IP lookups. | No key. Google's [rate guidance](https://developers.google.com/speed/public-dns/docs/isp) lists 1,500 queries per second per IPv4 address or IPv6 /64. Shared networks can be throttled. Follow [service terms](https://developers.google.com/speed/public-dns/terms). |
| Registry RDAP | One GET for the registrable domain under .com, .net or .org. Other suffixes use an ICANN Lookup link. Registration events, status, nameservers, DNSSEC and contact fields depend on the registry response. | Public access without a token. Check the [IANA registry](https://data.iana.org/rdap/dns.json), [Verisign terms](https://www.verisign.com/legal-center/rdap-terms) and [Public Interest Registry notices](https://rdap.publicinterestregistry.org/rdap/domain/example.org). These services restrict bulk automation and unsolicited marketing. Throttling varies, with no guaranteed request allowance. |
| VirusTotal | Manual links for IPs, domains and MD5, SHA-1 or SHA-256 file reports. SHA-512 is local only. No inline engine counts, votes, file metadata, signature verification or URL verdicts. | The [Public API](https://docs.virustotal.com/reference/public-vs-premium-api) requires a key, permits 4 requests per minute and 500 per day, and restricts commercial use and business workflows. No key is accepted here. [Web searches](https://docs.virustotal.com/docs/searching) can cause scanning and inclusion in the provider dataset. No automated searches, submissions or uploads. |
| AbuseIPDB | Direct IP report link. No inline abuse score, comments, categories or report history. | The [v2 API](https://docs.abuseipdb.com/api/v2) requires a key. The free daily limits include 1,000 checks and 100 report-list requests. [Usage terms](https://www.abuseipdb.com/legal) restrict republication and redistribution. The app neither accepts a key nor republishes reports. |

A URL defaults to host analysis. Full public URL scope can offer a manual provider search for eligible values. It does not retrieve a full-URL verdict. No API identifier is treated as an undocumented GUI report ID. See the [VirusTotal URL identifier specification](https://docs.virustotal.com/reference/url). The browser never fetches a submitted URL. Sensitive URLs remain local apart from eligible hostname analysis. A registrant, registrar, hosting provider and website operator may all differ. IP metadata cannot establish a person's physical location. A signature with no available evidence remains unknown.

**What was checked.** An unauthenticated OPTIONS probe with the intended Pages origin and an authorization preflight returned HTTP 204 with the requested header allowed at IPinfo Lite. AbuseIPDB returned 405. VirusTotal returned 200 without an Allow-Origin response header. These probes describe the tested requests only. They establish neither authenticated access nor usage rights. DNS and RDAP use simple GET requests, which can still fail due to provider policy, network filtering, redirects or CORS. A server-side request to the .org registry returned its terms for example.org. Browser fixtures exercise the UI independently of live provider availability. Review provider terms before reuse, including any export or republication of individual records.

## Decode and clean text

Alt+3 opens **Base64 Decoder**. Auto detection is heuristic. Override the operation and character set when a string could be hexadecimal or Base64. PowerShell `-enc` and `-EncodedCommand` arguments use UTF-16LE. The decoder does not execute commands. Nested decoding stops after at most five layers. Compare the decoded and cleaned views before exporting. Removing NUL targets U+0000 and leaves literal `\x00` text alone. Sending extracted indicators to Sweep replaces that tool's input without invoking Intelligence.

## State and network checks

- The app keeps investigation state in memory. **Clear All** cancels active work and reloads saved preferences. Clear clipboard contents and downloaded files separately if needed.
- **Save preferences** writes `soc.preferences` to local storage. The allowlist covers theme, preferred SIEM, time zone, preset time range, batch count, decoder format, query formatting and provider switches. **Reset Settings** removes that entry. Keep custom mappings, index names, table choices and credentials session-only.
- Never place provider credentials in source, `VITE_*` variables, workflow secrets injected into frontend assets, URLs, logs or test fixtures. Use synthetic examples. Clear site storage before a manual test, inspect Network and Application in browser developer tools, and confirm that typing, opening tools, decoding and generating queries produce no external indicator requests.
- Validate that private and special-use IPs produce no provider lookups. With a synthetic public domain, inspect only enabled request destinations after Analyze. Reset during a request and check that a delayed response cannot repopulate the cards. Review downloads before sharing them.

## Deployment

The public repository [Faisal-ALkh/SOC-Toolkit](https://github.com/Faisal-ALkh/SOC-Toolkit) publishes the validated production build through GitHub Actions. To reproduce the deployment, follow these steps.

1. Place the project files at the root of that repository, including `.github/workflows/pages.yml` and `package-lock.json`. Exclude local dependencies, generated builds, test artifacts and credentials.
2. Under **Settings → Pages → Build and deployment**, select **GitHub Actions**. Push the reviewed source to `main` or manually run the workflow on that branch. See [GitHub Pages hosting](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages) and [custom workflows](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages).
3. Pull requests validate without deployment. On the designated repository's main branch, the workflow checks lint, unit tests, types, production build, asset paths and Chromium tests before uploading `dist/`. Only the deploy job receives Pages and identity-token write permissions.
4. Follow the deployment environment link only after success. Verify that JS, CSS, fonts and lazy worker bundles load under `/SOC-Toolkit/`. Refresh `#sweep`, `#intelligence` and `#decoder`, test a small sweep, and confirm that the address bar contains only the route name after navigation. Hash-based routing requires no Pages fallback server.

## Extend and test

- **New tool.** Add a React component under `src/`. Register its ID, title, description and Lucide icon in `pages` in `main.tsx`. Update the navigation, dashboard slices, keyboard indices and keyed reset wiring there. Use `useJob` in `ui.tsx` and a handler in `jobs.ts` for bounded expensive work. Keep investigative state inside the keyed component.
- **New provider.** First verify licensing, quotas, permitted disclosures, identifiers and browser support. Add a preference in `config.ts` and `settings.tsx`. Extend `plan` in `providers.ts` with a fixed trusted origin, the smallest validated input and an abortable existing-report GET. Add the exact origin to `connect-src` in `index.html` when needed. Keep unsupported services link-only. Render only documented fields. Add isolated success, malformed result, timeout, quota, cancellation and ineligible-input fixtures.
- **Query changes.** `ioc.ts` classifies and deduplicates. `time.ts` resolves bounds. `query.ts` batches the selected rows and applies platform-specific output rules. `Sweep.tsx` handles review and `codec.ts` handles byte and text operations. Keep mapping and preference validation in `config.ts`.
- **Validation scope.** Unit and browser tests use synthetic inputs. Generated strings must be checked against local field types and access rules in a separately authorized SIEM. Fixture results cannot establish actual provider data, licensing or live browser access.

## Verification report

TypeScript, ESLint and the production build passed on Windows with Node 24. All 33 unit tests and eight Playwright tests passed. Tests covered all requested batch sizes and slider positions, the Riyadh acceptance example, daylight-saving boundaries, keyboard navigation, a 375-pixel mobile viewport, clipboard fallback, CSV import, cancellation, storage and network behavior. A large-input regression initially timed out during automated text insertion. The revised browser test dispatches a synthetic paste event containing 10,000 domains and imports a separate TXT file with the same contents. For inputs over 50,000 characters, Sweep previews 5,000 characters and processes the entire input. No desktop clipboard contents were needed. npm audit reported zero known vulnerabilities among production dependencies at check time.

Headless Microsoft Edge retrieved A, AAAA, TXT and MX answers through Google Public DNS and registration records from Verisign and Public Interest Registry for example.com and example.org on the local production preview. No real IPinfo token was used. IPinfo behavior, provider errors, conflicts, late responses and quota handling were tested with isolated fixtures. VirusTotal and AbuseIPDB report pages were not tested as authenticated services. No generated searches ran inside Splunk or Kibana. The mobile checks used an emulated viewport. Safari, Firefox and physical mobile devices remain unverified.

The first [GitHub Actions build and deployment](https://github.com/Faisal-ALkh/SOC-Toolkit/actions/runs/51901154925) succeeded. All eight browser tests passed against the public site. Separate live checks confirmed direct refresh on all six routes, preference persistence and reset, IPv6 link destinations, CSV and JSON export, and Google Public DNS and registry RDAP responses for example.com, example.net and example.org. The first build used the browser’s default icon URL, which returned 404. The project now bundles the shield icon under the Pages base path.

Review the third-party notices in public/THIRD-PARTY-NOTICES.txt when distributing the build. The static archive contains the contents of dist/ and expects to be served at /SOC-Toolkit/. The source archive includes the workflow and tests. Neither archive includes local dependency folders, access credentials or test artifacts.
