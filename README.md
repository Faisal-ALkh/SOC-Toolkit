# SOC Toolkit

[Open SOC Toolkit](https://faisal-alkh.github.io/SOC-Toolkit/) · [Deployment history](https://github.com/Faisal-ALkh/SOC-Toolkit/actions/workflows/pages.yml)

A React and TypeScript workbench for reviewing indicators, generating Splunk SPL and Kibana KQL, and decoding text. The browser handles extraction, query generation and decoding. A Cloudflare Worker handles live VirusTotal, AbuseIPDB, CIRCL and IPinfo Lite lookups. Visitors need no account, provider key or SIEM connection. Analysts decide where and when to execute queries.

## Run locally

Use Node.js 24, Git with partial clone support and npm from the project root.

```sh
npm ci
npm run network-data
npm run dev
```

Open the development server at `/SOC-Toolkit/`. Use a recent browser with Web Workers, `AbortSignal.any`, `AbortSignal.timeout` and `Intl.DateTimeFormat`. The app bundles Tailwind CSS, Inter, Lucide icons and the public suffix data in `tldts`. Vite development tooling is local. Deploy only the production build.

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

1. Open **IOC Sweep Generator** with Alt+3. Paste all indicators into the same box, ideally one per line. Add more there and select **Extract IOCs** again. Enable **Mixed logs** for event text. Editing input clears previous results.
2. Use the type buttons to restrict a search to IPv4, IPv6, domains or another detected type. **All** includes private addresses and internal domains. Check ambiguous values and individual selections in **Review indicators**.
3. Select a SIEM and the number of searches, from 1 to 10. Splitting preserves order and distributes the selected indicators as evenly as possible. With fewer indicators than searches, only nonempty searches are produced.
4. Leave **Add time range** off to use the SIEM time picker. Otherwise choose a recent interval or enter a start on your device clock. Recent intervals are fixed at generation across split batches. A single batch uses a relative interval. Keep **Until now** checked for a moving end or clear it to choose an exclusive end. Specific dates use epoch seconds for Splunk and UTC for Elastic. The optional Elastic range uses @timestamp. The Discover time picker may narrow it further.
5. For Splunk, **Include results table** adds selected display columns after the search. Choose **Generate queries** and copy each complete query. Copy All groups separate batches for review.

With 192.0.2.10 and example.org the default [Splunk](https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.4/specify-time-ranges/specify-time-modifiers-in-your-search) search is

    index=* ("192.0.2.10" OR "example.org")

Every Splunk batch starts with `index=*`. This searches the non-internal indexes available to your role. Replace the wildcard with a narrower index name when appropriate. Time modifiers follow the index, and IOC terms stay grouped together. Copy and run each batch separately.

The corresponding [Kibana KQL](https://www.elastic.co/docs/reference/query-languages/kql) search is

    ("192.0.2.10" OR *example.org*)

Check the selected indexes, default searchable fields and tokenization before running the queries. Elastic domain patterns require leading wildcards and can match parts of unrelated hostnames. These searches can be expensive on large data sets.

## IOC Intelligence

The first result shows a verdict and the reason. Expand the source details for dates, coverage and evidence.

- **Malicious** means an exact match in the active Phishing.Database URL snapshot or ESET Research malware sample hashes, with no historical warning.
- **Suspicious** flags other list hits, including parent domains, historical matches and community reports, or positive detections or abuse confidence in a live or supplied report.
- **Unknown** means evidence is insufficient. No match, missing data, unsupported types and unavailable sources never establish safety.
- **Checking** appears while reputation evidence is pending. The verdict may update as more sources respond.


**Sender email** accepts plain or defanged addresses. The full address is never posted as text. Stop Forum Spam receives a deterministic MD5 digest of that address via Cloudflare. A digest can identify an address and should be treated as sensitive. Enabled sources check the public domain and can check its first resolved public IP. Expand **All sender checks** for the 29 fields covering domain reputation, registration, DNS, published policies, the provider, username clues, brand similarity, team history and network context. These checks cannot authenticate the sender or verify delivery of a message. Domain age and organization may be unavailable when the registry and VirusTotal lack data. A local copy of the [disposable domain list](https://github.com/disposable/disposable-email-domains) is included with its MIT license.

**Exact address** runs two independent checks after Analyze. The browser compares a SHA-256 digest with a daily snapshot of the [Sefinek list](https://github.com/sefinek/Blacklisted-Emails) distributed with its MIT license. The [Stop Forum Spam lookup](https://www.stopforumspam.com/usage) uses a POST request with the exact address hash to check forum and blog reports. See the [license](https://www.stopforumspam.com/license) and [privacy information](https://www.stopforumspam.com/gdpr). Both checks preserve case, dots and plus tags in the mailbox, and normalize the domain. Reports are signals for review. A miss has limited coverage. An address can be spoofed. Disable either source independently under Settings. The forum lookup uses its own Durable Object with a 30-per-minute cap and a conservative 20,000-per-day cap.

Published SPF and DMARC settings describe policy. They are separate from reported message authentication. The provider country is the service's country. A role alias or an unusual-looking username is a clue only. The sender view compares exact URL hosts locally using Phishing.Database and TweetFeed snapshots under **Full URL lists**. A match can involve a shared host. Community reports over 30 days old and outdated snapshots are historical context only. The optional [Cert Spotter](https://sslmate.com/help/reference/ct_search_api_v1) lookup receives the public sender domain, with up to four unexpired certificate validity periods shown from the first page. Older logs can be opened on crt.sh.

**Email headers** is closed by default after entering a sender. Paste only the header block. Parsing happens locally, and an optional gateway ID selects the first matching Authentication-Results field. Pasted reports can be forged. Check them against the trusted receiving system. The newest Received line may identify a public relay, which can differ from the origin. Only **Check relay IP** sends that address to enabled VirusTotal, IPinfo and AbuseIPDB services.

**Settings → Team sender history** accepts an authorized Microsoft Defender EmailEvents CSV, a MISP event or attribute JSON export, or CSV with sender or email and optional date, verdict, action and campaign columns. The limit is 5 MB and 50,000 rows. Records stay in this tab until replaced, removed, cleared or reloaded. The comparison preserves the local part, including case and plus tags, and normalizes domain case. A flagged record means the visible sender appeared in a flagged event or detection attribute. That address could have been spoofed. No team export or mailbox is uploaded.

Use Alt+1, enter an indicator and choose **Analyze**. Choosing one candidate from a list also starts a lookup. **Use public data only.** VirusTotal can scan queried indicators and add them to its public dataset. Never paste passwords, keys or confidential case details. To work locally, turn off all live sources in Settings before analyzing. The app performs local classification and starts eligible, enabled requests together. Each card has independent status. An HTTP 429 indicates a quota limit. A missing report, authentication failure, timeout or unavailable response provides no detection count. Retrieval time describes the lookup. Source analysis dates may be unknown.

Select a provider link beside its result to open the record in a new tab. You can also paste a single VirusTotal v3, AbuseIPDB v2 or IPinfo JSON report into the indicator box for local inspection. Pasted reports stay in the browser.

**Domains and URL hosts** show the registered organization when available, the TLS certificate subject, issuer and dates from VirusTotal, and current A and AAAA answers from Google DNS. Additional IPs observed by VirusTotal can be historical. With DNS and IPinfo enabled, the first eligible public address is checked with IPinfo for network context. A shared hosting network or certificate does not establish site ownership.

**File hashes** show the name, product, signature status, signer and signing date when VirusTotal supplies them. Expand **Signature & file details** for certificate chains, timestamp countersigners and version metadata. **Other names** starts closed and supports search. The Worker returns up to 100 alternate names within a 12,000-character limit and omits unsafe strings. Signing and certificate status are separate observations. Neither proves that a file is safe.

**Automatic checks** use the selected public indicator and enabled sources. IPinfo Lite checks the live service first. If it fails or takes more than four seconds, the app checks local ranges when enabled. The summary labels the source for each location. Country comes from IPinfo first, then GeoJS or DB-IP if unavailable. GeoJS provides city and region when its country agrees with the displayed country. Expand **Sources** to compare records, including any conflicting locations. DB-IP uses local range files. Network ownership and location do not affect the verdict. The three IPv4 feeds may overlap. Treat each listing as evidence tied to its source and date. Feed matches cannot substitute for VirusTotal engine verdicts or AbuseIPDB confidence scores.

### Provider boundaries

| Provider | What the app can show | Access, quotas and reuse |
| --- | --- | --- |
| [DB-IP Lite](https://db-ip.com/) | Country, ASN, network name and associated address range for IPv4 and IPv6. The browser searches a shared file from this site without transmitting the address. | The build converts [country](https://db-ip.com/db/download/ip-to-country-lite) and [ASN](https://db-ip.com/db/download/ip-to-asn-lite) CSVs to a compressed index, using the current or previous month. Redeploy to refresh it. Retain [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) attribution. |
| [GeoJS](https://www.geojs.io/docs/v1/endpoints/geo/) | One request with the selected eligible public IP. Estimated city, region, country and network depend on coverage. | Keyless public service subject to [GeoJS terms](https://www.geojs.io/tos/) and availability. |
| [IPsum](https://github.com/stamparm/ipsum) | The browser checks a public IPv4 address against a shared snapshot served by this site. The build fetches the published list from GitHub. No indicator is sent for this check. No match cannot establish safety. | Unlicense. Results show the snapshot date and flag data older than 72 hours. |
| [HaGeZi TIF Mini](https://github.com/hagezi/dns-blocklists) | Checks the hostname and parent domains up to the registrable domain, respecting private suffixes. | GPL-3.0. Original list and license are distributed unchanged. Older results are marked historical after the source refresh interval. |
| [TweetFeed](https://github.com/0xDanielLopez/TweetFeed) | Exact hostname, full URL, MD5 and SHA-256 matches in the annual community feed. Includes the latest report day and available tags. | CC0-1.0. Community reports can be inaccurate. |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Exact full URL matches from the active phishing list at collection time. | MIT. The source date uses the publisher's modification time when available and collection time otherwise. |
| [ESET Research](https://github.com/eset/malware-ioc) | Matches published sample MD5, SHA-1 and SHA-256 values from malware investigations. The source date is the repository revision date. | BSD-2-Clause. Only valid digests from the sample lists are indexed. |
| [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/) | The Worker checks a single MD5, SHA-1 or SHA-256 digest after Analyze. The result shows additional known-file context and suppresses matching VirusTotal names, aliases and product details. | CIRCL hashlookup (CC BY 4.0). A score of 50 is neutral. This score and the presence or absence of a record do not affect the verdict. |
| [IPinfo Lite live](https://ipinfo.io/lite) | The browser sends one public IPv4 or IPv6 address to the toolkit's Cloudflare Worker. It requests country, continent, ASN, network operator and AS domain from IPinfo Lite. | The [Lite API](https://ipinfo.io/developers) offers unlimited requests. Worker limits still apply. IP data by [IPinfo](https://ipinfo.io/), [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). Keep attribution and license when reusing the data. |
| [IPinfo Lite ranges](https://ipinfo.io/) | The browser looks up country, continent, ASN, organization and network in a dated file from this site. This check sends no IP to IPinfo. The CSV omits AS domain and city. | [IPinfo Lite license](https://ipinfo.io/lite), [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). Daily build checks the [Alice39s reduced CSV](https://github.com/Alice39s/ipinfo-csv-lite) and gzip checksums against the mirror's release manifest and converts the data to IPv4 and IPv6 indexes distributed under the same license. Checksums verify consistency with the mirror. The data has not been independently verified against an account-only upstream download. Retain date, attribution and license when reusing it. |
| [CINS Army](https://cinsscore.com/) | Exact IPv4 membership in the public suspicious activity list. The timestamp records collection by the build. | The source permits parsing and reuse of its [text list](https://cinsscore.com/list/ci-badguys.txt). The numerical CINS score is unavailable. |
| [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) | Exact IPv4 matches against historical botnet infrastructure. The records can be much older than the download. Check last online and latest observation before drawing conclusions. | [abuse.ch CC0 terms](https://abuse.ch/terms-of-use/). Feodo Tracker and AbuseIPDB are separate services. |
| [Google Public DNS](https://developers.google.com/speed/public-dns/docs/doh/json) | One PTR query for the selected eligible public IP or up to five JSON GET requests for A, AAAA, MX, TXT and CNAME records of the selected hostname. No follow-up IP lookups. | No key. Google's [rate guidance](https://developers.google.com/speed/public-dns/docs/isp) lists 1,500 queries per second per IPv4 address or IPv6 /64. Shared networks can be throttled. Follow [service terms](https://developers.google.com/speed/public-dns/terms). |
| Registry RDAP | One GET for the registrable domain under .com, .net or .org. Other suffixes use an ICANN Lookup link. Registration events, status, nameservers, DNSSEC and contact fields depend on the registry response. | Public access without a token. Check the [IANA registry](https://data.iana.org/rdap/dns.json), [Verisign terms](https://www.verisign.com/legal-center/rdap-terms) and [Public Interest Registry notices](https://rdap.publicinterestregistry.org/rdap/domain/example.org). These services restrict bulk automation and unsolicited marketing. Throttling varies, with no guaranteed request allowance. |
| VirusTotal | The Worker queries eligible public IPs, domain names, URL hosts and MD5, SHA-1 or SHA-256 file hashes by default. The summary shows engine counts, analysis date and available file or host details. SHA-512 stays local. | [Public API limits](https://docs.virustotal.com/reference/public-vs-premium-api) are 4 requests per minute and 500 per day across visitors. [Query disclosure](https://docs.virustotal.com/reference/ip-info) covers scanning and community visibility. [Service terms, section 3](https://cloud.google.com/terms/secops/service-terms) restrict public results and third-party access without specific rights. |
| AbuseIPDB | For eligible public IPs, the Worker retrieves the confidence score and number of reports over 90 days. | The [v2 check API](https://docs.abuseipdb.com/api/v2) has a shared account quota. [Usage terms](https://www.abuseipdb.com/legal) restrict public redistribution without permission. |

The daily build uses the same network-data command as local development. After three transient failures downloading the phishing list, the build can retain the previously published index for up to 48 hours from its source date. It validates the license, format, row count and date before reuse. Domain, URL and file hash lists can be disabled separately in Settings. The browser downloads shared files from this site and compares indicators locally. The TweetFeed and Phishing.Database indexes store SHA-256 digests of normalized indicators and flag data over 72 hours old. SHA-512 is identified locally only. A missing match never proves an indicator safe.

**Domain only** is the default for URLs. Select **Full public URL** for separate exact matches including the scheme and case-sensitive path after browser URL normalization. Sensitive addresses, including those with credentials, queries or fragments, skip full URL checks. Enabled DNS and registry services can receive the eligible hostname or registrable domain. No API identifier is treated as an undocumented GUI report ID. See the [VirusTotal URL identifier specification](https://docs.virustotal.com/reference/url). The browser never fetches a submitted URL. Sensitive URLs remain local apart from eligible hostname analysis. A registrant, registrar, hosting provider and website operator may all differ. IP metadata cannot establish a person's physical location. A signature with no available evidence remains unknown.

The site does not accept visitor API keys. When enabled, Stop Forum Spam receives the address digest described above. After Analyze, VirusTotal, AbuseIPDB, CIRCL and IPinfo via Cloudflare, GeoJS, reverse DNS and eligible domain lookups disclose the applicable IP, hostname or supported file hash to the enabled services. To keep all indicator checks in your browser, turn off every switch under **Settings → Live lookups** before analyzing. Local checks still download shared files from this site. External report links open only when selected. Provider access may fail due to quotas, network filtering, redirects or CORS. Check provider terms before reusing or sharing records.

## CyberChef

Alt+2 opens **CyberChef**, a local recipe workspace inspired by [GCHQ CyberChef](https://github.com/gchq/CyberChef). This toolkit implements a subset of operations independently. Search for an operation and add it to the recipe. Reorder, disable or remove steps to change the output. Auto Bake updates as you edit, or turn it off and select Bake. Auto detection is heuristic. Override the operation and character set when a string could be hexadecimal or Base64. PowerShell `-enc` and `-EncodedCommand` arguments use UTF-16LE. The decoder does not execute commands. Nested decoding stops after at most five layers. Check the input and output before exporting. Removing NUL targets U+0000 and leaves literal `\x00` text alone. Sending extracted indicators to Sweep replaces that tool's input without invoking Intelligence.

## State and network checks

- The app keeps investigation state in memory. **Clear All** cancels active work and clears tool inputs and results while retaining the current theme and source switches. Clear clipboard contents and downloaded files separately if needed.
- Settings changes last for the current page session. The app writes no preferences and honors previously disabled sources from older versions on load. A legacy opt-out for either GeoJS or IPinfo disables live IPinfo lookups on load.
- The Worker’s `/v1/circl` endpoint sends just the algorithm and digest to CIRCL, with no API credentials. It verifies the returned digest before forwarding selected fields. Only a confirmed miss for that hash is shown as **No match**. Other failures appear separately.
- The Worker’s `/v1/reputation` endpoint accepts a single normalized public IP, eligible hostname or supported file hash with its type and selected providers. It returns aggregate counts, scores, dates and provider status. For an IP, the Worker can also return an organization from VirusTotal WHOIS and a certificate common name and observation date. These fields use the existing response without contacting the investigated host. A certificate can be historical or shared. Its name does not establish ownership. The IPinfo card shows the network operator and country together. URL paths, query strings, files and complete logs are excluded.
- Live IPinfo requests use a plain-text POST to `https://soc-toolkit-backend.faisal-alkherayef.workers.dev/v1/ipinfo`. The body contains only the normalized public IP. The browser omits credentials and referrer, checks the returned IP against the request and displays only selected fields. The Worker uses its encrypted `IPINFO_API_KEY` secret to authenticate with IPinfo. GitHub Pages hosts the frontend separately.
- Never place provider credentials in source, `VITE_*` variables, workflow secrets injected into frontend assets, URLs, logs or test fixtures. Use synthetic examples. Clear site storage before a manual test, inspect Network and Application in browser developer tools, and confirm that typing, opening tools, decoding and generating queries produce no external indicator requests.
- Validate that private and special-use IPs produce no provider lookups. With a synthetic public domain, inspect only enabled request destinations after Analyze. Reset during a request and check that a delayed response cannot repopulate the cards. Review downloads before sharing them.

## Deployment

The public repository [Faisal-ALkh/SOC-Toolkit](https://github.com/Faisal-ALkh/SOC-Toolkit) publishes the validated production build through GitHub Actions. To reproduce the deployment, follow these steps.

1. Place the project files at the root of that repository, including `.github/workflows/pages.yml` and `package-lock.json`. Exclude local dependencies, generated builds, test artifacts and credentials.
2. Under **Settings → Pages → Build and deployment**, select **GitHub Actions**. Push the reviewed source to `main` or manually run the workflow on that branch. See [GitHub Pages hosting](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages) and [custom workflows](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages).
3. Pull requests validate without deployment. On the designated repository's main branch, the workflow checks lint, unit tests, types, production build, asset paths and Chromium tests before uploading `dist/`. Only the deploy job receives Pages and identity-token write permissions.
4. Follow the deployment environment link only after success. Verify that JS, CSS, fonts and lazy worker bundles load under `/SOC-Toolkit/`. Refresh `#sweep`, `#intelligence` and `#decoder`, test a small sweep, and confirm that the address bar contains only the route name after navigation. Hash-based routing requires no Pages fallback server.

Deploy [the backend](backend/cloudflare.mjs) separately with `wrangler deploy` from the project root. The [configuration](wrangler.toml) registers the SQLite-backed RateLimiter Durable Object and binds it to `RATE_LIMITER`. Keep the migration history when updating the Worker. A missing binding disables both reputation providers. Configure `IPINFO_API_KEY`, `VT_API_KEY` and `ABUSEIPDB_API_KEY` set as encrypted secrets for the applicable services. Verify redistribution rights for your intended audience before enabling each integration. A missing credential leaves the corresponding live source unavailable. The Worker accepts plain-text POSTs with the `https://faisal-alkh.github.io` origin. This limits browser access but does not authenticate clients. The Durable Object enforces a rolling 60-second window of four calls per distinct authorized VirusTotal credential and twelve calls for AbuseIPDB. Each VirusTotal slot also has a separate budget of 500 reservations per UTC day. With four distinct authorized secrets (`VT_API_KEY`, `VT_API_KEY2`, `VT_API_KEY3` and `VT_API_KEY4`), the Worker rotates after each reservation and skips unavailable or exhausted slots. The cursor persists across idle hours and UTC days. The combined budget is up to 16 per rolling minute and 2,000 per UTC day. Reservations include failed attempts. These counters cannot account for activity elsewhere or reconstruct usage before deployment. Duplicate and missing credentials add no capacity. The Worker suspends rejected credentials for an hour and respects provider-wide rate limits across all slots. An HTTP 429 pauses the whole provider without retrying the request. It stores only timestamps, quota counters and numeric slots for rate limiting. Diagnostics record the slot number and HTTP status without the key or indicator. Each Worker isolate also limits IPinfo to 120 calls and CIRCL to 60 calls per minute. The providers enforce account quotas. Visitors share those quotas and can exhaust them. Local development and forks fall back to local ranges by default. To self-host live lookups, change the Worker origin and the endpoint in `src/providers.ts` and `index.html`.

The workflow also requests a daily refresh at 05:37 UTC. If both DB-IP downloads fail on a scheduled run, the last published index may be reused for up to 95 days from the start of its edition month. An invalid or incomplete IPsum snapshot blocks the release. The previous deployment remains available. The CINS and Feodo snapshots are optional. When one is unavailable, other checks continue. Check the displayed data dates, especially if scheduled runs are paused.

## Extend and test

- **New tool.** Add a React component under `src/`. Register its ID, title, description and Lucide icon in `pages` in `main.tsx`. Update the navigation, dashboard slices, keyboard indices and keyed reset wiring there. Use `useJob` in `ui.tsx` and a handler in `jobs.ts` for bounded expensive work. Keep investigative state inside the keyed component.
- **New provider.** First verify licensing, quotas, permitted disclosures, identifiers and browser support. Add a source switch in `config.ts` and `settings.tsx`. Extend `plan` in `providers.ts` with a fixed trusted origin, the smallest validated input and an abortable existing-report GET. Add the exact origin to `connect-src` in `index.html` when needed. Keep unsupported services link-only. Render only documented fields. Add isolated success, malformed result, timeout, quota, cancellation and ineligible-input fixtures.
- **Query changes.** `ioc.ts` classifies and deduplicates. `time.ts` resolves bounds. `query.ts` batches the selected rows and applies platform-specific output rules. `Sweep.tsx` handles review and `codec.ts` handles byte and text operations.
- **Validation scope.** Unit and browser tests use synthetic inputs. Generated strings must be checked against local field types and access rules in a separately authorized SIEM. Fixture results cannot establish actual provider data, licensing or live browser access.

## Verification report

The Windows build passed TypeScript, ESLint, the unit and browser tests. Coverage includes opt-in time ranges, batch partitioning to 10,000 indicators, the Riyadh example, DST boundaries, keyboard navigation, an emulated 375-pixel viewport, clipboard fallback, pasted CSV, cancellation, storage and network behavior.

Live provider checks used public test addresses and example domains for IPinfo Lite, GeoJS, IPsum, Google Public DNS and registry RDAP. Browser tests use fixtures for live IPinfo responses, quota handling and supplied report fields. Local IPinfo Lite lookups use the matching IPv4 or IPv6 database from this site. The backend was checked with a public DNS address, an example domain and the SHA-256 digest of an empty file. Queries were checked as generated text only. Safari, Firefox and physical mobile devices remain unverified.

Review the third-party notices in public/THIRD-PARTY-NOTICES.txt when distributing the build. The static archive contains the contents of dist/ and expects to be served at /SOC-Toolkit/. The source archive includes the workflow and tests. Neither archive includes local dependency folders, access credentials or test artifacts.
