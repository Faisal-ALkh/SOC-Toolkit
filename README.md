# SOC Toolkit

[Open SOC Toolkit](https://faisal-alkh.github.io/SOC-Toolkit/) · [Settings](https://faisal-alkh.github.io/SOC-Toolkit/#settings) · [Deployment history](https://github.com/Faisal-ALkh/SOC-Toolkit/actions/workflows/pages.yml)

Made by **Faisal.ALkherayef** for security analysts who want to check an indicator, decode suspicious text and prepare a SIEM search in one browser tab. The hosted toolkit requires no sign-in, personal API keys or SIEM connection.

| Tool | Shortcut | Try it |
| --- | --- | --- |
| [IOC Intelligence](https://faisal-alkh.github.io/SOC-Toolkit/#intelligence) | `Alt+1` | Enter `alerts[@]example[.]org` and select **Analyze**. Compare exact email reports with domain reputation. |
| [CyberChef](https://faisal-alkh.github.io/SOC-Toolkit/#decoder) | `Alt+2` | Paste `ZXhhbXBsZS5vcmc=`, add **From Base64**, then **Defang**. The output is `example[.]org`. |
| [IOC Sweep Generator](https://faisal-alkh.github.io/SOC-Toolkit/#sweep) | `Alt+3` | Paste `192.0.2.10` and `example.org` on separate lines. Select **Extract IOCs**, then **Generate queries** to compare Splunk SPL and Elastic KQL. |

> **Before analyzing a real case**, check **Settings → Live lookups**. Enabled services receive applicable indicators when you select **Analyze** or choose a candidate. VirusTotal queries can trigger scanning and appear in its public dataset. Stop Forum Spam receives a hash that can identify the email address. Turn off every live lookup for browser-only analysis. Local checks still download shared datasets from this site.

## IOC Intelligence

Start with the verdict and its reason. Expand **Sources** to compare evidence, dates and missing coverage. Links beside results open the provider's record on demand. The app never visits a URL you submit for analysis.

### Investigate a sender

A sender address is enough to start. The two exact-address checks run automatically when enabled, even without headers or a team export. Both normalize the domain and preserve the mailbox's case, dots and plus tags.

| Check | How it works | What a hit means |
| --- | --- | --- |
| [Stop Forum Spam](https://www.stopforumspam.com/usage) | The browser sends an MD5 digest of the address to Stop Forum Spam through Cloudflare. | The result shows the number of forum or blog abuse reports and the last seen date when available. |
| [Sefinek](https://github.com/sefinek/Blacklisted-Emails) | The browser compares a SHA-256 digest against a snapshot downloaded from this site. The address and digest stay local for this check. | **Listed** means the address appears on the published blocklist. Check the sync date for historical results. |

Expand **All sender checks** for domain age, reputation, mail routing, published SPF and DMARC policies, disposable domains, possible impersonation, certificate history and related IP evidence. A shared server may host many domains. A listed or spoofed address alone cannot identify who sent a particular message.

To see an address report, try `test[@]example.com` with the default settings. It returned three Stop Forum Spam reports during testing. The count can change. This is a reserved example address, and a report alone does not establish abuse.

**Optional headers** are closed by default. For a walkthrough, enter `alerts@example.org`, open **Email headers**, paste this fictional header block and select **Analyze**.

```text
From: Example Alerts <alerts@example.org>
Reply-To: accounts@example.net
Return-Path: <bounce@example.org>
Received: from mail.example.org (mail.example.org [192.0.2.10]) by mx.example.com
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=example.org;
 dkim=none; dmarc=fail header.from=example.org
```

Look for the different **Reply-To** domain and the reported DMARC failure. These findings come from the pasted headers. The domain's public DNS policies describe how it expects mail to be handled. Confirm the message results with the receiving system because headers can be forged.

- Enter a **Receiving gateway ID** such as `mx.example.com` to select the first matching `Authentication-Results` field. Headers stay in the browser.
- **Check relay IP** appears for an eligible public relay in the newest `Received` line. Selecting it shares only that IP with enabled VirusTotal, IPinfo and AbuseIPDB services. The example uses a documentation address, so it has no relay lookup.
- **Settings → Team sender history** compares addresses locally with an authorized Defender EmailEvents CSV, MISP event or attribute JSON, or SIEM CSV. Use a `sender` or `email` column and optionally `date`, `verdict`, `action` and `campaign`. The import limit is 5 MB and 50,000 rows. A flagged record refers to the visible sender in a past event. Replace or remove the history, select **Clear All** or reload to discard it.

### Investigate other indicators

| Input | What to review |
| --- | --- |
| **IPv4 or IPv6** | Compare VirusTotal engine counts, AbuseIPDB confidence, reverse DNS and network ownership. IPinfo is the preferred country source. GeoJS provides city and region when its country agrees. GeoJS or DB-IP can supply a missing country. Location is approximate. IPv4 list coverage varies by feed. |
| **Domain or URL** | Review registration, current A and AAAA records, organization and TLS certificate details. VirusTotal may show historical addresses. With DNS and IPinfo enabled, the toolkit checks the first eligible public IP for network context. Hosting or a shared certificate alone cannot establish ownership. |
| **File hash** | For MD5, SHA-1 and SHA-256, review the filename, product, signer, signing date and verification status when available. Expand **Signature & file details** or search **Other names**. CIRCL adds known-file details while suppressing duplicate VirusTotal names and product data. A valid signature alone cannot establish safety. SHA-512 is identified locally. |
| **Existing JSON report** | Paste one VirusTotal v3, AbuseIPDB v2 or IPinfo report directly into the input. The browser reads it locally. Verify its origin and analysis date. |

URLs default to **Domain only**. **Full public URL** also checks the normalized URL against local snapshots, including its scheme and case-sensitive path. URLs with credentials, queries, fragments or other sensitive patterns skip the full check. The eligible host can still go to enabled services. URL paths and file contents stay out of live requests.

### Read the verdict

| Verdict | How to interpret it |
| --- | --- |
| **Checking** | Sources are still responding. The result can change as evidence arrives. |
| **Malicious** | A current exact phishing URL or ESET malware sample match qualifies. For email, the sender domain needs at least two VirusTotal malicious detections and a current direct domain listing or recent exact domain report from TweetFeed. |
| **Suspicious** | Review the highlighted evidence. Examples include an exact address report, a header warning, a positive engine result, abuse confidence or a historical IP listing. |
| **Unknown** | The checks found insufficient evidence. A missing record, an unavailable provider and a zero detection count are different outcomes. None proves safety. |

VirusTotal's malicious and suspicious counts are separate engine categories. For example, `12 / 74 malicious` and `0 / 74 suspicious` mean twelve engines used the malicious category and none used the suspicious category. Network location and CIRCL's known-file score do not set the verdict. The full decision logic lives in [verdict.ts](src/verdict.ts).

## CyberChef

Build a recipe by adding operations, then reorder, disable or remove individual steps. **Auto Bake** updates the output as you edit. Turn it off to run **Bake** manually. This local workspace independently implements a subset of [GCHQ CyberChef](https://github.com/gchq/CyberChef) operations.

- Use **Auto Decode** for a first pass. Select the operation and character set manually when a string could be either hex or Base64. Nested decoding stops after five layers.
- PowerShell `-enc` and `-EncodedCommand` arguments use UTF-16LE. The decoder never executes the recovered text. **Remove NUL** removes U+0000 and preserves literal `\x00` text.
- Review the output before exporting. Sending extracted indicators to IOC Sweep Generator replaces its current input. This action starts no reputation lookups.

## IOC Sweep Generator

1. Paste indicators into one box. For event text, enable **Mixed logs**. Select **Extract IOCs** again after editing.
2. Filter by type and check ambiguous entries in **Review indicators**. **All** includes private IPs and internal domains.
3. Choose Splunk, Elastic or both. Set the number of searches from 1 to 10. The generator keeps the input order, distributes indicators evenly and skips empty batches.
4. Leave **Add time range** off to use the SIEM time picker. For a recent interval, one batch uses relative time and multiple batches share fixed bounds at generation. For a specific start, use your device's local time. Keep **Until now** for a moving end or select an exclusive end.
5. For Splunk, enable **Include results table** to choose display columns. Select **Generate queries** and copy each batch into your SIEM. **Copy All** groups separate searches for review. The toolkit runs no SIEM queries.

The example above generates these searches without time filters.

**[Splunk SPL](https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.4/specify-time-ranges/specify-time-modifiers-in-your-search)**

```text
index=* ("192.0.2.10" OR "example.org")
```

**[Elastic KQL](https://www.elastic.co/docs/reference/query-languages/kql)**

```text
("192.0.2.10" OR *example.org*)
```

Narrow `index=*` to the indexes relevant to the investigation when possible. Specific times use epoch seconds in Splunk and UTC bounds on `@timestamp` in Elastic. The Discover time picker can narrow those bounds further. Verify your searchable fields and tokenization. Leading wildcards can be expensive, may require configuration and can match unrelated hostnames.

## Privacy, sources and attribution

Investigation state stays in memory. **Clear All** cancels work, removes inputs, results and team history, and keeps the current theme and source switches. Clear downloaded files and clipboard contents separately. Reloading restores session defaults and honors legacy source opt-outs. Review **Settings** again after a reload.

**Live services** receive only the applicable lookup data when enabled. Browser requests to the Worker omit credentials and the referrer. Provider availability depends on access rights, quotas, CORS and network conditions. Review each service's terms before sharing results or operating a deployment.

| Service | Data sent and purpose |
| --- | --- |
| [VirusTotal](https://docs.virustotal.com/reference/ip-info) | Cloudflare sends an eligible IP, hostname or supported file hash for engine totals and available report metadata. See [API access](https://docs.virustotal.com/reference/public-vs-premium-api) and [service terms](https://cloud.google.com/terms/secops/service-terms). |
| [AbuseIPDB](https://docs.abuseipdb.com/api/v2) | Cloudflare sends a public IP for abuse confidence and reports over 90 days. For email, DNS can supply the sender domain's first public IP. See [usage terms](https://www.abuseipdb.com/legal). |
| [IPinfo](https://ipinfo.io/) | Cloudflare sends a public IP for country, continent, ASN, operator and AS domain. IP data by IPinfo under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). Local ranges can take over after a failed or slow response. |
| [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/) | Cloudflare sends a hash algorithm and digest for known-file context, then verifies the returned digest. A score of 50 is neutral. Data under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). |
| [Stop Forum Spam](https://www.stopforumspam.com/usage) | Cloudflare forwards the full address's MD5 digest for exact email reports. Treat this digest as sensitive. See [license](https://www.stopforumspam.com/license) and [privacy](https://www.stopforumspam.com/gdpr). |
| [GeoJS](https://www.geojs.io/docs/v1/endpoints/geo/) | The browser sends a public IP for estimated location and network details. See [terms](https://www.geojs.io/tos/). |
| [Google Public DNS](https://developers.google.com/speed/public-dns/docs/doh/json) | The browser requests reverse DNS for IPs or address, alias and mail records for hostnames. Sender checks also query policy records. See [terms](https://developers.google.com/speed/public-dns/terms). |
| [Registry RDAP](https://data.iana.org/rdap/dns.json) | The browser requests registration data for the registrable domain under [Verisign](https://www.verisign.com/legal-center/rdap-terms) (.com, .net) or [Public Interest Registry](https://rdap.publicinterestregistry.org/rdap/domain/example.org) (.org). Other suffixes have an ICANN Lookup link. |
| [Cert Spotter](https://sslmate.com/help/reference/ct_search_api_v1) | The browser sends the sender domain to retrieve certificate information. The app shows up to four unexpired validity periods from the first page. |

**Local datasets** are distributed with the site. The browser downloads shared indexes and compares indicators locally. Check the dates in **Sources** before relying on a match.

| Dataset | Coverage and attribution |
| --- | --- |
| [IPinfo Lite](https://ipinfo.io/lite) | IPv4 and IPv6 ranges from the [Alice39s reduced CSV](https://github.com/Alice39s/ipinfo-csv-lite). Checksums verify consistency with the mirror's manifest. The mirror is not independently verified against IPinfo's account download. Retain date, attribution and [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) licensing. |
| [DB-IP Lite](https://db-ip.com/) | IPv4 and IPv6 [country](https://db-ip.com/db/download/ip-to-country-lite) and [ASN](https://db-ip.com/db/download/ip-to-asn-lite) indexes under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). |
| [IPsum](https://github.com/stamparm/ipsum), [CINS Army](https://cinsscore.com/list/ci-badguys.txt), [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) | Overlapping IPv4 lists covering contributing blocklists, suspicious activity and historical botnet infrastructure respectively. IPsum uses the Unlicense. Feodo uses [CC0](https://abuse.ch/terms-of-use/). CINS membership supplies no numerical score. |
| [HaGeZi TIF Mini](https://github.com/hagezi/dns-blocklists) | Hostname and parent domain matches up to the registrable domain. Original list and GPL-3.0 license distributed unchanged. |
| [TweetFeed](https://github.com/0xDanielLopez/TweetFeed) | Community reports for hostnames, URLs, MD5 and SHA-256. CC0-1.0. Older sender-domain reports provide historical context after 30 days. |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Exact active phishing URL matches at collection time. MIT. Sender checks also review host history from this list and TweetFeed. |
| [ESET Research](https://github.com/eset/malware-ioc) | Published malware sample MD5, SHA-1 and SHA-256 values. BSD-2-Clause. |
| [Sefinek](https://github.com/sefinek/Blacklisted-Emails) and [Disposable Email Domains](https://github.com/disposable/disposable-email-domains) | Exact email digest snapshot and disposable domain list. Both distributed with MIT licenses. |

Keep [third-party notices](public/THIRD-PARTY-NOTICES.txt) and distributed dataset licenses with the build.

## Run locally

Use Node.js 24, npm, Git with partial clone support and a recent browser with Web Workers, `AbortSignal.any`, `AbortSignal.timeout` and `Intl.DateTimeFormat`. From the project root, install dependencies and prepare the datasets.

```sh
npm ci
npm run network-data
npm run dev
```

Open the printed development origin at `/SOC-Toolkit/`. The dataset step needs network access. The hosted Worker accepts the production site origin, so local development can use local ranges and test fixtures for Worker-backed services. Direct browser lookups have separate switches.

The frontend uses React, TypeScript, Vite, Tailwind CSS, Inter, Lucide and public suffix data from `tldts`. The production build runs TypeScript before Vite and writes `dist/`. Serve the build over HTTP at the project path so asset URLs and Web Workers resolve correctly.

### Test and preview

```sh
npm run lint
npm test
npm run build
npx playwright install chromium
npm run e2e
npx vite preview
```

On Windows, Playwright uses installed Microsoft Edge, so skip the Chromium download. On a clean Linux runner use `npx playwright install --with-deps chromium`. Leave port 4173 free for the test server. Start the manual preview after tests finish.

To exercise the published frontend, run `SOC_LIVE=1 npm run e2e` in a POSIX shell. In PowerShell use the following commands.

```powershell
$env:SOC_LIVE = "1"
try { npm run e2e } finally { Remove-Item Env:SOC_LIVE }
```

Browser tests use synthetic inputs and intercept provider requests with fixtures. Passing them checks the frontend against known responses. Verify live provider availability separately with authorized test data.

- Confirm typing, decoding, extracting and generating searches make no external indicator requests. Test private and special-use addresses, disabled lookups, cancellation and clearing during a pending request.
- Compare email results with and without the fictional headers above. Inspect browser network requests to verify that the header block and team history stay local.
- Refresh `#intelligence`, `#decoder` and `#sweep`. Check keyboard navigation, narrow screens, clipboard fallback, batch sizes and time bounds. The address bar should contain only the route after navigation.
- Validate generated searches against the field types, permissions and time picker of an authorized SIEM before relying on matches.

## Deployment

### GitHub Pages

In **Settings → Pages → Build and deployment** choose **GitHub Actions**. The [workflow](.github/workflows/pages.yml) validates pull requests and publishes `dist/` from `main` in [Faisal-ALkh/SOC-Toolkit](https://github.com/Faisal-ALkh/SOC-Toolkit) after lint, tests, data preparation, type checks, build, asset verification and Chromium checks pass. Only the deployment job receives Pages and identity-token write permissions. Forks must update both repository conditions and any changed project paths.

The workflow also accepts manual runs and schedules a refresh at 05:37 UTC. A failed validation leaves the last deployment in place.

- Scheduled builds can reuse a validated DB-IP edition for up to 95 days from its edition month. Invalid IPsum data blocks release. CINS and Feodo snapshots are optional.
- After three transient download failures, the phishing index can fall back to a validated release up to 48 hours old. Sefinek can reuse a validated prior snapshot. With no usable snapshot, that check becomes unavailable.
- IPsum, TweetFeed, Phishing.Database and Sefinek flag snapshots older than 72 hours. Check the displayed dates when scheduled builds pause.

### Cloudflare Worker

Deploy the [Worker](backend/cloudflare.mjs) separately from Pages. [wrangler.toml](wrangler.toml) binds `RATE_LIMITER` to the SQLite-backed `RateLimiter` Durable Object. Keep its migration history. The binding is required for VirusTotal, AbuseIPDB and Stop Forum Spam.

1. For a new deployment, configure the Worker name, allowed browser origin in [backend/worker.mjs](backend/worker.mjs), API endpoint in [src/providers.ts](src/providers.ts) and `connect-src` in [index.html](index.html). The hosted app uses `https://faisal-alkh.github.io`. Origin filtering alone cannot authenticate a client.
2. Check access and redistribution rights for the intended audience. Store provider credentials as encrypted Worker secrets using the Cloudflare dashboard or `wrangler secret put`. Never put secrets in source, `VITE_*` variables, frontend builds, URLs, logs or fixtures.
3. Run `wrangler deploy` from the project root with an authenticated Wrangler installation. Verify the binding and test each enabled source from the configured frontend. Visitors share the deployment's provider quotas.

The Worker accepts plain-text POST requests. It handles `/v1/reputation` for VirusTotal and AbuseIPDB, `/v1/ipinfo` for a single public IP, `/v1/circl` for a supported file hash and `/v1/forum-spam` for an email digest.

| Service | Worker secrets | Limits enforced by the toolkit |
| --- | --- | --- |
| VirusTotal | `VT_API_KEY`, optionally `VT_API_KEY2`, `VT_API_KEY3` and `VT_API_KEY4` | Four reservations per rolling 60 seconds and 500 per UTC day for each distinct authorized credential. |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | 12 reservations per rolling 60 seconds. |
| Stop Forum Spam | None | 30 per rolling 60 seconds and a conservative 20,000 per rolling 24 hours. |
| IPinfo | `IPINFO_API_KEY` | 120 per minute per Worker isolate. |
| CIRCL | None | 60 per minute per Worker isolate. |

The [limiter](backend/limiter.mjs) rotates VirusTotal credentials in round-robin order after each reservation. It remembers the next slot across idle hours and UTC day changes. Missing, duplicate, paused and exhausted credentials are skipped. Four distinct eligible credentials give the Worker a ceiling of 16 reservations per rolling minute and 2,000 per UTC day. Actual availability depends on the provider and usage outside this Worker.

Failed attempts consume reservations. An authentication rejection pauses that credential for an hour. For VirusTotal, AbuseIPDB and Stop Forum Spam, HTTP 429 pauses requests to that service across the deployment. The Worker does not retry the request. The limiter persists counters, timestamps and numeric slots. VirusTotal diagnostics log the slot number and HTTP status without the credential or indicator.

## Contributing

- Register tools, navigation and keyboard shortcuts in [main.tsx](src/main.tsx). Keep session state inside the resettable component and use [jobs.ts](src/jobs.ts) for bounded background work.
- For a provider, add the source switch in [config.ts](src/config.ts) and [settings.tsx](src/settings.tsx). Define a trusted destination, validate the smallest required input, support cancellation and update the content security policy when needed. Test malformed responses, timeouts, quotas and ineligible indicators.
- For search changes, review [classification](src/ioc.ts), [time ranges](src/time.ts), [query rendering](src/query.ts) and [the sweep interface](src/Sweep.tsx). Keep test fixtures synthetic and exclude build output, dependencies, credentials and test artifacts from commits.
