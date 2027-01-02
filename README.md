# SOC Toolkit

Investigate indicators, decode text, build SIEM searches and mask sensitive details in one browser tab. No sign-in or personal API keys required.

**[Open SOC Toolkit](https://faisal-alkh.github.io/SOC-Toolkit/)**

## IOC Intelligence

Paste an IP address, domain, URL, file hash or sender email and select **Analyze**. Open **Sources** to see the evidence behind the verdict. **Unknown** means there isn’t enough evidence to decide.

For links, compare the URL, hostname, root domain and an embedded redirect destination. Open **Flagged vendors** for the names behind the counts.

For email, the address alone can show reputation reports and the domain’s IPs. Add **Email headers** to review the sending relay and reported SPF, DKIM and DMARC results.

## CyberChef

Collapse **Operations** or **Recipe** to give the editors more space. Combine common [CyberChef](https://github.com/gchq/CyberChef) operations to decode text, clean logs and extract indicators. Try `ZXhhbXBsZS5vcmc=` with **From Base64** to get `example.org`.

## IOC Sweep Generator

Paste indicators or send them from CyberChef. Choose Splunk, Elastic or both. Replace `index=*` with your first Splunk index and use **+** to add more. Edit table fields to match your SIEM and check that Splunk uses your device’s time zone. You can split searches into batches, add a time range and choose Splunk table columns. Copy the queries into your SIEM to run them.

## Masker

Paste logs, commands or notes. Optionally add aliases and confirmed subnets. Review the mappings, confirm roles and preview **Copy for AI** before sharing. Use **Restore Response** to replace known identifiers locally. Detected credentials cannot be restored.

Masker works in your browser. **Clear** empties the editors and keeps the investigation. **New Investigation**, **Clear All** or reloading clears Masker’s mappings. Check the output for missed details and intentionally retained values.

## Privacy

VirusTotal may publish queried URLs and domains. Recognized sensitive links are reduced to a public path or hostname, but filtering cannot catch every secret. Keep confidential links out of live lookups. Enabled services receive relevant lookup data, including a hash of the sender address for email reputation checks. Email headers stay in your browser. Choose or disable sources in [Settings](https://faisal-alkh.github.io/SOC-Toolkit/#settings).

---

Data credits include [IPinfo](https://ipinfo.io/) ([CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)), [DB-IP](https://db-ip.com/) and [CIRCL](https://www.circl.lu/services/hashlookup/) ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). See [third-party notices](public/THIRD-PARTY-NOTICES.txt).
