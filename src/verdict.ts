import { analyzeUrl } from "./urlAnalysis";
import type { Row } from "./ioc";
import type { Card } from "./providers";
import type { HeaderAnalysis } from "./headers";
import type { SenderRecord } from "./teamIntel";

export const reputationFeeds = [
  "IPsum",
  "CINS Army",
  "Feodo Tracker",
  "HaGeZi TIF Mini",
  "ESET Research",
  "Phishing.Database",
  "TweetFeed · domain",
  "TweetFeed · file",
  "TweetFeed · URL",
];

type Verdict = {
  label: "Checking" | "Malicious" | "Suspicious" | "Unknown";
  reason: string;
  note: string;
};

// Only trusted feed adapters supply these keys. Network metadata, list counts
// and community reports alone never establish a malicious verdict.
function match(card: Card) {
  if (card.name === "Stop Forum Spam" && card.data?.Lookup === "Reported")
    return "Stop Forum Spam has reports for this exact address.";
  if (card.name === "Sefinek" && card.data?.Lookup === "Listed")
    return "Sefinek lists this address for spam or fraud.";
  const check = card.data?.["List check"];
  if (!check || card.status !== check) return;
  switch (card.name) {
    case "ESET Research":
      if (check === "Exact match in ESET Research sample hashes")
        return "This hash matches a malware sample published by ESET Research.";
      break;
    case "Phishing.Database":
      if (check === "Exact URL listed for phishing")
        return "Phishing.Database lists this exact URL for phishing.";
      break;
    case "HaGeZi TIF Mini":
      if (check === "Domain listed")
        return "HaGeZi lists this hostname as a threat.";
      if (check === "Parent domain listed")
        return "HaGeZi lists a parent domain of this hostname.";
      break;
    case "IPsum":
      if (/^Listed by \d+ contributing blocklists?$/.test(check))
        return "IPsum lists this IP on " + check.slice(10) + ".";
      break;
    case "CINS Army":
      if (check === "Listed in CINS Army")
        return "CINS Army reports suspicious activity from this IP.";
      break;
    case "Feodo Tracker":
      if (check === "Historical botnet infrastructure match")
        return "Feodo Tracker links this IP to past botnet activity.";
      break;
    case "TweetFeed · domain":
    case "TweetFeed · URL":
    case "TweetFeed · file":
      if (check === "Exact match in community reports") {
        const target = card.name.endsWith("domain")
          ? "hostname"
          : card.name.endsWith("URL")
            ? "full URL"
            : "file hash";
        const date = card.data?.["Last reported"];
        return (
          "TweetFeed users reported this " +
          target +
          (date ? " on " + date : "") +
          "."
        );
      }
  }
}
export const listed = (card: Card) => !!match(card);

function reputationReasons(vt?: Card, abuse?: Card, hostOnly = false) {
  const reasons = [];
  for (const category of ["Malicious", "Suspicious"]) {
    const ratio = vt?.data?.[category + " engines"];
    if (ratio && parseInt(ratio, 10) > 0)
      reasons.push(
        "VirusTotal recorded " +
          ratio +
          " " +
          category.toLowerCase() +
          (hostOnly ? " engine results for the URL host." : " engine results."),
      );
  }
  if (!reasons.length && vt?.data?.["Flagged vendor entries"])
    reasons.push(
      "VirusTotal vendor details contain malicious or suspicious results. Check the engine totals.",
    );
  const score = abuse?.data?.["Abuse confidence"];
  if (score && parseInt(score, 10) > 0)
    reasons.push(
      "AbuseIPDB reports " +
        score +
        " abuse confidence" +
        (hostOnly ? " for the URL host." : "."),
    );
  return reasons;
}

function supplied(cards: Card[]): Verdict {
  const vt = cards.find((x) => x.name === "VirusTotal · supplied report");
  const abuse = cards.find((x) => x.name === "AbuseIPDB · supplied report");
  const reasons = reputationReasons(vt, abuse);
  return {
    label: reasons.length ? "Suspicious" : "Unknown",
    reason: reasons.length
      ? reasons.join(" ")
      : vt?.status === "Unknown"
        ? "VirusTotal engine results are missing or incomplete. Review the supplied report."
        : vt || abuse
          ? "The supplied data shows no positive detections or abuse score above zero. Safety is unconfirmed."
          : "IPinfo provides network details only.",
    note: "Supplied reports only. Verify their source and date.",
  };
}

const countLists = (n: number) => n + (n === 1 ? " list" : " lists");

export function verdict(
  row: Row,
  cards: Card[],
  headers?: HeaderAnalysis,
  team?: SenderRecord,
): Verdict {
  if (cards.some((x) => x.name.endsWith(" · supplied report")))
    return supplied(cards);
  if (cards.some((x) => x.status === "Ineligible address or name"))
    return {
      label: "Unknown",
      reason: "This address or name is restricted to local inspection.",
      note: "No reputation lookup was sent.",
    };
  if (row.type === "SHA-512")
    return {
      label: "Unknown",
      reason: "The available lists do not cover SHA-512.",
      note: "Use a SHA-256, SHA-1 or MD5 hash if available.",
    };

  const feeds = cards.filter((x) => reputationFeeds.includes(x.name));
  const live = cards.filter((x) => x.name.endsWith(" · live") || x.target);
  const liveReasons = reputationReasons(
    live.find((x) => x.name === "VirusTotal · live" && !x.target),
    live.find((x) => x.name === "AbuseIPDB · live"),
    row.type === "URL",
  );
  const notes: string[] = [];
  let directThreat = "";
  if (row.type === "URL") {
    const { scope, warnings } = analyzeUrl(row);
    const reports = cards.filter((x) => x.target);
    const exact = reports.find((x) => x.target!.label === "Full URL");
    if (reports.length) {
      if (scope.kind === "Sanitized URL")
        notes.push("Parameters removed · exact URL kept local");
      else if (scope.kind === "Host only")
        notes.push("Private path kept local");
      if (
        exact &&
        !exact.data?.["Malicious engines"] &&
        exact.status !== "Loading"
      )
        notes.push("Exact URL unverified online");
    } else if (!feeds.some((x) => x.name === "Phishing.Database"))
      notes.push("Host only · path unchecked online");
    else notes.push("VirusTotal URL checks off");
    notes.push(...warnings);
    // A different path or related host can raise concern, but cannot
    // establish a malicious verdict for the original URL.
    for (const card of reports) {
      const mal = parseInt(card.data?.["Malicious engines"] || "0");
      const sus = parseInt(card.data?.["Suspicious engines"] || "0");
      if (!mal && !sus) continue;
      const label = card.target!.label.toLowerCase().replace(/url$/, "URL");
      const reason =
        "VirusTotal · " +
        (mal || sus) +
        " " +
        ((mal || sus) === 1 ? "vendor" : "vendors") +
        " flagged the " +
        label +
        " as " +
        (mal ? "malicious" : "suspicious") +
        ".";
      if (mal >= 3 && (label === "full URL" || label === "redirect URL"))
        directThreat = reason;
      liveReasons.push(reason);
    }
    if (reports.length && liveReasons.length > 1) liveReasons.splice(1);
  }
  const hits = feeds.filter(listed);
  if (row.type === "Email") {
    const get = (name: string) => cards.find((c) => c.name === name)?.data;
    const local = get("Sender domain"),
      dns = get("Google Public DNS"),
      vt = get("VirusTotal · live");
    const signals: string[] = [];
    const history = get("URL history");
    for (const card of cards) {
      if (
        (card.name === "Stop Forum Spam" || card.name === "Sefinek") &&
        !card.data?.Freshness
      ) {
        const reason = match(card);
        if (reason) signals.push(reason);
      }
    }
    if (team?.flagged)
      signals.push(
        "Team history flags " +
          team.flagged +
          " record" +
          (team.flagged > 1 ? "s" : "") +
          " with this From address.",
      );
    if (headers?.warnings.length)
      signals.push(
        headers.warnings.find((s) => s.includes("DMARC")) ||
          headers.warnings[0],
      );
    const detections = Number.parseInt(vt?.["Malicious engines"] ?? "0", 10);
    if (liveReasons.length) signals.push(...liveReasons);
    const recent = hits.filter(
      (x) =>
        !x.data?.Freshness &&
        (x.name !== "TweetFeed · domain" ||
          Date.parse(x.data?.["Last reported"] || "") >=
            Date.now() - 30 * 86400000),
    );
    for (const card of recent) signals.push(match(card)!);
    if (local?.["Brand impersonation"]?.startsWith("Possible "))
      signals.push(local["Brand impersonation"] + ".");
    else if (local?.["Domain similarity"]?.startsWith("Possible "))
      signals.push(local["Domain similarity"] + ". Verify the spelling.");
    if (local?.["Username impersonation"]?.startsWith("Possible "))
      signals.push(local["Username impersonation"] + " in the mailbox name.");
    if (dns?.["Domain existence"]?.startsWith("Does not exist"))
      signals.push("DNS reports that the sender domain does not exist.");
    if (history?.["URL history"] === "Reported URL host" && !history.Freshness)
      signals.push(
        "This host appears in recent URL reports. Hosting may be shared.",
      );
    if (
      get("Disposable Email Domains")?.["Disposable email"]?.startsWith(
        "Listed",
      )
    )
      signals.push("The domain is on a disposable email list.");
    const age = Number(
      get("Registry RDAP")?.["Age (days)"] ?? vt?.["Age (days)"],
    );
    if (age >= 0 && age < 30)
      signals.push("Domain registered within the last 30 days.");
    if (dns?.SPF === "Allows all senders")
      signals.push("The SPF policy allows any sender.");
    const score = Number.parseInt(
      get("Host IP · AbuseIPDB")?.["Abuse confidence"] ?? "0",
      10,
    );
    if (score >= 80)
      signals.push("High abuse score on a related IP, which may be shared.");
    const direct = recent.find(
      (x) =>
        !x.data?.Freshness &&
        ["Domain listed", "Exact match in community reports"].includes(
          x.data?.["List check"] || "",
        ),
    );
    const loading = cards.some((c) => c.status === "Loading");
    const note =
      headers && !headers.error
        ? "Header claims are unverified. Confirm them with your mail gateway."
        : "Sender unverified. Add email headers to check the reported authentication and reply address.";
    if (signals.length)
      return {
        label: detections >= 2 && direct ? "Malicious" : "Suspicious",
        reason:
          detections >= 2 && direct
            ? [liveReasons[0], match(direct)].join(" ")
            : signals.slice(0, 2).join(" "),
        note,
      };
    if (loading)
      return {
        label: "Checking",
        reason: "Checking the sender domain and mail policies…",
        note,
      };
    const context = [
      dns?.["Spoofing protection"]?.startsWith("Limited")
        ? dns.DMARC === "Not published"
          ? "No DMARC policy found."
          : "Review the domain’s published mail policies."
        : "",
      local?.Username === "Random-looking pattern"
        ? "The username looks random, which can also occur with legitimate aliases."
        : "",
      history?.Freshness || recent.length < hits.length
        ? "Older reports exist for this host. Review Sources for dates."
        : "",
    ].filter(Boolean);
    return {
      label: "Unknown",
      reason: [
        vt?.["Malicious engines"] ||
        feeds.some((x) => x.data && !x.data.Freshness)
          ? "No domain threats detected by the available checks."
          : "Insufficient domain reputation data.",
        ...context,
      ].join(" "),
      note,
    };
  }
  const misses = feeds.filter((x) =>
    x.data?.["List check"]?.startsWith("No match in "),
  );
  const pending = feeds.filter((x) => x.status === "Loading").length;
  const missing = feeds.length - pending - hits.length - misses.length;
  const old = [...hits, ...misses].filter((x) => x.data?.Freshness);
  if (old.length) notes.push(countLists(old.length) + " historical");
  if (missing) notes.push(countLists(missing) + " unavailable");
  if (pending) notes.push(countLists(pending) + " pending");
  for (const card of live.filter((x) => !x.data && !x.target))
    notes.push(card.name.split(" · ")[0] + " " + card.status.toLowerCase());

  const direct = hits.find(
    (x) =>
      !x.data?.Freshness &&
      ((row.type === "URL" && x.name === "Phishing.Database") ||
        (["MD5", "SHA-1", "SHA-256"].includes(row.type) &&
          x.name === "ESET Research")),
  );
  if (directThreat)
    return {
      label: "Malicious",
      reason: directThreat,
      note: notes.join(" · "),
    };
  if (hits.length) {
    const primary = direct || hits.find((x) => !x.data?.Freshness) || hits[0];
    const reason =
      (primary.data?.Freshness ? "Historical match · " : "") + match(primary);
    if (hits.length > 1) notes.unshift(hits.length + " matching lists");
    return {
      label: direct ? "Malicious" : "Suspicious",
      reason,
      note: notes.join(" · "),
    };
  }
  if (liveReasons.length)
    return {
      label: "Suspicious",
      reason: liveReasons.join(" "),
      note: notes.join(" · "),
    };
  if (pending || live.some((x) => x.status === "Loading"))
    return {
      label: "Checking",
      reason: "Checking reputation sources…",
      note: notes.join(" · "),
    };
  const reason = misses.length
    ? "No matches in " + countLists(misses.length) + ". Safety is unconfirmed."
    : live.some((x) => x.data && !x.data["Engine results"])
      ? "No positive reputation signals. Safety is unconfirmed."
      : live.length
        ? "No usable reputation reports. Safety is unconfirmed."
        : missing
          ? "No reputation lists returned usable results."
          : row.type === "IPv6" || row.host?.includes(":")
            ? "The available IP reputation lists cover IPv4 only."
            : "No reputation lists are enabled for this indicator.";
  return { label: "Unknown", reason, note: notes.join(" · ") };
}
