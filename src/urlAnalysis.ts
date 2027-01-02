import { parse } from "tldts";
import { classify, type Row } from "./ioc";
import { embeddedUrls, publicHost, urlScope } from "../backend/url-policy.mjs";

export type LookupTarget = {
  label: string;
  value: string;
  type: string;
};
export function analyzeUrl(row: Row) {
  const u = new URL(row.value);
  const host = classify(row.host!);
  const scope = urlScope(row.value);
  const destinations = embeddedUrls(u);
  const targets: LookupTarget[] = [];
  const add = (label: string, value: string, type: string) => {
    if (!targets.some((t) => t.value === value && t.type === type))
      targets.push({
        label: label[0].toUpperCase() + label.slice(1),
        value,
        type,
      });
  };
  const hostTargets = (h: Row, nested: boolean) => {
    const apex =
      h.type === "Domain"
        ? parse(h.value, { allowPrivateDomains: true }).domain
        : undefined;
    const prefix = nested ? "Destination " : "";
    add(
      prefix +
        (apex && apex !== h.value
          ? "subdomain"
          : h.type === "Domain"
            ? "domain"
            : "IP"),
      h.value,
      h.type,
    );
    if (apex && apex !== h.value && publicHost(apex))
      add(prefix + "root domain", apex, "Domain");
  };
  const warnings: string[] = [];
  if (scope.target) add(scope.kind, scope.target, "URL");
  hostTargets(host, false);
  if (u.username || u.password) warnings.push("Embedded credentials");
  if (u.hostname.includes("xn--")) warnings.push("Internationalized hostname");
  if (/%25(?:2f|3a|40|3f|3d)/i.test(row.value))
    warnings.push("Multiple layers of encoding");
  if (destinations.length > 1)
    warnings.push("Multiple embedded links · only the first is evaluated");
  const dest = destinations[0] && classify(destinations[0]);
  if (dest && dest.type === "URL" && dest.host) {
    const child = classify(dest.host);
    if (
      child.scope === "Public" &&
      (!child.issue || child.issue === "Possible filename") &&
      publicHost(dest.host)
    ) {
      const childScope = urlScope(dest.value);
      if (childScope.target)
        add(
          childScope.kind === "Full URL"
            ? "Redirect URL"
            : "Sanitized redirect",
          childScope.target,
          "URL",
        );
      hostTargets(child, true);
      if (childScope.kind !== "Full URL")
        warnings.push("Embedded link contains private or unrecognized fields");
      if (child.value !== host.value)
        warnings.push("External redirect parameter");
    } else warnings.push("Restricted destination kept local");
  } else if (destinations.length)
    warnings.push("Unrecognized destination kept local");
  return { scope, targets, warnings };
}
