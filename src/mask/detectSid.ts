import type { Field } from "./detectFields";
import type { Hit } from "./types";

// An organization-specific SID has three authority components after S-1-5-21.
// Preserve recognized built-in account/group RIDs. A custom RID alone says
// nothing about what kind of account it represents.
const standardRid = new Set([
  498, 500, 501, 502, 503, 504, 512, 513, 514, 515, 516, 517, 518, 519, 520,
  521, 522, 525, 526, 527, 553, 571, 572,
]);
const sidTypes: Record<string, string> = {
  groupsid: "GROUP_SID",
  usersid: "USER_SID",
  computersid: "COMPUTER_SID",
  serviceaccountsid: "SERVICE_ACCOUNT_SID",
  machinesid: "MACHINE_SID",
  localusersid: "LOCAL_USER_SID",
  localgroupsid: "LOCAL_GROUP_SID",
};
export function sidHits(
  text: string,
  index: Map<number, Field>,
  relation: Map<number, string>,
  hits: Hit[],
) {
  for (const match of text.matchAll(
    /\b(S-1-5-21(?:-\d{1,10}){3})(?:-(\d{1,10}))?\b(?!-\d)/gi,
  )) {
    const start = match.index;
    const field = index.get(start);
    const [full, stem, rid] = match;
    const keepRid = rid && standardRid.has(Number(rid));
    const part = !rid || keepRid ? stem : full;
    const kind =
      !rid && field?.key === "machinesid"
        ? "MACHINE_SID"
        : part === stem
          ? "DOMAIN_SID"
          : (sidTypes[field?.key ?? ""] ?? "UNKNOWN_ACCOUNT_SID");
    hits.push({
      start,
      end: start + part.length,
      kind,
      priority: 79,
      relation: relation.get(start),
    });
  }
  // Cloud directory object SIDs are unique, unlike standard Windows principals.
  for (const m of text.matchAll(/\bS-1-12-1(?:-\d{1,10}){4}\b/gi)) {
    hits.push({
      start: m.index,
      end: m.index + m[0].length,
      kind: "UNKNOWN_ACCOUNT_SID",
      priority: 79,
      relation: relation.get(m.index),
    });
  }
}

export function associationKeys(records: Field[]) {
  const groups = new Map<string, Field[]>();
  const relations = new Map<number, string>();
  const scopes = new Map<number, string>();
  for (const f of records) {
    if (!["USER", "DOMAIN", "SERVICE_ACCOUNT", "SID", "GROUP"].includes(f.kind))
      continue;
    const prefix =
      f.key.match(/^(target|subject|source|destination)/)?.[1] ?? "";
    const group = f.record + ":" + prefix;
    const fields = groups.get(group) ?? [];
    fields.push(f);
    groups.set(group, fields);
  }
  for (const [key, entries] of groups) {
    const accounts = entries.filter(
      (f) =>
        ["USER", "SERVICE_ACCOUNT", "GROUP"].includes(f.kind) &&
        !f.value.includes("@"),
    );
    const domains = entries.filter(
      (f) => f.kind === "DOMAIN" && !/^(?:host|dns)/.test(f.key),
    );
    const sids = entries.filter(
      (f) => f.kind === "SID" && /^S-1-/i.test(f.value),
    );
    if (accounts.length !== 1) continue;
    const user = accounts[0];
    // In free-form logs a generic user and SID could refer to different
    // principals. Require explicit corresponding fields and event scope.
    if (
      domains.length === 1 &&
      /^(?:domain|accountdomain|userdomain|targetdomainname|subjectdomainname|domainname|targetuserdomain|subjectuserdomain|subjectaccountdomain|targetaccountdomain)$/.test(
        domains[0].key,
      )
    ) {
      scopes.set(user.start, domains[0].value);
      relations.set(user.start, key);
      relations.set(domains[0].start, key);
    }
    if (
      sids.length === 1 &&
      /^(?:(?:target|subject)(?:user)?sid|usersid|accountsid|serviceaccountsid|groupsid)$/.test(
        sids[0].key,
      ) &&
      !/^(?:mail|email|useremail|senderemail|personemail)$/.test(user.key)
    ) {
      relations.set(user.start, key);
      relations.set(sids[0].start, key);
    }
  }
  return { relations, scopes };
}
