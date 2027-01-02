// Keep source offsets, never deserialize and re-serialize the evidence.
export type Field = {
  start: number;
  value: string;
  key: string;
  kind: string;
  record: number;
};

const groups: Record<string, string> = {
  HOST: "hostname host computername computer workstationname workstation sourcehost destinationhost dsthost srchost dhost shost dvchost sourcehostname destinationhostname desthost hosthostname hostfqdn fqdn machinename machine server servername nodename node loggingdevice devicehostname devicename observerhostname observername firewall firewallname appliancehostname logsourcehost targetserver targetservername targetcomputer clienthostname clientname callercomputername sourcecomputer destinationcomputer dnsname dnsqueryname queryname hostaddress sourceaddress destinationaddress الخادم الجهاز المضيف اسم_الجهاز",
  DOMAIN:
    "domain domainname dnsdomain accountdomain userdomain subjectdomainname targetdomainname accountdomainname subjectaccountdomain targetaccountdomain destinationdomain sourcedomain hostdomain targetuserdomain subjectuserdomain workgroup النطاق",
  USER: "username usrname user userprincipalname upn account accountname targetusername subjectusername targetaccountname subjectaccountname accountusername callerusername useraccount membername runasuser loginname logonaccount suser duser srcuser dstuser sourceuser destinationuser sourceusername destinationusername targetuser subjectuser samaccountname relateduser useremail personemail mail email senderemail المستخدم اسم_المستخدم",
  SERVICE_ACCOUNT: "serviceaccount serviceaccountname managedserviceaccount",
  GROUP: "groupname groupaccount targetgroupname subjectgroupname group",
  PERSON:
    "fullname firstname lastname givenname surname employee employeename person personname displayname userdisplayname sendername recipientname contactname employeeName الاسم الموظف الاسم_الكامل",
  PHONE:
    "phone phonenumber mobile mobilenumber telephone telephonenumber contactnumber الهاتف الجوال",
  ORGANIZATION:
    "organization company org organizationname orgname companyname customername organizationlegalname المؤسسة الشركة الجهة",
  ZONE: "zone zonename networkzone securityzone sourcezone destinationzone srczone dstzone ingresszone egresszone rulezone المنطقة",
  VLAN: "vlan vlanid vlanname vlanidentifier srcvlan dstvlan sourcevlanid destinationvlanid networkvlanid",
  LOCATION:
    "location physicalLocation office officelocation site sitename city datacenter countrycode الموقع المدينة",
  DEPARTMENT:
    "department departmentname dept division businessunit الإدارة القسم",
  ENTITY: "entity entityname entityid siementity entityorigin entityimpacted",
  INDEX: "index splunkindex",
  LOG_SOURCE:
    "logsource logsourcename logsourceid logtypename customlogsource sourcetype",
  DEVICE:
    "deviceid deviceuuid edrdeviceid edrid machineid hostid endpointid sensorid resourceuuid",
  SERIAL:
    "serial serialnumber deviceserial deviceserialnumber biosserialnumber",
  ASSET: "asset assetname assetid assettag",
  AGENT: "agentid agentname agentuuid agentephemeralid",
  TENANT:
    "tenant tenantid tenantname azuretenantid tenantguid aadtenantid organizationid",
  SUBSCRIPTION:
    "subscription subscriptionid subscriptionname azuresubscriptionid",
  AWS_ACCOUNT:
    "awsaccount awsaccountid recipientaccountid cloudaccountid accountawsid",
  RESOURCE:
    "resource resourceid resourcename resourcegroup resourcegroupname cloudresourceid cloudresource cloudresourceidentifier instanceid cloudinstanceid",
  BUCKET:
    "bucket bucketname storagebucket s3bucket s3bucketname storageaccount storageaccountname",
  CASE: "case caseid casenumber incident incidentid incidentnumber ticket ticketnumber ticketid caseidentifier البلاغ التذكرة",
  CUSTOMER: "customer customerid clientid customeridentifier clientidentifier",
  PROJECT: "project projectid projectname projectcode cloudprojectid المشروع",
  SERVICE: "servicename servicekeyname",
  SID: "sid usersid userid securityid targetsid subjectsid subjectusersid targetusersid domainsid groupsid machinesid localsid localusersid localgroupsid computersid accountsid securityidentifier servicesid serviceaccountsid",
  EVIDENCE:
    "processname parentprocessname processimagename processparentname filename originalfilename module dllname productname fileversion productversion version signature signer publisher filehash hash md5 sha1 sha256 detectionname alertname threatname malwarefamily detection signaturename messageid eventid eventcode pipename processguid logonguid logonid accessmask errorcode filesize processid pid ppid threadid port srcport dstport sourceport destinationport status substatus timestamp time date connectionid connid connectionuid flowid flowuid networkflowid transactionid networkcommunityid communityid eventuid sessionidentifier recordid eventrecordid uuid activityid correlationid traceid",
};
const names = new Map<string, string>();
const normalize = (s: string) => s.toLowerCase().replace(/[_. \t-]/g, "");
for (const [kind, words] of Object.entries(groups))
  for (const key of words.split(" ")) names.set(normalize(key), kind);

export const knownFieldName = (name: string) => names.has(fieldKey(name));
function fieldKey(key: string) {
  return normalize(
    key.replace(/^(?:winlog\.event_data\.|event\.data\.|winlog\.)/i, ""),
  );
}

// Flat records, ECS dot paths, and nested JSON use the same field vocabulary.
export function fields(text: string) {
  const out: Field[] = [];
  const seen = new Set<number>();
  function add(name: string, start: number, raw: string, record: number) {
    const key = fieldKey(name);
    const kind = names.get(key);
    if (!kind || !raw || seen.has(start)) return;
    const value = raw.trim();
    if (!value || /^(?:-|n\/a|null|none|unknown|\*|true|false)$/i.test(value))
      return;
    if (/^[{[]/.test(value) && !/^\{[\da-f-]{36}\}$/i.test(value)) return;
    const i = start + raw.indexOf(value);
    if (seen.has(i)) return;
    seen.add(i);
    out.push({ start: i, value, key, kind, record });
  }

  if (/\{\s*"/.test(text)) {
    // Only associate fields inside the same object. No cross-event pairing in JSON arrays.
    const stack: { name: string; record: number }[] = [];
    let key = "";
    for (const token of text.matchAll(
      /"(?:[^"\\\r\n]|\\[^\r\n])*"|[{}\[\]]|-?\d+(?:\.\d+)?(?:[Ee][+\-]?\d+)?/g,
    )) {
      const raw = token[0],
        i = token.index;
      if (raw === "{" || raw === "[") {
        stack.push({ name: key, record: i });
        key = "";
      } else if (raw === "}" || raw === "]") {
        stack.pop();
        key = "";
      } else if (
        raw.startsWith('"') &&
        /^\s*:/.test(text.slice(i + raw.length, i + raw.length + 30))
      ) {
        key = raw.slice(1, -1);
      } else if (key) {
        const parent = stack.at(-1);
        const joint = (parent?.name ?? "") + "." + key;
        const actual = names.has(fieldKey(joint)) ? joint : key;
        if (raw.startsWith('"'))
          add(actual, i + 1, raw.slice(1, -1), parent?.record ?? i);
        else add(actual, i, raw, parent?.record ?? i);
        key = "";
      }
    }
  }

  // Preserve CSV field boundaries, even when a quoted cell contains a comma,
  // escaped quote or CRLF. Retain delimiters, padding and outer quotes.
  const header = text.split(/[\r\n]/, 1)[0];
  const delimiter = header.includes("\t") ? "\t" : ",";
  const headers = header
    .split(delimiter)
    .map((h) => h.trim().replace(/^"|"$/g, ""));
  if (
    headers.length >= 2 &&
    headers.some(knownFieldName) &&
    headers.every((h) => /^[\p{L}\p{N} _.-]{1,72}$/u.test(h))
  ) {
    let pos = header.length,
      record = 0,
      column = 0;
    while (pos < text.length) {
      if (text[pos] === "\r" || text[pos] === "\n") {
        column = 0;
        record = ++pos;
        continue;
      }
      const quoted = text[pos] === '"';
      const start = quoted ? ++pos : pos;
      if (quoted) {
        while (pos < text.length) {
          if (text[pos] === '"') {
            if (text[pos + 1] !== '"') break;
            pos++;
          }
          pos++;
        }
        if (pos === text.length) break;
      } else {
        while (
          pos < text.length &&
          text[pos] !== delimiter &&
          !/[\r\n]/.test(text[pos])
        )
          pos++;
      }
      if (headers[column])
        add(headers[column], start, text.slice(start, pos), record);
      if (quoted) pos++;
      if (text[pos] === delimiter) {
        column++;
        pos++;
      }
    }
  }
  for (const line of text.matchAll(/[^\r\n]+/g)) {
    const s = line[0],
      offset = line.index;

    // Consume only the key. A heading such as "Alert: user=alice" must not
    // consume a nested key as its value. Only scan values for recognized keys.
    const valueAt = /"((?:[^"\\]|\\.)*)"|'([^']*)'|([^\s<>,;&?#|"'=\]}]+)/y;
    for (const m of s.matchAll(
      /(?<![\p{L}\p{N}._-])((?:(?:AWS|Azure|Account|Security|Target|Subject|User|Computer|Host|Service|Device|Source|Destination|Client|Agent|EDR|Asset|SIEM|Network|Custom|Storage|Log|Ticket|Incident|Full|Physical|Project|Customer|Mobile|Phone|Cloud|Serial|Tenant|Subscription|Resource|Connection|Flow|Event|اسم|الاسم) ){0,2}[\p{L}_][\p{L}\p{N}_.-]{0,68})["']?[ \t]{0,24}[=:][ \t]{0,24}/giu,
    )) {
      let key = m[1];
      if (!knownFieldName(key)) key = key.slice(key.lastIndexOf(" ") + 1);
      if (!knownFieldName(key)) continue;
      const start = m.index + m[0].length;
      valueAt.lastIndex = start;
      const match = valueAt.exec(s);
      if (!match || (match[3] !== undefined && s[valueAt.lastIndex] === "="))
        continue;
      const v = match[1] ?? match[2] ?? match[3];
      add(key, offset + start + Number(match[3] === undefined), v, offset);
    }
    for (const m of s.matchAll(
      /<(?:Data\s+Name=["']([^"']{1,80})["']|([\w.:-]{1,80}))(?:\s+[^<>]*)?>([^<>]+)</gi,
    )) {
      add(
        m[1] || m[2],
        offset + m.index + m[0].length - m[3].length - 1,
        m[3],
        offset,
      );
    }
    for (const m of s.matchAll(
      /(?:^|\s)(?:--?|\/)(node|computername|computer|server|user|username|domain|account|tenantid|subscriptionid|hostname|u)(?:[ \t]+|[:=])["']?([^\s"'|;,]+)/gi,
    )) {
      add(
        m[1].toLowerCase() === "u" ? "user" : m[1],
        offset + m.index + m[0].length - m[2].length,
        m[2],
        offset,
      );
    }
  }
  return out;
}
