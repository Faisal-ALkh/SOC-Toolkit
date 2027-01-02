import test from "node:test";
import assert from "node:assert/strict";
import { detect } from "../src/mask/detect";
import { mask } from "../src/mask/engine";
import { fresh, emptyConfig, type MaskConfig } from "../src/mask/types";

const client = {
  aliases: ["MOT", "MOC", "شركة اختبار"],
  domains: ["mot.local", "moc.local"],
};
const run = (text: string, c: Partial<MaskConfig> = client) =>
  mask({ ...fresh(), config: { ...emptyConfig, ...c }, text });

test("Masker handles single hosts with no configuration and only suggests recognizable roles", () => {
  const result = run("BLDG-DC01", {});
  assert.equal(result.text, "HOST_001");
  assert.equal(result.rows[0].suggestion, "DC");
  assert.equal(run("jumpbox", {}).text, "HOST_001");
  const text =
    "MOT-RUH-DC01 MOC-JED-DC02 MOT-SQL-PRD01 MOC-WEB02 MOT-PC1234 MOT-EXCHANGE01 MOC-SCCM01 MOT-FILESRV03 MOC-BACKUP01 MOT-PROXY02 MOC-FW01 MOT-VPN01 MOT-UNKNOWN01";
  const hosts = run(text).rows;
  assert.deepEqual(
    hosts.map((h) => h.suggestion),
    [
      "DC",
      "DC",
      "SQL",
      "WEB",
      "WORKSTATION",
      "EXCHANGE",
      "SCCM",
      "FILESERVER",
      "BACKUP",
      "PROXY",
      "FIREWALL",
      "VPN",
      undefined,
    ],
  );
  assert.equal(new Set(hosts.map((h) => h.name)).size, 13);
  assert.ok(hosts.every((h) => h.name.startsWith("CLIENT_001_HOST_")));
});

test("Aliases are literal, Unicode-aware, case-insensitive terms, not substrings", () => {
  const r = run(
    "MOT moc MoT MOC MOT-Windows Servers MOC-Linux Servers REMOTE MOTOR شركة اختبار",
  );
  assert.equal(
    r.text,
    "CLIENT_001 CLIENT_001 CLIENT_001 CLIENT_001 CLIENT_001-Windows Servers CLIENT_001-Linux Servers REMOTE MOTOR CLIENT_001",
  );
  assert.equal(r.rows[0].spans.length, 7);
  assert.equal(
    run("A[B] C++ AAB", { aliases: ["A[B]", "C++"] }).text,
    "CLIENT_001 CLIENT_001 AAB",
  );
  assert.equal(
    run("الجهاز=LAB-DC01 المستخدم خالد في شركة اختبار").text,
    "الجهاز=HOST_001 المستخدم USER_001 في CLIENT_001",
  );
});

test("Domain scoping never merges identical usernames or host labels across domains", () => {
  const r = run(
    "server01.mot.local Server01.MOT.local server01.moc.local MOT\\Ali MOC\\Ali ali@mot.local",
  );
  const host = r.rows.filter((h) => h.kind === "HOST");
  assert.equal(host.length, 2);
  assert.equal(host[0].spans.length, 2);
  assert.equal(r.rows.filter((h) => h.kind === "USER").length, 3);
  assert.ok(r.text.includes("USER_003@CLIENT_001_DOMAIN_001"));
  const a = run(
    '{"users":[{"user":"alex","domain":"east"},{"user":"alex","domain":"west"}]}',
  );
  assert.notEqual(
    JSON.parse(a.text).users[0].user,
    JSON.parse(a.text).users[1].user,
  );
});

test("Keep Windows account suffixes, shares, system principals and UNC paths", () => {
  const s =
    "MOT-DC01 mot-dc01 \\\\MOT-DC01\\ADMIN$\\Temp\\invoice.exe MOT-DC01$";
  const r = run(s);
  assert.equal(r.rows.length, 1);
  assert.equal(
    r.text,
    "CLIENT_001_HOST_001 CLIENT_001_HOST_001 \\\\CLIENT_001_HOST_001\\ADMIN$\\Temp\\invoice.exe CLIENT_001_HOST_001$",
  );
  const standard =
    "NT AUTHORITY\\SYSTEM NT AUTHORITY\\LOCAL SERVICE NT AUTHORITY\\NETWORK SERVICE ANONYMOUS LOGON ADMIN$ IPC$";
  assert.equal(run(standard).text, standard);
  const accounts = run("MOT\\svc_backup MOT\\MOT-DC01$");
  assert.match(
    accounts.text,
    /\\SERVICE_ACCOUNT_001 .*\\CLIENT_001_HOST_001\$$/,
  );
  assert.ok(
    accounts.rows.some((x) => x.kind === "SERVICE_ACCOUNT" && x.review),
  );
});

test("Commands, home paths, arguments and switches preserve structure", () => {
  const r = run(
    "powershell.exe Get-ClusterLog -Node MOT-SQL01 -TimeSpan 4 | Out-File C:\\Users\\Faisal\\AppData\\Local\\Temp\\invoice.exe",
  );
  assert.equal(
    r.text,
    "powershell.exe Get-ClusterLog -Node CLIENT_001_HOST_001 -TimeSpan 4 | Out-File C:\\Users\\USER_001\\AppData\\Local\\Temp\\invoice.exe",
  );
  assert.equal(
    run("net user john Secret123 /add").text,
    "net user USER_001 [REDACTED_PASSWORD] /add",
  );
  assert.equal(
    run("https://server.lab.local/login?token=abc&username=alice").text,
    "https://HOST_001.DOMAIN_001/login?token=[REDACTED_TOKEN]&username=USER_001",
  );
  const registry = run(
    "HKLM\\SYSTEM\\CurrentControlSet\\Services\\MOTBackup\\ImagePath",
  );
  assert.ok(registry.rows[0].protected);
  assert.equal(registry.rows[0].kind, "SERVICE");
});

test("Only organization-specific Windows SIDs are masked and privileged RIDs survive", () => {
  const builtin =
    "S-1-5-18 S-1-5-19 S-1-5-20 S-1-5-32-544 S-1-5-32-545 S-1-1-0 S-1-5-7";
  assert.equal(run(builtin).text, builtin);
  const stem = "S-1-5-21-111-222-333";
  assert.equal(
    run([500, 512, 513, 516, 1133].map((n) => stem + "-" + n).join(" ")).text,
    "DOMAIN_SID_001-500 DOMAIN_SID_001-512 DOMAIN_SID_001-513 DOMAIN_SID_001-516 UNKNOWN_ACCOUNT_SID_001",
  );
  const data = run(
    "TargetUserName=Faisal TargetDomainName=MOT TargetUserSid=" +
      stem +
      "-1235",
  );
  const user = data.rows.find((h) => h.kind === "USER")!;
  const sid = data.rows.find((h) => h.kind === "UNKNOWN_ACCOUNT_SID")!;
  assert.ok(sid.related.includes(user.id));
  const explicit = run("GroupSid=" + stem + "-1201");
  assert.equal(explicit.text, "GroupSid=GROUP_SID_001");
});

test("Versions, timestamps, evidence and field names are retained, client conflicts require review", () => {
  const line =
    "2025-02-05T10:23:11.4043391+03:00 EventID=4624 FileSize=1234 10.0.19045.4046 Version=1.2.3.4 0xC000006A S-1-5-18 powershell.exe svchost.exe T1059.001 CVE-2025-12345 ADMIN$ IPC$ REMOTE NULL N/A - ProcessGuid=cb1d292a-aa13-443a-bc38-61b63a984776 ProcessName=MOTSecurityAgent.exe";
  const r = run(line + "\n" + line);
  assert.equal(r.text, line + "\n" + line);
  const conflicts = r.rows.filter(
    (x) => x.review?.includes("client identifier") && x.protected,
  );
  assert.equal(conflicts.length, 1);
  assert.equal(conflicts[0].spans.length, 2);
  assert.equal(
    run(
      'index=mysiem host.name: "pc-1" and user.name: "bob" | table _time process.name host.name',
    ).text,
    'index=INDEX_001 host.name: "HOST_001" and user.name: "USER_001" | table _time process.name host.name',
  );
});

test("Nested JSON, CSV and XML preserve names, quotes, numeric syntax and order", () => {
  const json = run(
    '{"host":{"name":"east-fr"},"user":{"name":"bob","domain":"MOT"},"process":{"name":"svchost.exe"},"vlan":456,"EventID":4624}',
  );
  assert.deepEqual(JSON.parse(json.text), {
    host: { name: "HOST_001" },
    user: { name: "USER_001", domain: "CLIENT_001_DOMAIN_001" },
    process: { name: "svchost.exe" },
    vlan: "VLAN_001",
    EventID: 4624,
  });
  assert.deepEqual(json.blocked, []);
  const xml = run(
    '<Event><Computer>LAB-WEB01</Computer><Data Name="TargetUserName">Faisal</Data><EventID>4624</EventID></Event>',
  );
  assert.equal(
    xml.text,
    '<Event><Computer>HOST_001</Computer><Data Name="TargetUserName">USER_001</Data><EventID>4624</EventID></Event>',
  );
  const csv = run(
    'user,host,department,EventID\r\n"alice",west,"Finance, N",4624\r\n"alice",east,"Finance, N",4624',
  );
  assert.equal(
    csv.text,
    'user,host,department,EventID\r\n"USER_001",HOST_001,"DEPARTMENT_001",4624\r\n"USER_001",HOST_002,"DEPARTMENT_001",4624',
  );
});

test("Cloud, SIEM and asset metadata are recognized by context, not hexadecimal shape", () => {
  const r = run(
    "AssetId=code AgentID=9551 device.serial=23-49 tenantId=cb1d292a-aa13-443a-bc38-61b63a984776 ProcessGuid=cb1d292a-aa13-443a-bc38-61b63a984776 CaseId=567890 VLAN=43 SourceZone=Test AWS account ID: 123456789012 MAC=AA:BB:CC:DD:EE:FF phone=+966555123456 project=rain",
  );
  for (const kind of [
    "ASSET",
    "AGENT",
    "SERIAL",
    "TENANT",
    "CASE",
    "VLAN",
    "ZONE",
    "AWS_ACCOUNT",
    "MAC",
    "PHONE",
    "PROJECT",
  ])
    assert.ok(
      r.rows.some((row) => row.kind === kind),
      kind,
    );
  assert.ok(
    r.text.includes("ProcessGuid=cb1d292a-aa13-443a-bc38-61b63a984776"),
  );
  const email = run(
    "From: Jane Doe <jane@company.org> To: Bob Green <bob@company.org>",
  );
  assert.equal(
    email.text,
    "From: PERSON_001 <USER_001@DOMAIN_001> To: PERSON_002 <USER_002@DOMAIN_001>",
  );
  const syslog = run(
    "Jan 12 09:11:25 FWA %FTD-6-302013: Built outbound TCP connection 33256",
  );
  assert.equal(
    syslog.text,
    "Jan 12 09:11:25 HOST_001 %FTD-6-302013: Built outbound TCP connection 33256",
  );
});

test("Opaque tokens are not broken into spurious usernames or hostnames", () => {
  assert.deepEqual(detect("Q".repeat(200000), emptyConfig), []);
  assert.deepEqual(
    detect(
      "Zm03RgQxYXorMmdHb0xYZmlkY1Vx/rzENB1ZVSnl6c1ZLMGg="
        .repeat(2)
        .replaceAll("=", "")
        .repeat(400),
      emptyConfig,
    ),
    [],
  );
});

test("Windows JSON escaping does not turn local directory components into UNC hosts", () => {
  const data = {
    Image: "C:\\Users\\alex\\a.exe",
    Path: "C:\\Windows\\System32\\drivers\\etc\\hosts",
    share: "\\\\fileserver\\C$\\Users\\alex\\doc.pdf",
  };
  const expected = {
    Image: "C:\\Users\\USER_001\\a.exe",
    Path: data.Path,
    share: "\\\\HOST_001\\C$\\Users\\USER_001\\doc.pdf",
  };
  assert.deepEqual(JSON.parse(run(JSON.stringify(data)).text), expected);
  assert.equal(
    run("Audit: " + JSON.stringify(data)).text,
    "Audit: " + JSON.stringify(expected),
  );
});

test("Preserve connection identifiers, CEF and LEEF signatures, and SPL field lists", () => {
  const flow = "ConnectionID=abc1234 flow.id=ID1234 connId=fw777 EventID=ID101";
  assert.equal(run(flow).text, flow);
  const cef = "CEF:0|X|Y|1.2|ID101|Attack name|5|";
  assert.equal(run(cef + "suser=alice").text, cef + "suser=USER_001");
  const leef = "LEEF:1.0|X|Y|1.2|ID101|";
  assert.equal(
    run(leef + "usrName=alice\thost=alpha").text,
    leef + "usrName=USER_001\thost=HOST_001",
  );
  assert.equal(
    run("index=foo | stats count by host user src dest").text,
    "index=INDEX_001 | stats count by host user src dest",
  );
});

test("Message prefixes do not swallow the first key or account label", () => {
  assert.equal(run("Alert: user=alice").text, "Alert: user=USER_001");
  assert.equal(run("Log: host=alpha").text, "Log: host=HOST_001");
  assert.equal(
    run("ACTION: AccountName=alice AccountDomain=MOT").text,
    "ACTION: AccountName=USER_001 AccountDomain=CLIENT_001_DOMAIN_001",
  );
  assert.equal(
    run("Alert: Account Name: Faisal").text,
    "Alert: Account Name: USER_001",
  );
  assert.equal(
    run('Alert: {"MOT":"MOT","host":{"name":"east"},"user":{"name":"alice"}}')
      .text,
    'Alert: {"MOT":"CLIENT_001","host":{"name":"HOST_001"},"user":{"name":"USER_001"}}',
  );
  assert.equal(
    run("Company=Acme Ltd Acme", { aliases: ["Acme", "Acme Ltd"] }).text,
    "Company=CLIENT_001 CLIENT_001",
  );
});

test("CSV multiline quoted fields stay inside their cells", () => {
  const out = run(
    'username,host,phone\n"alice,\nbeta","foo","123456789"\n"bob ""Smith"", Jr","bar","555444333"',
  );
  assert.equal(
    out.text,
    'username,host,phone\n"USER_001","HOST_001","PHONE_001"\n"USER_002","HOST_002","PHONE_002"',
  );
  assert.deepEqual(out.blocked, []);
});
