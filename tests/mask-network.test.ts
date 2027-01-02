import assert from "node:assert/strict";
import test from "node:test";
import { network, networkWarnings } from "../src/mask/network";
import { relationships } from "../src/mask/nat";
import { emptyConfig, type Hit } from "../src/mask/types";

function parse(text: string, ...hosts: string[]) {
  const hits: Hit[] = network(text, emptyConfig);
  for (const name of hosts) {
    const start = text.indexOf(name);
    if (start >= 0)
      hits.push({
        start,
        end: start + name.length,
        kind: "HOST",
        identity: name,
      });
  }
  return relationships(
    text,
    hits.sort((a, b) => a.start - b.start),
  );
}

test("Masker IP spans keep ports and prefixes intact and canonicalize equivalent representations", () => {
  const text =
    "hxxps[:]//10[.]7[.]8[.]9:8080/ 10.7.8.9/25 https://[fd00:1234::f]:9000/ FD00:1234:0:0:0:0:0:f fd00[:]1234[:][:]f [::ffff:10.7.8.9]:443";
  const ip = network(text, { ...emptyConfig, subnets: ["10.7.8.0/25"] });
  assert.deepEqual(
    ip.map((h) => text.slice(h.start, h.end)),
    [
      "10[.]7[.]8[.]9",
      "10.7.8.9",
      "fd00:1234::f",
      "FD00:1234:0:0:0:0:0:f",
      "fd00[:]1234[:][:]f",
      "::ffff:10.7.8.9",
    ],
  );
  assert.equal(ip[0].identity, ip[1].identity);
  assert.equal(ip[2].identity, ip[3].identity);
  assert.equal(ip[3].identity, ip[4].identity);
  assert.equal(ip[5].ip?.range, "MAPPED_PRIVATE");
  assert.equal(ip[5].ip?.family, "IPV6");
  assert.equal(ip[5].ip?.net, "NET01");
});

test("Masker IP ownership and network location require separate evidence", () => {
  const seen = network(
    "1.1.1.1 9.9.9.9 192.168.1.2 fd00::1234 100.64.0.8 fe80::1 2606:4700::1111 10.1.2.3 198.51.100.2",
    { ...emptyConfig, owned: ["1.1.1.1"], internal: ["10.0.0.0/8"] },
  );
  assert.deepEqual(
    seen.map((i) => [i.ip?.owner, i.ip?.range, i.ip?.side]),
    [
      ["CLIENT_001", "PUBLIC", ""],
      ["UNKNOWN", "PUBLIC", ""],
      ["UNKNOWN", "PRIVATE", ""],
      ["UNKNOWN", "ULA", ""],
      ["UNKNOWN", "SHARED", ""],
      ["UNKNOWN", "LINKLOCAL", ""],
      ["UNKNOWN", "GLOBAL", ""],
      ["CLIENT_001", "PRIVATE", "INTERNAL"],
      ["UNKNOWN", "RESERVED", ""],
    ],
  );
  assert.ok(seen.every((h) => h.ip?.net === undefined));
});

test("Masker does not change loopbacks, timestamps, MACs or software version fields", () => {
  const input =
    '127.0.0.1 127.255.255.254 [::1]:443 ::ffff:127.0.0.1 localhost 0.0.0.0 :: 255.255.255.255 12:34:00.123 2025-11-12T01:12:13Z version=1.2.3.4 {"FileVersion":"10.0.19045.4046"} aa:bb:cc:dd:ee:ff';
  assert.deepEqual(network(input, emptyConfig), []);
  const malformed = network(
    "10.0.19045.4046 010.0.1.1 2001:::ff 999.1.1.1",
    emptyConfig,
  );
  assert.equal(malformed.length, 4);
  assert.ok(malformed.every((h) => h.review && h.protected && !h.ip));
});

test("Masker uses longest prefix IPv4 /25, /29 and IPv6 /73 for confirmed subnets only", () => {
  const config = {
    ...emptyConfig,
    subnets: [
      "10.0.0.0/25=NET01",
      "10.0.0.128/25 = NET02",
      "10.0.0.16/29",
      "fd00::/73 = NET04",
    ],
    internal: ["10.0.0.0/8"],
  };
  const hits = network(
    "10.0.0.15 10.0.0.16 10.0.0.23 10.0.0.24 10.0.0.127 10.0.0.128 10.0.1.1 fd00:0:0:0:7f::1 fd00:0:0:0:80::1",
    config,
  );
  assert.deepEqual(
    hits.map((h) => h.ip?.net),
    [
      "NET01",
      "NET03",
      "NET03",
      "NET01",
      "NET01",
      "NET02",
      undefined,
      "NET04",
      undefined,
    ],
  );
  assert.equal(
    networkWarnings({
      ...config,
      subnets: [
        ...config.subnets,
        "10.0.0.0/25",
        "10.0.0.0/33",
        "fd00::1/129",
        "10.0.1.0/24=NET01",
      ],
    }).length,
    4,
  );
});

test("Masker preserves connection scope for PAT, repeated public IP and port reuse", () => {
  const lines = [1, 2, 3].map(
    (i) =>
      "2026-01-12T02:16:13.100Z firewall=FW-" +
      i +
      " src_host=PC-" +
      i +
      " src_ip=10.0.0." +
      i +
      " src_port=10000 src_translated_ip=198.51.100.77 src_translated_port=48113 dest_ip=192.0.2.4 protocol=TCP ConnectionID=" +
      i,
  );
  const text = lines.join("\n");
  const { nat, links, warnings } = parse(
    text,
    "FW-1",
    "FW-2",
    "FW-3",
    "PC-1",
    "PC-2",
    "PC-3",
  );
  assert.deepEqual(warnings, []);
  assert.equal(nat.length, 3);
  assert.equal(links.length, 3);
  for (const [i, n] of nat.entries()) {
    assert.equal(n.type, "Source PAT");
    assert.equal(n.port, "10000");
    assert.equal(n.newPort, "48113");
    assert.equal(n.connection, String(i + 1));
    assert.equal(n.firewall, text.indexOf("FW-" + (i + 1)));
    assert.equal(n.original, text.indexOf("10.0.0." + (i + 1)));
    assert.equal(n.time, "2026-01-12T02:16:13.100Z");
    assert.equal(n.protocol, "TCP");
    assert.equal(text.slice(n.translated, n.translated + 13), "198.51.100.77");
    assert.deepEqual(links[i], [text.indexOf("PC-" + (i + 1)), n.original]);
  }
});

test("Masker detects ECS nested source and destination NAT with IPv6 and separates array records", () => {
  const event = {
    source: { ip: "fd00::1", port: 443, nat: { ip: "2001:db8::5", port: 443 } },
    destination: {
      ip: "2001:db8::33",
      port: 80,
      nat: { ip: "fd00::12", port: 8080 },
    },
    host: { name: "SQL1", ip: ["10.0.1.1", "10.0.1.2"] },
    network: { transport: "tcp" },
  };
  const { nat, links } = parse(
    JSON.stringify([event, { ...event, host: {} }], null, 2),
    "SQL1",
  );
  assert.equal(links.length, 2);
  assert.deepEqual(
    nat.map((n) => n.type),
    ["Source NAT", "Destination PAT", "Source NAT", "Destination PAT"],
  );
  assert.deepEqual(
    nat.map((n) => n.newPort),
    ["443", "8080", "443", "8080"],
  );
  assert.ok(nat.every((n) => n.protocol === "tcp"));
});

test("Masker key-value, delimited, CEF, Firepower, XML, LogRhythm and flat ECS records", () => {
  for (const sample of [
    "SourceIP=10.0.0.1\nSourcePort=1000\nTranslatedSourceIP=192.0.2.83\nTranslatedSourcePort=2000",
    'source_ip,source_port,source_translated_ip,source_translated_port\r\n10.0.0.1,1000,"192.0.2.83",2000',
    "CEF:0|vendor|fw|0|1|nat|5|src=10.0.0.1 spt=1000 sourceTranslatedAddress=192.0.2.83 sourceTranslatedPort=2000",
    "%FTD-6-430002: SrcIP: 10.0.0.1, SrcPort: 1000, NAT_InitiatorIP: 192.0.2.83, NAT_InitiatorPort: 2000",
    "<event><src>10.0.0.1</src><sport>1000</sport><snat>192.0.2.83</snat><snatport>2000</snatport></event>",
    "OriginIP=10.0.0.1 OriginPort=1000 OriginNATIP=192.0.2.83 OriginNATPort=2000",
    "source.ip=10.0.0.1 source.port=1000 source.nat.ip=192.0.2.83 source.nat.port=2000",
  ]) {
    const { nat } = parse(sample);
    assert.equal(nat.length, 1, sample);
    assert.equal(nat[0].type, "Source PAT", sample);
    assert.equal(nat[0].port, "1000", sample);
    assert.equal(nat[0].newPort, "2000", sample);
  }
});

test("Masker correlates explicit Cisco translations and teardown without linking another firewall", () => {
  const text = [
    "Jan 12 09:11:25 FWA %FTD-6-302013: Built outbound TCP connection 33256 for outside:192.0.2.7/443 (192.0.2.7/443) to inside:10.0.0.2/33333 (203.0.113.5/55555)",
    "Jan 12 09:12:01 FWB %FTD-6-302014: Teardown TCP connection 33256 for outside:192.0.2.7/443 to inside:10.0.0.2/33333 duration 0:00:36",
    "Jan 12 09:13:31 FWA %FTD-6-302014: Teardown TCP connection 33256 for outside:192.0.2.7/443 to inside:10.0.0.2/33333 duration 0:02:06",
    "Jan 12 09:14:21 %ASA-6-305011: Built dynamic TCP translation from inside:10.0.0.3/1234 to outside:203.0.113.5/64321",
  ].join("\n");
  const { nat } = relationships(text, [
    ...network(text, emptyConfig),
    ...[...text.matchAll(/FW[AB]/g)].map((m) => ({
      kind: "HOST",
      start: m.index,
      end: m.index + 3,
      identity: m[0],
    })),
  ]);
  assert.equal(nat.length, 2);
  assert.equal(nat[0].teardown, "Jan 12 09:13:31");
  assert.deepEqual(
    nat.map((n) => [n.type, n.port, n.newPort]),
    [
      ["Source PAT", "33333", "55555"],
      ["dynamic Address PAT", "1234", "64321"],
    ],
  );
});

test("Masker never fabricates NAT or host links from unrelated addresses, blank lines or ambiguous fields", () => {
  for (const line of [
    "src_ip=10.0.0.1 dst_ip=203.0.113.1",
    "HOST1 10.0.0.1 203.0.113.1",
    "SourceIP=10.0.0.1\n\nTranslatedSourceIP=203.0.113.1",
    "src_ip=10.0.0.1 src_ip=10.0.0.2 src_translated_ip=203.0.113.1",
  ]) {
    const { nat, links } = parse(line, "HOST1");
    assert.equal(nat.length, 0);
    assert.equal(links.length, 0);
  }
  assert.equal(parse("src_translated_ip=10.0.0.3").warnings.length, 1);
});

test("Masker preserves file and browser versions and still masks IPs in commands", () => {
  const input = "app-1.2.3.4.exe Chrome/120.0.0.4 -v 1.2.3.4";
  const found = network(input, emptyConfig);
  assert.equal(found.length, 2);
  assert.ok(found[0].protected && found[0].review);
  assert.equal(found[1].identity, "1.2.3.4");
  assert.equal(found[1].start, input.lastIndexOf("1.2.3.4"));
});

test("Masker retains one static NAT per connection and rejects mismatched teardown ports", () => {
  const base =
    "Protocol=UDP ConnectionID=54 DestinationIP=10.0.0.5 TranslatedDestinationIP=192.0.2.4 NATType=static";
  const text = [
    base + " Action=open DestinationPort=53",
    "2026-04-01T11:03:56Z " + base + " Action=closed DestinationPort=52",
    "2026-04-01T11:08:56Z " + base + " Action=closed DestinationPort=53",
  ].join("\n");
  const { nat } = parse(text);
  assert.equal(nat[0].type, "static Destination NAT");
  assert.equal(nat[0].teardown, "2026-04-01T11:08:56Z");
  assert.equal(nat.length, 2);
});
