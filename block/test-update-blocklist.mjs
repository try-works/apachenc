// Offline tests for the apachenc blocklist generator (block/update.mjs) and
// its checked-in outputs. Zero dependencies, no network access.
//
// Run: node block/test-update-blocklist.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync, unlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  buildBlocklist,
  collapseCidrs,
  formatIpv4,
  formatIpv6,
  ipv4RangeToCidrs,
  ipv6RangeToCidrs,
  parseAnthropicCrawlerPrefixes,
  parseAnthropicServicePrefixes,
  parseArinAutnums,
  parseCidr,
  parseIpv4,
  parseIpv6,
  parseRipeAnnouncedPrefixes,
  renderBlocklistJson,
  renderCloudflareWorker,
  renderInlineWafExpression,
  renderIpListText,
  renderNftables,
  renderOutputs,
  renderSourcesCsv,
  renderWafExpression,
  validateSourceCidr,
} from "./update.mjs";

const BLOCK_DIR = path.dirname(fileURLToPath(import.meta.url));

const EXPECTED_ASNS = [4167, 60808, 399358, 400243, 401551];
const EXPECTED_IPV4 = [
  "34.152.124.140/32",
  "34.153.21.190/32",
  "34.162.27.34/32",
  "34.162.86.102/32",
  "34.162.90.102/32",
  "34.162.111.78/32",
  "34.162.153.71/32",
  "34.162.191.81/32",
  "34.162.230.222/32",
  "34.162.244.71/32",
  "34.186.252.4/32",
  "136.79.143.251/32",
  "136.83.20.215/32",
  "153.61.208.0/20",
  "160.79.104.0/21",
  "209.249.57.0/24",
  "216.73.216.0/22",
];
const EXPECTED_IPV6 = ["2607:6bc0::/48", "2607:6bc0:11::/48"];
const EXPECTED_ALL = [...EXPECTED_IPV4, ...EXPECTED_IPV6];

const EXPECTED_SOURCE_URLS = [
  "https://rdap.arin.net/registry/entity/AP-2440",
  "https://claude.com/crawling/bots.json",
  "https://platform.claude.com/docs/en/api/ip-addresses.md",
  "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}&min_peers_seeing=10",
];

const OUTPUT_PATHS = [
  "data/anthropic.json",
  "data/ips.txt",
  "anthropic.nft",
  "cloudflare/rule.txt",
  "cloudflare/rule-inline.txt",
  "cloudflare/sources.csv",
  "cloudflare-worker.js",
];

// Fixture prefixes from the current upstream sources.
// Crawler prefixes from bots.json prefixes[].ipv4Prefix.
const CRAWLER_PREFIXES = [
  "216.73.216.0/22",
  "34.162.230.222/32",
  "34.162.244.71/32",
  "34.162.191.81/32",
  "34.162.86.102/32",
  "136.79.143.251/32",
  "136.83.20.215/32",
  "34.162.111.78/32",
  "34.162.90.102/32",
  "34.162.27.34/32",
  "34.152.124.140/32",
  "34.153.21.190/32",
  "34.186.252.4/32",
  "34.162.153.71/32",
  "153.61.208.192/27",
];
// Service outbound prefixes from the API IP addresses docs.
const SERVICE_PREFIXES = ["160.79.104.0/21", "153.61.208.0/20"];
// Routed prefixes from RIPE Stat announced-prefixes for the five ASNs.
const ROUTED_PREFIXES = [
  "209.249.57.0/24",
  "160.79.104.0/23",
  "2607:6bc0::/48",
  "2607:6bc0:11::/48",
];
const ALL_UPSTREAM = [...CRAWLER_PREFIXES, ...SERVICE_PREFIXES, ...ROUTED_PREFIXES];
const GENERATED_AT = "2026-12-21T00:00:00.000Z";

function readBlockFile(relativePath) {
  return readFileSync(path.join(BLOCK_DIR, ...relativePath.split("/")), "utf8");
}

function buildFixtureList(overrides = {}) {
  return buildBlocklist({
    asns: EXPECTED_ASNS,
    generatedAt: GENERATED_AT,
    crawlerPrefixes: CRAWLER_PREFIXES,
    servicePrefixes: SERVICE_PREFIXES,
    routedPrefixes: ROUTED_PREFIXES,
    ...overrides,
  });
}

function serviceDoc(outboundLines) {
  return [
    "# IP addresses",
    "",
    "Intro prose.",
    "",
    "## Outbound IP addresses",
    "",
    "These are used for outbound API traffic:",
    "",
    "```text",
    ...outboundLines,
    "```",
    "",
  ].join("\n");
}

const SERVICE_DOC = [
  "# IP addresses",
  "",
  "Intro prose.",
  "",
  "## Outbound IP addresses",
  "",
  "These are used for outbound API traffic:",
  "",
  "```text",
  "160.79.104.0/21",
  "153.61.208.0/20",
  "```",
  "",
  "Additional outbound addresses:",
  "",
  "### IPv4",
  "",
  "```text",
  "160.79.104.0/21",
  "```",
  "",
  "## Inbound IP addresses",
  "",
  "```text",
  "2607:6bc0::/48",
  "153.61.224.0/22",
  "```",
  "",
  "## Phased-out IP addresses",
  "",
  "```text",
  "34.162.46.92/32",
  "```",
  "",
].join("\n");

function requestWithAsn(asn) {
  return { cf: { asn } };
}

function requestWithIp(ip) {
  return { headers: new Headers({ "CF-Connecting-IP": ip }) };
}

async function withWorker(fn) {
  const source = readBlockFile("cloudflare-worker.js");
  const tmpFile = path.join(os.tmpdir(), "apachenc-worker-" + process.pid + "-" + randomUUID() + ".mjs");
  writeFileSync(tmpFile, source, "utf8");
  try {
    const worker = await import(pathToFileURL(tmpFile).href);
    return await fn(worker, source);
  } finally {
    try {
      unlinkSync(tmpFile);
    } catch {
      // The temporary file may already be gone; nothing else to clean up.
    }
  }
}

// ---------------------------------------------------------------------------
// A. IPv4 and IPv6 parsing and formatting
// ---------------------------------------------------------------------------

test("parseIpv4 parses valid dotted-quad IPv4 addresses", () => {
  assert.equal(parseIpv4("0.0.0.0"), 0);
  assert.equal(parseIpv4("255.255.255.255"), 4294967295);
  assert.equal(parseIpv4("1.2.3.4"), 16909060);
  assert.equal(parseIpv4("153.61.208.10"), 2570965002);
  assert.equal(parseIpv4("8.8.8.8"), 134744072);
  // Surrounding whitespace is trimmed.
  assert.equal(parseIpv4("  1.2.3.4  "), 16909060);
  assert.equal(parseIpv4("\t153.61.208.10\n"), 2570965002);
});

test("parseIpv4 rejects malformed IPv4 addresses", () => {
  const invalid = [
    "01.2.3.4",
    "1.02.3.4",
    "1.2.3.04",
    "1.2.3.0004",
    "256.0.0.1",
    "1.2.3.256",
    "999.1.1.1",
    "1.2.3",
    "1.2.3.4.5",
    "1..3.4",
    "1.2.3.",
    ".1.2.3",
    "a.b.c.d",
    "1.2.3.x",
    "1.2.3.4a",
    "-1.2.3.4",
    "1.2.3.-4",
    "+1.2.3.4",
    "1.2.3. 4",
    "1.2.3.4 5",
    "",
    "   ",
    null,
    undefined,
    123,
    16909060,
  ];
  for (const value of invalid) {
    assert.equal(parseIpv4(value), null, "expected parseIpv4(" + JSON.stringify(value) + ") to return null");
  }
});

test("formatIpv4 formats values and roundtrips", () => {
  assert.equal(formatIpv4(0), "0.0.0.0");
  assert.equal(formatIpv4(1), "0.0.0.1");
  assert.equal(formatIpv4(16909060), "1.2.3.4");
  assert.equal(formatIpv4(2570965002), "153.61.208.10");
  assert.equal(formatIpv4(4294967295), "255.255.255.255");
  for (const text of ["0.0.0.0", "1.2.3.4", "8.8.8.8", "153.61.208.10", "255.255.255.255"]) {
    assert.equal(formatIpv4(parseIpv4(text)), text);
  }
});

test("formatIpv4 throws RangeError for out-of-range or non-integer values", () => {
  const invalid = [-1, 4294967296, 1.5, NaN, Infinity, -Infinity, "1.2.3.4", null, undefined, 4294967296n, -1n];
  for (const value of invalid) {
    assert.throws(() => formatIpv4(value), RangeError, "expected RangeError for " + String(value));
  }
});

test("parseIpv6 parses valid IPv6 forms", () => {
  assert.equal(parseIpv6("::"), 0n);
  assert.equal(parseIpv6("::1"), 1n);
  assert.equal(parseIpv6("  ::1  "), 1n);
  assert.equal(parseIpv6("2607:6bc0::"), 0x26076bc0n << 96n);
  assert.equal(parseIpv6("2607:6bc0:11::"), 0x26076bc00011n << 80n);
  assert.equal(parseIpv6("2607:6bc0:0:0:0:0:0:1"), (0x26076bc0n << 96n) | 1n);
  assert.equal(parseIpv6("1:2:3:4:5:6:7:8"), (1n << 112n) | (2n << 96n) | (3n << 80n) | (4n << 64n) | (5n << 48n) | (6n << 32n) | (7n << 16n) | 8n);
  assert.equal(parseIpv6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), (1n << 128n) - 1n);
  // Uppercase hex digits are accepted.
  assert.equal(parseIpv6("2607:6BC0::11"), 0x26076bc0n << 96n | 0x11n);
  assert.equal(parseIpv6("2607:6BC0::11"), parseIpv6("2607:6bc0::11"));
  assert.equal(parseIpv6("ABCD:EF01::"), 0xabcdef01n << 96n);
  // Embedded dotted IPv4, including the IPv4-mapped prefix.
  assert.equal(parseIpv6("::ffff:153.61.208.10"), 0xffff993dd00an);
  assert.equal(parseIpv6("0:0:0:0:0:ffff:153.61.208.10"), 0xffff993dd00an);
  assert.equal(parseIpv6("::ffff:9901:d00a"), 0xffff9901d00an);
});

test("parseIpv6 rejects malformed IPv6 addresses", () => {
  const invalid = [
    "",
    "   ",
    ":::",
    "::::",
    "1::2::3",
    "2607::6bc0::",
    "1:2:3:4:5:6:7",
    "1:2:3:4:5:6:7:8:9",
    "1:2:3:4:5:6:7:8::",
    "2607:6bc0:1:2:3:4:5:6:7",
    "gggg::1",
    "12345::1",
    "2607:6bc0:xyz::",
    "1:2:3:4:5:6:7:g",
    "fe80::1%eth0",
    "fe80::1%25eth0",
    "2607: 6bc0::",
    ":1",
    "1:",
    "::ffff:153.61.208.256",
    "::ffff:153.61.208",
    "1:2:3:4:5:6:7:153.61.208.10",
    null,
    undefined,
    123,
  ];
  for (const value of invalid) {
    assert.equal(parseIpv6(value), null, "expected parseIpv6(" + JSON.stringify(value) + ") to return null");
  }
});

test("formatIpv6 produces RFC 5952 canonical form", () => {
  assert.equal(formatIpv6(0n), "::");
  assert.equal(formatIpv6(1n), "::1");
  assert.equal(formatIpv6(0x26076bc0n << 96n), "2607:6bc0::");
  assert.equal(formatIpv6(0x26076bc00011n << 80n), "2607:6bc0:11::");
  assert.equal(formatIpv6(0xffff993dd00an), "::ffff:993d:d00a");
  // Lowercase hex output even when the parsed input was uppercase.
  assert.equal(formatIpv6(parseIpv6("2607:6BC0:0011::")), "2607:6bc0:11::");
  // A single zero group is never compressed.
  assert.equal(formatIpv6(parseIpv6("2001:db8:0:1:2:3:4:5")), "2001:db8:0:1:2:3:4:5");
  assert.equal(formatIpv6(parseIpv6("2001:db8:1:0:2:3:4:5")), "2001:db8:1:0:2:3:4:5");
  assert.equal(formatIpv6(parseIpv6("1:2:3:4:5:6:0:8")), "1:2:3:4:5:6:0:8");
  // The longest zero run wins.
  assert.equal(formatIpv6(parseIpv6("2001:db8:0:0:1:0:0:0")), "2001:db8:0:0:1::");
  assert.equal(formatIpv6(parseIpv6("0:0:0:1:0:0:0:0")), "0:0:0:1::");
  // Ties are broken leftmost.
  assert.equal(formatIpv6(parseIpv6("2001:db8:0:0:1:0:0:1")), "2001:db8::1:0:0:1");
  assert.equal(formatIpv6(parseIpv6("1:0:0:2:0:0:3:4")), "1::2:0:0:3:4");
  // Leading and trailing runs.
  assert.equal(formatIpv6(parseIpv6("0:0:1:2:3:4:5:6")), "::1:2:3:4:5:6");
  assert.equal(formatIpv6(parseIpv6("1:2:3:4:5:6:7:0")), "1:2:3:4:5:6:7:0");
  assert.equal(formatIpv6((1n << 128n) - 1n), "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
});

test("formatIpv6 roundtrips canonical forms and rejects out-of-range values", () => {
  const canonical = [
    "::",
    "::1",
    "2607:6bc0::",
    "2607:6bc0:11::",
    "2001:db8:0:1:2:3:4:5",
    "2001:db8::1:0:0:1",
    "0:0:0:1::",
    "2607:6bc0:0:8000::",
    "::ffff:993d:d00a",
    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
  ];
  for (const text of canonical) {
    assert.equal(formatIpv6(parseIpv6(text)), text);
  }
  const invalid = [-1n, 1n << 128n, (1n << 128n) + 1n, -1, 1.5, NaN, "::1", null, undefined];
  for (const value of invalid) {
    assert.throws(() => formatIpv6(value), RangeError, "expected RangeError for " + String(value));
  }
});

// ---------------------------------------------------------------------------
// B. CIDR parsing, validation, and collapse
// ---------------------------------------------------------------------------

test("parseCidr parses IPv4 and IPv6 CIDRs with canonical metadata", () => {
  const v4 = parseCidr("153.61.208.0/20");
  assert.ok(v4);
  assert.equal(v4.family, 4);
  assert.equal(v4.prefix, 20);
  assert.equal(v4.canonical, "153.61.208.0/20");
  const v4Start = (153n << 24n) | (61n << 16n) | (208n << 8n);
  assert.equal(BigInt(v4.start), v4Start);
  assert.equal(BigInt(v4.end), v4Start + 4095n);

  const v6 = parseCidr("2607:6bc0::/48");
  assert.ok(v6);
  assert.equal(v6.family, 6);
  assert.equal(v6.prefix, 48);
  assert.equal(v6.canonical, "2607:6bc0::/48");
  const v6Start = 0x26076bc0n << 96n;
  assert.equal(BigInt(v6.start), v6Start);
  assert.equal(BigInt(v6.end), v6Start + (1n << 80n) - 1n);

  assert.equal(parseCidr("  153.61.208.0/20  ").canonical, "153.61.208.0/20");
  assert.equal(parseCidr("0.0.0.0/0").prefix, 0);
  assert.equal(BigInt(parseCidr("0.0.0.0/0").end), 4294967295n);
  assert.equal(parseCidr("34.152.124.140/32").canonical, "34.152.124.140/32");
  assert.equal(parseCidr("::/0").prefix, 0);
  assert.equal(BigInt(parseCidr("::/0").end), (1n << 128n) - 1n);
  assert.equal(parseCidr("2607:6BC0:11::/48").canonical, "2607:6bc0:11::/48");
});

test("parseCidr rejects malformed CIDRs and host bits", () => {
  const invalid = [
    "1.2.3.4",
    "1.2.3.4/33",
    "1.2.3.4/024",
    "1.2.3.4/20",
    "2607:6bc0::/129",
    "2607:6bc0::/48/1",
    "2607:6bc0::1/48",
    "not-a-cidr",
    "",
    "   ",
    "/24",
    "1.2.3.0/",
    "1.2.3.0/-1",
    "1.2.3.0/+24",
    "1.2.3.0/ 24",
    "1.2.3.0/32/extra",
    "256.1.1.0/24",
    "2607:6bc0::gg/48",
    "2607:6bc0::/128/",
    null,
    undefined,
    153,
  ];
  for (const value of invalid) {
    assert.equal(parseCidr(value), null, "expected parseCidr(" + JSON.stringify(value) + ") to return null");
  }
});

test("validateSourceCidr accepts every expected Anthropic range and other global ranges", () => {
  const accepted = [
    ...EXPECTED_ALL,
    ...CRAWLER_PREFIXES,
    ...SERVICE_PREFIXES,
    ...ROUTED_PREFIXES,
    "8.8.8.0/24",
    "1.1.1.0/24",
    "9.9.9.0/24",
    "2606:4700::/32",
    "2001:4860::/32",
  ];
  for (const cidr of accepted) {
    assert.doesNotThrow(() => validateSourceCidr(cidr), "expected " + cidr + " to be accepted");
  }
});

test("validateSourceCidr rejects overbroad, non-global, special-use, and intersecting ranges", () => {
  const rejected = [
    // Overbroad prefixes.
    "0.0.0.0/0",
    "8.0.0.0/7",
    "2600::/15",
    "2607::/15",
    // IPv4 non-global and special-use ranges.
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.1.0/24",
    "127.0.0.1/32",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "198.18.0.0/15",
    // IPv6 non-global, IPv4-mapped, and special-use ranges.
    "::/128",
    "::1/128",
    "::ffff:153.61.208.10/128",
    "fe80::/10",
    "fc00::/7",
    "ff00::/8",
    "64:ff9b::/96",
    "2001:db8::/32",
    "2001::/32",
    "2002::/16",
    "3fff::/20",
    // Prefixes that are within a global parent but intersect special-use space.
    "192.168.0.0/15",
    "192.0.0.0/23",
    "2001::/16",
    // Malformed input is rejected too.
    "not-a-cidr",
    "1.2.3.4",
    "10.0.0.0/33",
  ];
  for (const cidr of rejected) {
    assert.throws(() => validateSourceCidr(cidr), Error, "expected " + cidr + " to be rejected");
  }
});

test("collapseCidrs dedupes and merges contained, overlapping, and adjacent ranges", () => {
  assert.deepEqual(collapseCidrs([]), { ipv4: [], ipv6: [] });
  // Duplicates.
  assert.deepEqual(collapseCidrs(["1.2.3.0/24", "1.2.3.0/24"]), { ipv4: ["1.2.3.0/24"], ipv6: [] });
  // Contained prefix.
  assert.deepEqual(collapseCidrs(["1.2.0.0/21", "1.2.0.0/23"]), { ipv4: ["1.2.0.0/21"], ipv6: [] });
  assert.deepEqual(collapseCidrs(["1.2.0.0/23", "1.2.0.0/21"]), { ipv4: ["1.2.0.0/21"], ipv6: [] });
  // Overlapping/contained smaller pieces.
  assert.deepEqual(collapseCidrs(["1.2.3.0/24", "1.2.3.128/25"]), { ipv4: ["1.2.3.0/24"], ipv6: [] });
  // Adjacent /32 pair becomes a /31.
  assert.deepEqual(collapseCidrs(["1.2.3.4/32", "1.2.3.5/32"]), { ipv4: ["1.2.3.4/31"], ipv6: [] });
  assert.deepEqual(collapseCidrs(["1.2.3.5/32", "1.2.3.4/32"]), { ipv4: ["1.2.3.4/31"], ipv6: [] });
  // Adjacent /31 pair becomes a /30.
  assert.deepEqual(collapseCidrs(["1.2.3.4/31", "1.2.3.6/31"]), { ipv4: ["1.2.3.4/30"], ipv6: [] });
  // Adjacent blocks cascade into a larger aligned prefix.
  assert.deepEqual(
    collapseCidrs(["10.1.0.0/24", "10.1.1.0/24", "10.1.2.0/24", "10.1.3.0/24"]),
    { ipv4: ["10.1.0.0/22"], ipv6: [] },
  );
  // Non-adjacent blocks stay separate.
  assert.deepEqual(collapseCidrs(["1.2.3.0/24", "1.2.5.0/24"]), { ipv4: ["1.2.3.0/24", "1.2.5.0/24"], ipv6: [] });
});

test("collapseCidrs merges adjacent IPv6 halves of a /48", () => {
  assert.deepEqual(
    collapseCidrs(["2607:6bc0::/49", "2607:6bc0:0:8000::/49"]),
    { ipv4: [], ipv6: ["2607:6bc0::/48"] },
  );
  assert.deepEqual(
    collapseCidrs(["2607:6bc0:0:8000::/49", "2607:6bc0::/49"]),
    { ipv4: [], ipv6: ["2607:6bc0::/48"] },
  );
  // Four adjacent /50 quarters also collapse to the parent /48.
  assert.deepEqual(
    collapseCidrs(["2607:6bc0::/50", "2607:6bc0:0:4000::/50", "2607:6bc0:0:8000::/50", "2607:6bc0:0:c000::/50"]),
    { ipv4: [], ipv6: ["2607:6bc0::/48"] },
  );
});

test("collapseCidrs sorts numerically, separates families, and ignores malformed entries", () => {
  const result = collapseCidrs([
    "2607:6bc0:11::/48",
    "216.73.216.0/22",
    "136.79.143.251/32",
    "not-a-cidr",
    "2607:6bc0::/48",
    "34.162.244.71/32",
    "",
    null,
    42,
    "1.2.3.4/33",
    "1.2.3.4/24",
  ]);
  assert.deepEqual(result, {
    ipv4: ["34.162.244.71/32", "136.79.143.251/32", "216.73.216.0/22"],
    ipv6: ["2607:6bc0::/48", "2607:6bc0:11::/48"],
  });
});

test("collapseCidrs collapses the combined upstream fixture to the expected 17 IPv4 + 2 IPv6 prefixes", () => {
  const result = collapseCidrs(ALL_UPSTREAM);
  assert.deepEqual(result, { ipv4: EXPECTED_IPV4, ipv6: EXPECTED_IPV6 });
  const reversed = collapseCidrs([...ALL_UPSTREAM].reverse());
  assert.deepEqual(reversed, { ipv4: EXPECTED_IPV4, ipv6: EXPECTED_IPV6 });
  assert.equal(result.ipv4.length, 17);
  assert.equal(result.ipv6.length, 2);
});

// ---------------------------------------------------------------------------
// C. Inclusive range to CIDR conversion
// ---------------------------------------------------------------------------

test("ipv4RangeToCidrs converts inclusive ranges to minimal CIDR lists", () => {
  assert.deepEqual(ipv4RangeToCidrs(parseIpv4("1.2.3.4"), parseIpv4("1.2.3.4")), ["1.2.3.4/32"]);
  assert.deepEqual(ipv4RangeToCidrs(parseIpv4("1.2.3.0"), parseIpv4("1.2.3.255")), ["1.2.3.0/24"]);
  assert.deepEqual(
    ipv4RangeToCidrs(parseIpv4("1.2.3.1"), parseIpv4("1.2.3.6")),
    ["1.2.3.1/32", "1.2.3.2/31", "1.2.3.4/31", "1.2.3.6/32"],
  );
  assert.deepEqual(ipv4RangeToCidrs(0, 0xffffffff), ["0.0.0.0/0"]);
  assert.deepEqual(ipv4RangeToCidrs(0, 255), ["0.0.0.0/24"]);
});

test("ipv4RangeToCidrs returns [] for invalid ranges", () => {
  assert.deepEqual(ipv4RangeToCidrs(parseIpv4("1.2.3.6"), parseIpv4("1.2.3.1")), []);
  assert.deepEqual(ipv4RangeToCidrs(10, 9), []);
  assert.deepEqual(ipv4RangeToCidrs(-1, 10), []);
  assert.deepEqual(ipv4RangeToCidrs(0, 4294967296), []);
  assert.deepEqual(ipv4RangeToCidrs(1.5, 2), []);
  assert.deepEqual(ipv4RangeToCidrs("1", "2"), []);
});

test("ipv6RangeToCidrs converts inclusive 128-bit ranges to minimal CIDR lists", () => {
  const base = parseIpv6("2607:6bc0::");
  assert.deepEqual(ipv6RangeToCidrs(base, base), ["2607:6bc0::/128"]);
  assert.deepEqual(ipv6RangeToCidrs(base, base + 0xffffffffffffffffn), ["2607:6bc0::/64"]);
  assert.deepEqual(ipv6RangeToCidrs(base + 1n, base + 2n), ["2607:6bc0::1/128", "2607:6bc0::2/128"]);
  assert.deepEqual(ipv6RangeToCidrs(0n, (1n << 128n) - 1n), ["::/0"]);
});

test("ipv6RangeToCidrs returns [] for invalid ranges", () => {
  const base = parseIpv6("2607:6bc0::");
  assert.deepEqual(ipv6RangeToCidrs(base + 2n, base + 1n), []);
  assert.deepEqual(ipv6RangeToCidrs(-1n, 0n), []);
  assert.deepEqual(ipv6RangeToCidrs(1n << 128n, 1n << 128n), []);
  assert.deepEqual(ipv6RangeToCidrs(0, 1), []);
  assert.deepEqual(ipv6RangeToCidrs(base, base + (1n << 128n)), []);
});

// ---------------------------------------------------------------------------
// D. Source parsers (inline fixtures, no network)
// ---------------------------------------------------------------------------

test("parseArinAutnums extracts, dedupes, and sorts valid AP-2440 ASNs", () => {
  const fixture = {
    handle: "AP-2440",
    autnums: [
      { startAutnum: 4167, endAutnum: 4167 },
      { startAutnum: 60808, endAutnum: 60808 },
      { startAutnum: 399358, endAutnum: 399358 },
      { startAutnum: 400243, endAutnum: 400243 },
      { startAutnum: 401551, endAutnum: 401551 },
    ],
  };
  assert.deepEqual(parseArinAutnums(fixture), [4167, 60808, 399358, 400243, 401551]);
  const duplicated = {
    handle: "AP-2440",
    autnums: [
      { startAutnum: 401551, endAutnum: 401551 },
      { startAutnum: 60808, endAutnum: 60808 },
      { startAutnum: 4167, endAutnum: 4167 },
      { startAutnum: 60808, endAutnum: 60808 },
      { startAutnum: 400243, endAutnum: 400243 },
      { startAutnum: 399358, endAutnum: 399358 },
      { startAutnum: 4167, endAutnum: 4167 },
    ],
  };
  assert.deepEqual(parseArinAutnums(duplicated), [4167, 60808, 399358, 400243, 401551]);
});

test("parseArinAutnums skips malformed entries, including missing endAutnum", () => {
  const fixture = {
    handle: "AP-2440",
    autnums: [
      { startAutnum: 4167, endAutnum: 4167 },
      null,
      undefined,
      "60808",
      {},
      { startAutnum: "60808", endAutnum: "60808" },
      { startAutnum: 60808.5, endAutnum: 60808.5 },
      { startAutnum: 0, endAutnum: 0 },
      { startAutnum: -5, endAutnum: -5 },
      { startAutnum: 400243, endAutnum: 400244 },
      { startAutnum: 4294967296, endAutnum: 4294967296 },
      { startAutnum: 9999 },
      { startAutnum: 8888, endAutnum: undefined },
    ],
  };
  assert.deepEqual(parseArinAutnums(fixture), [4167], "malformed autnums entries (including missing endAutnum) must be skipped");
});

test("parseArinAutnums rejects wrong handles and malformed payload shapes", () => {
  const validAutnums = [{ startAutnum: 4167, endAutnum: 4167 }];
  assert.deepEqual(parseArinAutnums({ handle: "AP-OTHER", autnums: validAutnums }), []);
  assert.deepEqual(parseArinAutnums({ handle: "ap-2440", autnums: validAutnums }), []);
  const badPayloads = [
    null,
    undefined,
    "AP-2440",
    42,
    [],
    {},
    { handle: "AP-2440" },
    { handle: "AP-2440", autnums: null },
    { handle: "AP-2440", autnums: "nope" },
  ];
  for (const payload of badPayloads) {
    assert.deepEqual(parseArinAutnums(payload), [], "expected [] for " + JSON.stringify(payload));
  }
});

test("parseRipeAnnouncedPrefixes preserves order, dedupes, and handles empty data", () => {
  const fixture = {
    data: {
      prefixes: [
        { prefix: "2607:6bc0:11::/48" },
        { prefix: "2607:6bc0::/48" },
        { prefix: "160.79.104.0/23" },
      ],
    },
  };
  assert.deepEqual(parseRipeAnnouncedPrefixes(fixture), ["2607:6bc0:11::/48", "2607:6bc0::/48", "160.79.104.0/23"]);
  const deduped = {
    data: {
      prefixes: [
        { prefix: "160.79.104.0/21" },
        { prefix: "160.79.104.0/21" },
        { prefix: "2607:6bc0::/48" },
        { prefix: "160.79.104.0/21" },
      ],
    },
  };
  assert.deepEqual(parseRipeAnnouncedPrefixes(deduped), ["160.79.104.0/21", "2607:6bc0::/48"]);
  assert.deepEqual(parseRipeAnnouncedPrefixes({ data: { prefixes: [] } }), []);
  const emptyPayloads = [null, undefined, {}, { data: null }, { data: {} }, { data: { prefixes: null } }, { data: { prefixes: "nope" } }, 42];
  for (const payload of emptyPayloads) {
    assert.deepEqual(parseRipeAnnouncedPrefixes(payload), [], "expected [] for " + JSON.stringify(payload));
  }
});

test("parseRipeAnnouncedPrefixes throws on invalid, malformed, or non-global prefixes", () => {
  const invalidEntries = [
    { prefix: "10.0.0.0/8" },
    { prefix: "not-a-prefix" },
    { prefix: 123 },
    { prefix: "160.79.104.1/21" },
    { prefix: "0.0.0.0/0" },
    { prefix: "::1/128" },
    { prefix: "" },
    {},
    null,
    "160.79.104.0/21",
  ];
  for (const entry of invalidEntries) {
    assert.throws(
      () => parseRipeAnnouncedPrefixes({ data: { prefixes: [entry] } }),
      Error,
      "expected RIPE entry " + JSON.stringify(entry) + " to throw",
    );
  }
});

test("parseAnthropicCrawlerPrefixes extracts canonical prefixes, dedupes, and handles missing data", () => {
  const fixture = {
    creationTime: "2026-12-21T00:00:00Z",
    prefixes: [
      { ipv4Prefix: "216.73.216.0/22" },
      { ipv4Prefix: "153.61.208.192/27" },
      { ipv6Prefix: "2607:6bc0::/48" },
    ],
  };
  assert.deepEqual(parseAnthropicCrawlerPrefixes(fixture), ["216.73.216.0/22", "153.61.208.192/27", "2607:6bc0::/48"]);
  const deduped = {
    creationTime: "2026-12-21T00:00:00Z",
    prefixes: [
      { ipv4Prefix: "216.73.216.0/22" },
      { ipv4Prefix: "216.73.216.0/22" },
      { ipv4Prefix: "153.61.208.192/27" },
      { ipv6Prefix: "2607:6bc0::/48" },
      { ipv6Prefix: "2607:6BC0:0:0:0:0:0:0/48" },
      { ipv4Prefix: "153.61.208.192/27" },
    ],
  };
  assert.deepEqual(parseAnthropicCrawlerPrefixes(deduped), ["216.73.216.0/22", "153.61.208.192/27", "2607:6bc0::/48"]);
  assert.deepEqual(parseAnthropicCrawlerPrefixes({ creationTime: "x", prefixes: [] }), []);
  const emptyPayloads = [null, undefined, {}, { creationTime: "x" }, { prefix: [] }, { prefixes: null }, { prefixes: "nope" }, { prefixes: {} }, 42];
  for (const payload of emptyPayloads) {
    assert.deepEqual(parseAnthropicCrawlerPrefixes(payload), [], "expected [] for " + JSON.stringify(payload));
  }
});

test("parseAnthropicCrawlerPrefixes throws on invalid entries, wrong families, and bad fields", () => {
  const invalidPrefixLists = [
    [{ ipv4Prefix: "10.0.0.0/8" }],
    [{ ipv4Prefix: "not-a-cidr" }],
    [{ ipv4Prefix: "0.0.0.0/0" }],
    [{ ipv4Prefix: "2607:6bc0::/48" }],
    [{ ipv4Prefix: 123 }],
    [{ ipv4Prefix: "" }],
    [{ ipv6Prefix: "153.61.208.0/20" }],
    [{ ipv6Prefix: "2001:db8::/32" }],
    [{ ipv6Prefix: "2607:6bc0::/129" }],
    [{ ipv6Prefix: "not-a-prefix" }],
    [{}],
    [{ creationTime: "2026-12-21T00:00:00Z" }],
    [null],
    ["216.73.216.0/22"],
    [{ ipv4Prefix: "216.73.216.0/22" }, {}],
  ];
  for (const prefixes of invalidPrefixLists) {
    assert.throws(
      () => parseAnthropicCrawlerPrefixes({ creationTime: "2026-12-21T00:00:00Z", prefixes }),
      Error,
      "expected crawler entries " + JSON.stringify(prefixes) + " to throw",
    );
  }
});

test("parseAnthropicServicePrefixes extracts only the Outbound IPv4 addresses", () => {
  assert.deepEqual(parseAnthropicServicePrefixes(SERVICE_DOC), ["160.79.104.0/21", "153.61.208.0/20"]);
});

test("parseAnthropicServicePrefixes handles CRLF, dedupe, and multiple fences", () => {
  assert.deepEqual(
    parseAnthropicServicePrefixes(SERVICE_DOC.replace(/\n/g, "\r\n")),
    ["160.79.104.0/21", "153.61.208.0/20"],
  );
  const multipleFences = [
    "## Outbound IP addresses",
    "",
    "```text",
    "160.79.104.0/21",
    "160.79.104.0/21",
    "```",
    "",
    "Prose between fences.",
    "",
    "```text",
    "153.61.208.0/20",
    "160.79.104.0/21",
    "```",
    "",
    "## Inbound IP addresses",
    "",
    "```text",
    "2607:6bc0::/48",
    "```",
  ].join("\n");
  assert.deepEqual(parseAnthropicServicePrefixes(multipleFences), ["160.79.104.0/21", "153.61.208.0/20"]);
  const duplicateLines = serviceDoc(["160.79.104.0/21", "160.79.104.0/21", "153.61.208.0/20", "153.61.208.0/20"]);
  assert.deepEqual(parseAnthropicServicePrefixes(duplicateLines), ["160.79.104.0/21", "153.61.208.0/20"]);
});

test("parseAnthropicServicePrefixes handles missing headings, non-string input, subheadings, and stops at the next H2", () => {
  assert.deepEqual(parseAnthropicServicePrefixes("# IP addresses\n\n```text\n160.79.104.0/21\n```\n"), []);
  assert.deepEqual(parseAnthropicServicePrefixes("### Outbound IP addresses\n\n```text\n160.79.104.0/21\n```\n"), []);
  assert.deepEqual(parseAnthropicServicePrefixes("## Inbound IP addresses\n\n```text\n160.79.104.0/21\n```\n"), []);
  assert.deepEqual(parseAnthropicServicePrefixes("## Outbound IP addresses (deprecated)\n\n```text\n160.79.104.0/21\n```\n"), []);
  for (const value of [null, undefined, 123, {}, []]) {
    assert.deepEqual(parseAnthropicServicePrefixes(value), [], "expected [] for " + JSON.stringify(value));
  }
  const withTrailingSections = [
    "## Outbound IP addresses",
    "",
    "Prose mentioning 10.0.0.0/8 outside any fence is ignored.",
    "",
    "```text",
    "160.79.104.0/21",
    "```",
    "",
    "### IPv4",
    "",
    "```text",
    "153.61.208.0/20",
    "```",
    "",
    "Prose after the fence with 0.0.0.0/0 is ignored.",
    "",
    "## Inbound IP addresses",
    "",
    "```text",
    "not-a-cidr",
    "10.0.0.0/8",
    "```",
    "",
    "## Phased-out IP addresses",
    "",
    "```text",
    "34.162.46.92/32",
    "```",
  ].join("\n");
  assert.deepEqual(parseAnthropicServicePrefixes(withTrailingSections), ["160.79.104.0/21", "153.61.208.0/20"]);
});

test("parseAnthropicServicePrefixes throws on malformed, non-global, or overbroad lines inside Outbound fences", () => {
  const badLines = [
    "not-a-cidr",
    "10.0.0.0/8",
    "0.0.0.0/0",
    "8.0.0.0/7",
    "::1/128",
    "2001:db8::/32",
    "153.61.208.1/20",
    "2607:6bc0::1/48",
    "1.2.3.4",
  ];
  for (const line of badLines) {
    assert.throws(
      () => parseAnthropicServicePrefixes(serviceDoc(["160.79.104.0/21", line])),
      Error,
      "expected outbound line " + line + " to throw",
    );
  }
});

// ---------------------------------------------------------------------------
// E. Blocklist assembly and renderers
// ---------------------------------------------------------------------------

test("buildBlocklist produces the expected v2 schema, metadata, counts, and collapsed prefixes", () => {
  const list = buildFixtureList();
  assert.equal(list.schema, "apachenc-blocklist-v2");
  assert.equal(list.arinOrg, "AP-2440");
  assert.equal(list.generatedAt, GENERATED_AT);
  assert.deepEqual(list.asns, EXPECTED_ASNS);
  assert.deepEqual(list.counts, { ipv4: 17, ipv6: 2 });
  assert.equal(list.counts.ipv4, list.ipv4.length);
  assert.equal(list.counts.ipv6, list.ipv6.length);
  assert.deepEqual(list.ipv4, EXPECTED_IPV4);
  assert.deepEqual(list.ipv6, EXPECTED_IPV6);
});

test("buildBlocklist records all four source URLs and non-empty notes", () => {
  const list = buildFixtureList();
  assert.equal(Array.isArray(list.sources), true);
  assert.equal(list.sources.length, 4);
  const urls = list.sources.map((source) => source.url);
  for (const expectedUrl of EXPECTED_SOURCE_URLS) {
    assert.ok(urls.includes(expectedUrl), "missing source URL " + expectedUrl);
  }
  assert.equal(new Set(urls).size, 4);
  for (const source of list.sources) {
    assert.equal(typeof source.name, "string");
    assert.ok(source.name.length > 0);
    assert.equal(typeof source.url, "string");
    assert.ok(source.url.startsWith("https://"));
    assert.equal(typeof source.fields, "string");
    assert.ok(source.fields.length > 0);
  }
  assert.equal(Array.isArray(list.notes), true);
  assert.ok(list.notes.length > 0);
  for (const note of list.notes) {
    assert.equal(typeof note, "string");
    assert.ok(note.trim().length > 0);
  }
});

test("renderOutputs returns all seven outputs in order and is deterministic", () => {
  const list = buildFixtureList();
  const first = renderOutputs(list);
  assert.equal(Array.isArray(first), true);
  assert.equal(first.length, 7);
  assert.deepEqual(first.map((entry) => entry.path), OUTPUT_PATHS);
  for (const entry of first) {
    assert.equal(typeof entry.content, "string");
    assert.ok(entry.content.length > 0);
  }
  const second = renderOutputs(buildFixtureList());
  assert.deepEqual(second, first);
  for (let i = 0; i < first.length; i++) {
    assert.equal(second[i].content, first[i].content);
  }
  const again = buildFixtureList();
  assert.equal(renderBlocklistJson(list), renderBlocklistJson(again));
  assert.equal(renderIpListText(list), renderIpListText(again));
  assert.equal(renderSourcesCsv(list), renderSourcesCsv(again));
  assert.equal(renderNftables(list), renderNftables(again));
  assert.equal(renderWafExpression(), renderWafExpression());
  assert.equal(renderInlineWafExpression(list), renderInlineWafExpression(again));
  assert.equal(renderCloudflareWorker(list), renderCloudflareWorker(again));
});

test("renderBlocklistJson pretty-prints JSON that round-trips to the list object", () => {
  const list = buildFixtureList();
  const json = renderBlocklistJson(list);
  assert.equal(json.endsWith("\n"), true);
  assert.equal(json.endsWith("\n\n"), false);
  assert.equal(json, JSON.stringify(list, null, 2) + "\n");
  assert.deepEqual(JSON.parse(json), list);
  assert.equal(renderBlocklistJson(buildFixtureList()), json);
});

test("renderWafExpression uses ip.src.asnum and the list-backed expression", () => {
  const expression = renderWafExpression();
  assert.equal(expression, "(ip.src.asnum in {4167 60808 399358 400243 401551} or ip.src in $anthropic_sources)");
  assert.ok(expression.includes("ip.src.asnum"));
  assert.equal(expression.includes("ip.geoip.asnum"), false);
});

test("renderInlineWafExpression includes the ASN clause and every CIDR within 4096 bytes", () => {
  const list = buildFixtureList();
  const expression = renderInlineWafExpression(list);
  assert.equal(expression.startsWith("("), true);
  assert.equal(expression.endsWith(")"), true);
  assert.ok(expression.includes("ip.src.asnum in {4167 60808 399358 400243 401551}"));
  assert.ok(expression.includes("ip.src in {"));
  assert.equal(expression.includes("ip.geoip.asnum"), false);
  for (const cidr of EXPECTED_ALL) {
    assert.ok(expression.includes(cidr), "inline expression is missing " + cidr);
  }
  assert.ok(Buffer.byteLength(expression, "utf8") < 4096, "inline WAF expression must be under 4096 UTF-8 bytes");
});

test("renderInlineWafExpression throws RangeError when the expression is oversized", () => {
  const list = buildFixtureList();
  const fakeIpv4 = Array.from({ length: 1500 }, (_, i) => "100." + ((i >> 16) & 0xff) + "." + ((i >> 8) & 0xff) + "." + (i & 0xff) + "/32");
  const oversized = { ...list, ipv4: fakeIpv4, ipv6: [], counts: { ipv4: fakeIpv4.length, ipv6: 0 } };
  assert.throws(() => renderInlineWafExpression(oversized), RangeError);
});

test("renderNftables emits the expected table, interval sets, and input chain", () => {
  const list = buildFixtureList();
  const nft = renderNftables(list);
  const required = [
    "table inet block_anthropic",
    "set anthropic_v4",
    "set anthropic_v6",
    "type ipv4_addr",
    "type ipv6_addr",
    "flags interval",
    "auto-merge",
    "chain input",
    "type filter hook input priority -10; policy accept;",
    "ip saddr @anthropic_v4 counter drop",
    "ip6 saddr @anthropic_v6 counter drop",
    "2607:6bc0::/48",
    "2607:6bc0:11::/48",
  ];
  for (const needle of required) {
    assert.ok(nft.includes(needle), "nftables output is missing " + JSON.stringify(needle));
  }
  const elementLines = new Set(nft.split("\n").map((line) => line.trim().replace(/,$/, "")));
  for (const cidr of EXPECTED_ALL) {
    assert.ok(elementLines.has(cidr), "nftables sets are missing element " + cidr);
  }
  assert.equal(nft.endsWith("\n"), true);
});

test("renderNftables header documents the ASN limitation and braces are balanced", () => {
  const nft = renderNftables(buildFixtureList());
  const tableIndex = nft.indexOf("table inet block_anthropic");
  assert.ok(tableIndex > 0);
  const header = nft.slice(0, tableIndex);
  assert.ok(header.includes("ASN"), "header should mention ASN");
  assert.match(header, /cannot match (?:on )?ASN/i);
  assert.match(header, /source IP addresses only/i);
  let depth = 0;
  let opens = 0;
  let closes = 0;
  for (const character of nft) {
    if (character === "{") {
      opens++;
      depth++;
    }
    if (character === "}") {
      closes++;
      depth--;
      assert.ok(depth >= 0, "unbalanced closing brace");
    }
  }
  assert.equal(opens, closes);
  assert.equal(depth, 0);
  assert.equal(nft.endsWith("\n"), true);
});

test("renderSourcesCsv equals renderIpListText and lists all 19 prefixes without comments", () => {
  const list = buildFixtureList();
  const csv = renderSourcesCsv(list);
  assert.equal(csv, renderIpListText(list));
  const expected = EXPECTED_ALL.map((cidr) => cidr + "\n").join("");
  assert.equal(csv, expected);
  assert.equal(csv.includes("#"), false);
  assert.equal(csv.split("\n").filter(Boolean).length, 19);
});

// ---------------------------------------------------------------------------
// F. Generated Cloudflare Worker behavior
// ---------------------------------------------------------------------------

test("generated Worker declares isAnthropicRequest and the expected ANTHROPIC_ASNS", () => {
  const source = readBlockFile("cloudflare-worker.js");
  assert.ok(source.includes("export function isAnthropicRequest"));
  const match = source.match(/const ANTHROPIC_ASNS = (\[[^\]]*\]);/);
  assert.ok(match, "could not locate ANTHROPIC_ASNS in the generated Worker");
  assert.deepEqual(JSON.parse(match[1]), [4167, 60808, 399358, 400243, 401551]);
});

test("generated Worker is pure and makes no network calls", () => {
  const source = readBlockFile("cloudflare-worker.js");
  assert.equal(/\bfetch\s*\(/.test(source), false);
  assert.equal(/\bXMLHttpRequest\b/.test(source), false);
  assert.equal(/\bWebSocket\b/.test(source), false);
  assert.equal(/\bEventSource\b/.test(source), false);
  assert.equal(/\bsendBeacon\b/.test(source), false);
  assert.equal(/\bimportScripts\b/.test(source), false);
});

test("generated Worker matches every Anthropic ASN regardless of headers", async () => {
  await withWorker((worker) => {
    assert.equal(typeof worker.isAnthropicRequest, "function");
    for (const asn of EXPECTED_ASNS) {
      assert.equal(worker.isAnthropicRequest({ cf: { asn } }), true, "ASN " + asn + " should match without headers");
      assert.equal(
        worker.isAnthropicRequest({ cf: { asn }, headers: new Headers({ "CF-Connecting-IP": "8.8.8.8" }) }),
        true,
        "ASN " + asn + " should match even with a non-matching header",
      );
      assert.equal(
        worker.isAnthropicRequest({ cf: { asn }, headers: { get: () => { throw new Error("headers boom"); } } }),
        true,
      );
    }
    for (const asn of [13335, 15169]) {
      assert.equal(worker.isAnthropicRequest({ cf: { asn } }), false, "ASN " + asn + " should not match without headers");
      assert.equal(
        worker.isAnthropicRequest({ cf: { asn }, headers: new Headers({ "CF-Connecting-IP": "8.8.8.8" }) }),
        false,
        "ASN " + asn + " should not match with a non-matching header",
      );
      assert.equal(worker.isAnthropicRequest({ cf: { asn }, headers: new Headers() }), false);
    }
    assert.equal(worker.isAnthropicRequest({ cf: { asn: "4167" } }), false);
    assert.equal(
      worker.isAnthropicRequest({ cf: { asn: 13335 }, headers: new Headers({ "CF-Connecting-IP": "153.61.208.1" }) }),
      true,
      "a matching IP header should still match when cf.asn is not Anthropic",
    );
  });
});

test("generated Worker matches IPv4 CF-Connecting-IP addresses and boundaries", async () => {
  const matching = [
    "34.152.124.140",
    "34.162.244.71",
    "136.79.143.251",
    "153.61.208.1",
    "153.61.223.255",
    "160.79.104.1",
    "160.79.111.254",
    "209.249.57.200",
    "216.73.219.254",
  ];
  const nonMatching = [
    "34.152.124.141",
    "153.61.207.255",
    "153.61.224.1",
    "160.79.112.1",
    "209.249.58.1",
    "216.73.220.1",
    "8.8.8.8",
    "not-an-ip",
    "",
  ];
  await withWorker((worker) => {
    for (const ip of matching) {
      assert.equal(worker.isAnthropicRequest(requestWithIp(ip)), true, "expected " + ip + " to match");
    }
    for (const ip of nonMatching) {
      assert.equal(worker.isAnthropicRequest(requestWithIp(ip)), false, "expected " + ip + " not to match");
    }
  });
});

test("generated Worker matches IPv6 CF-Connecting-IP addresses and brackets", async () => {
  const matching = [
    "2607:6bc0::",
    "2607:6bc0::1",
    "2607:6bc0::ffff:ffff:ffff:ffff",
    "2607:6bc0:0:ffff:ffff:ffff:ffff:ffff",
    "2607:6bc0:11::1",
    "2607:6bc0:11:ffff::1",
    "2607:6bc0:11:ffff:ffff:ffff:ffff:ffff",
    "[2607:6bc0::1]",
  ];
  const nonMatching = [
    // Third hextet is ffff, outside 2607:6bc0::/48; the last address inside is 2607:6bc0:0:ffff:ffff:ffff:ffff:ffff.
    "2607:6bc0:ffff:ffff:ffff:ffff:ffff:ffff",
    "2607:6bc0:1::1",
    "2607:6bc0:10::1",
    "2607:6bc0:12::1",
    "2606:4700::1",
  ];
  await withWorker((worker) => {
    for (const ip of matching) {
      assert.equal(worker.isAnthropicRequest(requestWithIp(ip)), true, "expected " + ip + " to match");
    }
    for (const ip of nonMatching) {
      assert.equal(worker.isAnthropicRequest(requestWithIp(ip)), false, "expected " + ip + " not to match");
    }
  });
});

test("generated Worker matches IPv4-mapped IPv6 addresses against the IPv4 ranges", async () => {
  const matching = [
    "::ffff:153.61.208.10",
    // Hex form of 153.61.208.10: 0x993d = 153.61, 0xd00a = 208.10.
    "::ffff:993d:d00a",
    "::ffff:34.152.124.140",
  ];
  const nonMatching = [
    "::ffff:8.8.8.8",
    "::ffff:34.152.124.141",
    // 0x9901d00a is 153.1.208.10, which is outside 153.61.208.0/20.
    "::ffff:9901:d00a",
    "::ffff:153.1.208.10",
  ];
  await withWorker((worker) => {
    for (const ip of matching) {
      assert.equal(worker.isAnthropicRequest(requestWithIp(ip)), true, "expected " + ip + " to match");
    }
    for (const ip of nonMatching) {
      assert.equal(worker.isAnthropicRequest(requestWithIp(ip)), false, "expected " + ip + " not to match");
    }
  });
});

test("generated Worker safely returns false for null, malformed, and throwing request objects", async () => {
  const cases = [
    null,
    undefined,
    {},
    { headers: {} },
    { headers: new Headers() },
    { headers: new Headers({ "CF-Connecting-IP": "   " }) },
    { cf: null, headers: new Headers() },
    { cf: { asn: 13335 } },
    { headers: { get: () => null } },
    { headers: { get: () => 123 } },
    { headers: { get: () => { throw new Error("headers boom"); } } },
    { get cf() { throw new Error("cf boom"); } },
    { get cf() { throw new Error("cf boom"); }, headers: new Headers({ "CF-Connecting-IP": "8.8.8.8" }) },
  ];
  await withWorker((worker) => {
    for (const request of cases) {
      assert.equal(worker.isAnthropicRequest(request), false);
    }
  });
});

// ---------------------------------------------------------------------------
// G. Checked-in outputs consistency (offline --check equivalent)
// ---------------------------------------------------------------------------

test("checked-in data/anthropic.json matches the expected schema, metadata, and ranges", () => {
  const raw = readBlockFile("data/anthropic.json");
  const data = JSON.parse(raw);
  assert.equal(data.schema, "apachenc-blocklist-v2");
  assert.equal(data.arinOrg, "AP-2440");
  assert.deepEqual(data.asns, EXPECTED_ASNS);
  assert.deepEqual(data.counts, { ipv4: 17, ipv6: 2 });
  assert.equal(data.counts.ipv4, data.ipv4.length);
  assert.equal(data.counts.ipv6, data.ipv6.length);
  assert.equal(typeof data.generatedAt, "string");
  assert.match(data.generatedAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  assert.equal(Number.isNaN(Date.parse(data.generatedAt)), false);
  assert.equal(new Date(data.generatedAt).toISOString(), data.generatedAt);
  assert.deepEqual(data.ipv4, EXPECTED_IPV4);
  assert.deepEqual(data.ipv6, EXPECTED_IPV6);
  assert.equal(data.sources.length, 4);
  const urls = data.sources.map((source) => source.url);
  for (const expectedUrl of EXPECTED_SOURCE_URLS) {
    assert.ok(urls.includes(expectedUrl), "missing checked-in source URL " + expectedUrl);
  }
  for (const source of data.sources) {
    assert.equal(typeof source.name, "string");
    assert.ok(source.name.length > 0);
    assert.equal(typeof source.fields, "string");
    assert.ok(source.fields.length > 0);
  }
  assert.equal(Array.isArray(data.notes), true);
  assert.ok(data.notes.length > 0);
  for (const note of data.notes) {
    assert.equal(typeof note, "string");
    assert.ok(note.trim().length > 0);
  }
  // Pretty-printed JSON with a single trailing newline.
  assert.equal(raw, JSON.stringify(data, null, 2) + "\n");
  assert.equal(raw.endsWith("\n"), true);
  assert.equal(raw.endsWith("\n\n"), false);
  assert.ok(raw.includes("\n  \"schema\": \"apachenc-blocklist-v2\","));
});

test("checked-in outputs match renderOutputs byte-for-byte for all seven files", () => {
  const data = JSON.parse(readBlockFile("data/anthropic.json"));
  const outputs = renderOutputs(data);
  assert.deepEqual(outputs.map((entry) => entry.path), OUTPUT_PATHS);
  for (const output of outputs) {
    const raw = readFileSync(path.join(BLOCK_DIR, ...output.path.split("/")));
    assert.equal(raw.toString("utf8"), output.content, output.path + " differs from the rendered output");
    assert.equal(Buffer.compare(raw, Buffer.from(output.content, "utf8")), 0, output.path + " differs byte-for-byte");
  }
});

test("checked-in ips.txt and sources.csv list the 19 expected CIDRs with a trailing newline and no comments", () => {
  const list = buildFixtureList();
  const ips = readBlockFile("data/ips.txt");
  const expected = EXPECTED_ALL.map((cidr) => cidr + "\n").join("");
  assert.equal(ips, expected);
  assert.equal(ips.split("\n").filter(Boolean).length, 19);
  assert.equal(ips.endsWith("\n"), true);
  assert.equal(ips.includes("#"), false);
  const csv = readBlockFile("cloudflare/sources.csv");
  assert.equal(csv, ips);
  assert.equal(csv, renderIpListText(list));
  assert.equal(csv, renderSourcesCsv(list));
});

test("checked-in Cloudflare rules, nftables, and Worker match the renderers", () => {
  const data = JSON.parse(readBlockFile("data/anthropic.json"));
  const rule = readBlockFile("cloudflare/rule.txt");
  assert.equal(rule, renderWafExpression() + "\n");
  assert.equal(rule, renderWafExpression(data.asns) + "\n");
  assert.ok(rule.includes("ip.src.asnum"));

  const inline = readBlockFile("cloudflare/rule-inline.txt");
  assert.equal(inline, renderInlineWafExpression(data) + "\n");
  assert.ok(Buffer.byteLength(inline, "utf8") < 4096);
  assert.equal(inline.startsWith("("), true);
  assert.equal(inline.trimEnd().endsWith(")"), true);
  assert.ok(inline.includes("ip.src.asnum in {4167 60808 399358 400243 401551}"));
  assert.ok(inline.includes("ip.src in {"));
  for (const cidr of EXPECTED_ALL) {
    assert.ok(inline.includes(cidr), "inline rule is missing " + cidr);
  }

  assert.equal(readBlockFile("anthropic.nft"), renderNftables(data));
  assert.equal(readBlockFile("cloudflare-worker.js"), renderCloudflareWorker(data));
});

test("none of the checked-in generated files mentions ip.geoip.asnum", () => {
  for (const relativePath of OUTPUT_PATHS) {
    const content = readBlockFile(relativePath);
    assert.equal(content.includes("ip.geoip.asnum"), false, relativePath + " must not reference ip.geoip.asnum");
  }
});

test("update.mjs --help exits 0 offline and documents --check and --help", () => {
  const updatePath = path.join(BLOCK_DIR, "update.mjs");
  const result = spawnSync(process.execPath, [updatePath, "--help"], {
    cwd: BLOCK_DIR,
    encoding: "utf8",
    timeout: 20000,
  });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, "--help exited with status " + String(result.status) + "; stderr: " + result.stderr);
  assert.equal(typeof result.stdout, "string");
  assert.ok(result.stdout.includes("--check"), "--help output should mention --check");
  assert.ok(result.stdout.includes("--help"), "--help output should mention --help");
});
