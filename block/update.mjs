// apachenc blocklist generator.
//
// Fetches public Anthropic source data (ARIN RDAP, RIPE Stat, the Anthropic
// crawler prefix list, and the Anthropic API outbound IP documentation) and
// writes generated blocklist artifacts under this directory: JSON, plain
// text, nftables, Cloudflare WAF expressions, and a Cloudflare Worker helper.
//
// Usage: node block/update.mjs [--check]
//   --check   Verify the checked-in outputs against upstream sources
//             without writing anything.

import { mkdirSync, readFileSync, realpathSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const SCHEMA = "apachenc-blocklist-v2";
export const ARIN_ORG = "AP-2440";
export const ARIN_RDAP_URL = "https://rdap.arin.net/registry/entity/AP-2440";
export const CRAWLER_URL = "https://claude.com/crawling/bots.json";
export const SERVICE_IP_URL = "https://platform.claude.com/docs/en/api/ip-addresses.md";
export const RIPE_URL_TEMPLATE = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}&min_peers_seeing=10";
export const EXPECTED_ASNS = Object.freeze([4167, 60808, 399358, 400243, 401551]);
export const WAF_LIST_NAME = "anthropic_sources";
export const WAF_MAX_BYTES = 4096;
export const MIN_IPV4_PREFIX = 8;
export const MIN_IPV6_PREFIX = 16;
export const OUTPUT_PATHS = Object.freeze([
  "data/anthropic.json",
  "data/ips.txt",
  "anthropic.nft",
  "cloudflare/rule.txt",
  "cloudflare/rule-inline.txt",
  "cloudflare/sources.csv",
  "cloudflare-worker.js",
]);

const BLOCK_DIR = path.dirname(fileURLToPath(import.meta.url));
const USER_AGENT = "apachenc-blocklist/2.0 (+https://no-claude.com/block)";

// ---------------------------------------------------------------------------
// IP address parsing and formatting
// ---------------------------------------------------------------------------

export function parseIpv4(text) {
  if (typeof text !== "string") return null;
  const trimmed = text.trim();
  if (trimmed.length === 0) return null;
  const parts = trimmed.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^(0|[1-9]\d*)$/.test(part)) return null;
    const octet = Number(part);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
    value = value * 256 + octet;
  }
  return value;
}

export function formatIpv4(value) {
  let numeric;
  if (typeof value === "bigint") {
    if (value < 0n || value > 4294967295n) throw new RangeError("IPv4 value out of range");
    numeric = Number(value);
  } else if (typeof value === "number" && Number.isInteger(value)) {
    numeric = value;
  } else {
    throw new RangeError("IPv4 value must be an integer");
  }
  if (numeric < 0 || numeric > 4294967295) throw new RangeError("IPv4 value out of range");
  return [
    Math.floor(numeric / 16777216),
    Math.floor(numeric / 65536) % 256,
    Math.floor(numeric / 256) % 256,
    numeric % 256,
  ].join(".");
}

function parseIpv6GroupList(groups, allowEmbeddedIpv4) {
  const values = [];
  for (let i = 0; i < groups.length; i++) {
    const group = groups[i];
    if (group.includes(".")) {
      if (!allowEmbeddedIpv4 || i !== groups.length - 1) return null;
      const ipv4 = parseIpv4(group);
      if (ipv4 === null) return null;
      values.push(Math.floor(ipv4 / 65536), ipv4 % 65536);
    } else {
      if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
      values.push(parseInt(group, 16));
    }
  }
  return values;
}

export function parseIpv6(text) {
  if (typeof text !== "string") return null;
  const trimmed = text.trim();
  if (trimmed.length === 0) return null;
  if (trimmed.includes("%") || /\s/.test(trimmed)) return null;
  if (trimmed.includes("::")) {
    const pieces = trimmed.split("::");
    if (pieces.length !== 2) return null;
    const left = pieces[0] === "" ? [] : pieces[0].split(":");
    const right = pieces[1] === "" ? [] : pieces[1].split(":");
    const leftValues = parseIpv6GroupList(left, false);
    if (leftValues === null) return null;
    const rightValues = parseIpv6GroupList(right, true);
    if (rightValues === null) return null;
    const total = leftValues.length + rightValues.length;
    if (total > 7) return null;
    const groups = leftValues.concat(new Array(8 - total).fill(0), rightValues);
    let value = 0n;
    for (const group of groups) value = (value << 16n) | BigInt(group);
    return value;
  }
  const values = parseIpv6GroupList(trimmed.split(":"), true);
  if (values === null || values.length !== 8) return null;
  let value = 0n;
  for (const group of values) value = (value << 16n) | BigInt(group);
  return value;
}

export function formatIpv6(value) {
  let numeric;
  if (typeof value === "bigint") {
    numeric = value;
  } else if (typeof value === "number" && Number.isInteger(value)) {
    numeric = BigInt(value);
  } else {
    throw new RangeError("IPv6 value must be an integer");
  }
  if (numeric < 0n || numeric >= (1n << 128n)) throw new RangeError("IPv6 value out of range");
  const groups = [];
  for (let i = 7; i >= 0; i--) groups.push(Number((numeric >> BigInt(i * 16)) & 0xffffn));
  // Longest run of at least two consecutive zero groups; leftmost wins on a tie.
  let bestStart = -1;
  let bestLength = 0;
  let runStart = -1;
  let runLength = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (runStart === -1) { runStart = i; runLength = 1; }
      else runLength++;
    } else {
      if (runLength > bestLength) { bestStart = runStart; bestLength = runLength; }
      runStart = -1;
      runLength = 0;
    }
  }
  if (runLength > bestLength) { bestStart = runStart; bestLength = runLength; }
  if (bestLength < 2) return groups.map((g) => g.toString(16)).join(":");
  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
  const right = groups.slice(bestStart + bestLength).map((g) => g.toString(16)).join(":");
  return left + "::" + right;
}

// ---------------------------------------------------------------------------
// CIDRs
// ---------------------------------------------------------------------------

export function parseCidr(text) {
  if (typeof text !== "string") return null;
  const trimmed = text.trim();
  const parts = trimmed.split("/");
  if (parts.length !== 2) return null;
  const [addressText, prefixText] = parts;
  if (!/^(0|[1-9]\d*)$/.test(prefixText)) return null;
  const prefix = Number(prefixText);
  if (addressText.includes(":")) {
    const address = parseIpv6(addressText);
    if (address === null || prefix > 128) return null;
    const size = 1n << BigInt(128 - prefix);
    const start = (address / size) * size;
    if (start !== address) return null; // host bits set
    return { family: 6, prefix, start, end: start + size - 1n, canonical: formatIpv6(address) + "/" + prefix };
  }
  const address = parseIpv4(addressText);
  if (address === null || prefix > 32) return null;
  const size = 2 ** (32 - prefix);
  const start = Math.floor(address / size) * size;
  if (start !== address) return null; // host bits set
  return { family: 4, prefix, start: BigInt(start), end: BigInt(start + size - 1), canonical: formatIpv4(start) + "/" + prefix };
}

const NON_GLOBAL_IPV4 = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.0.2.0/24",
  "192.88.99.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "224.0.0.0/4",
  "240.0.0.0/4",
].map((cidr) => parseCidr(cidr));

const SPECIAL_IPV6 = [
  "2001::/23",
  "2001:db8::/32",
  "2002::/16",
  "3fff::/20",
].map((cidr) => parseCidr(cidr));

const GLOBAL_IPV6 = parseCidr("2000::/3");

function rangesIntersect(a, b) {
  return a.start <= b.end && b.start <= a.end;
}

export function validateSourceCidr(text) {
  const parsed = parseCidr(text);
  if (parsed === null) throw new Error("invalid source CIDR: " + String(text));
  if (parsed.family === 4) {
    if (parsed.prefix < MIN_IPV4_PREFIX) {
      throw new Error("source CIDR " + parsed.canonical + " is overbroad (IPv4 prefixes narrower than /" + MIN_IPV4_PREFIX + " are not allowed)");
    }
    for (const block of NON_GLOBAL_IPV4) {
      if (rangesIntersect(parsed, block)) {
        throw new Error("source CIDR " + parsed.canonical + " is not a global address range");
      }
    }
  } else {
    if (parsed.prefix < MIN_IPV6_PREFIX) {
      throw new Error("source CIDR " + parsed.canonical + " is overbroad (IPv6 prefixes narrower than /" + MIN_IPV6_PREFIX + " are not allowed)");
    }
    if (parsed.start < GLOBAL_IPV6.start || parsed.end > GLOBAL_IPV6.end) {
      throw new Error("source CIDR " + parsed.canonical + " is not global unicast (2000::/3)");
    }
    for (const block of SPECIAL_IPV6) {
      if (rangesIntersect(parsed, block)) {
        throw new Error("source CIDR " + parsed.canonical + " is not a global address range");
      }
    }
  }
  return parsed;
}

function rangeToCidrsBigInt(start, end, bits, formatFn) {
  const result = [];
  let s = start;
  while (s <= end) {
    let size = s === 0n ? (1n << BigInt(bits)) : (s & (~s + 1n));
    const remaining = end - s + 1n;
    while (size > remaining) size >>= 1n;
    let prefix = bits;
    let probe = 1n;
    while (probe < size) { probe <<= 1n; prefix--; }
    result.push(formatFn(s, prefix));
    s += size;
  }
  return result;
}

export function ipv4RangeToCidrs(start, end) {
  if (
    typeof start !== "number" || typeof end !== "number" ||
    !Number.isInteger(start) || !Number.isInteger(end) ||
    start < 0 || end < 0 || start > 4294967295 || end > 4294967295 || start > end
  ) {
    return [];
  }
  return rangeToCidrsBigInt(BigInt(start), BigInt(end), 32, (s, prefix) => formatIpv4(Number(s)) + "/" + prefix);
}

export function ipv6RangeToCidrs(start, end) {
  if (
    typeof start !== "bigint" || typeof end !== "bigint" ||
    start < 0n || end < start || end > (1n << 128n) - 1n
  ) {
    return [];
  }
  return rangeToCidrsBigInt(start, end, 128, (s, prefix) => formatIpv6(s) + "/" + prefix);
}

function mergeIntervals(intervals, bits, formatFn) {
  const sorted = [...intervals].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0)));
  const merged = [];
  for (const [start, end] of sorted) {
    const last = merged[merged.length - 1];
    if (last && start <= last[1] + 1n) {
      if (end > last[1]) last[1] = end;
    } else {
      merged.push([start, end]);
    }
  }
  const result = [];
  for (const [start, end] of merged) result.push(...rangeToCidrsBigInt(start, end, bits, formatFn));
  return result;
}

export function collapseCidrs(cidrs) {
  const ipv4 = [];
  const ipv6 = [];
  for (const cidr of cidrs) {
    const parsed = parseCidr(cidr);
    if (parsed === null) continue;
    (parsed.family === 4 ? ipv4 : ipv6).push([parsed.start, parsed.end]);
  }
  return {
    ipv4: mergeIntervals(ipv4, 32, (s, prefix) => formatIpv4(Number(s)) + "/" + prefix),
    ipv6: mergeIntervals(ipv6, 128, (s, prefix) => formatIpv6(s) + "/" + prefix),
  };
}

// ---------------------------------------------------------------------------
// Source parsers
// ---------------------------------------------------------------------------

export function parseArinAutnums(payload) {
  if (!payload || typeof payload !== "object" || payload.handle !== ARIN_ORG) return [];
  if (!Array.isArray(payload.autnums)) return [];
  const asns = new Set();
  for (const entry of payload.autnums) {
    if (!entry || typeof entry !== "object") continue;
    const { startAutnum, endAutnum } = entry;
    // Only single-ASN allocations count: both bounds must be integers in range
    // and equal, so entries missing endAutnum are skipped.
    if (!Number.isInteger(startAutnum) || startAutnum < 1 || startAutnum > 4294967295) continue;
    if (!Number.isInteger(endAutnum) || endAutnum < 1 || endAutnum > 4294967295) continue;
    if (endAutnum !== startAutnum) continue;
    asns.add(startAutnum);
  }
  return [...asns].sort((a, b) => a - b);
}

export function parseRipeAnnouncedPrefixes(payload) {
  if (!payload || typeof payload !== "object" || !payload.data || typeof payload.data !== "object") return [];
  if (!Array.isArray(payload.data.prefixes)) return [];
  const seen = new Set();
  const result = [];
  for (const entry of payload.data.prefixes) {
    if (!entry || typeof entry !== "object" || typeof entry.prefix !== "string") {
      throw new Error("RIPE Stat entry has no string prefix");
    }
    const parsed = validateSourceCidr(entry.prefix);
    if (!seen.has(parsed.canonical)) {
      seen.add(parsed.canonical);
      result.push(parsed.canonical);
    }
  }
  return result;
}

export function parseAnthropicCrawlerPrefixes(payload) {
  if (!payload || typeof payload !== "object" || !Array.isArray(payload.prefixes)) return [];
  const seen = new Set();
  const result = [];
  for (const entry of payload.prefixes) {
    if (!entry || typeof entry !== "object") throw new Error("Anthropic crawler entry is not an object");
    const hasV4 = entry.ipv4Prefix !== undefined;
    const hasV6 = entry.ipv6Prefix !== undefined;
    if (!hasV4 && !hasV6) throw new Error("Anthropic crawler entry has neither ipv4Prefix nor ipv6Prefix");
    if (hasV4) {
      if (typeof entry.ipv4Prefix !== "string") throw new Error("Anthropic crawler ipv4Prefix is not a string");
      const parsed = validateSourceCidr(entry.ipv4Prefix);
      if (parsed.family !== 4) throw new Error("Anthropic crawler ipv4Prefix is not an IPv4 CIDR: " + entry.ipv4Prefix);
      if (!seen.has(parsed.canonical)) { seen.add(parsed.canonical); result.push(parsed.canonical); }
    }
    if (hasV6) {
      if (typeof entry.ipv6Prefix !== "string") throw new Error("Anthropic crawler ipv6Prefix is not a string");
      const parsed = validateSourceCidr(entry.ipv6Prefix);
      if (parsed.family !== 6) throw new Error("Anthropic crawler ipv6Prefix is not an IPv6 CIDR: " + entry.ipv6Prefix);
      if (!seen.has(parsed.canonical)) { seen.add(parsed.canonical); result.push(parsed.canonical); }
    }
  }
  return result;
}

export function parseAnthropicServicePrefixes(markdown) {
  if (typeof markdown !== "string") return [];
  const lines = markdown.replace(/\r\n?/g, "\n").split("\n");
  let startIndex = -1;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim() === "## Outbound IP addresses") { startIndex = i; break; }
  }
  if (startIndex === -1) return [];
  const seen = new Set();
  const result = [];
  let inFence = false;
  for (let i = startIndex + 1; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (trimmed.startsWith("## ")) break;
    if (trimmed.startsWith("\`\`\`") || trimmed.startsWith("~~~")) {
      inFence = !inFence;
      continue;
    }
    if (!inFence || trimmed.length === 0) continue;
    const parsed = validateSourceCidr(trimmed);
    if (!seen.has(parsed.canonical)) { seen.add(parsed.canonical); result.push(parsed.canonical); }
  }
  return result;
}

// ---------------------------------------------------------------------------
// Blocklist assembly
// ---------------------------------------------------------------------------

export function buildBlocklist(input) {
  const allRanges = [
    ...(input.crawlerPrefixes ?? []),
    ...(input.servicePrefixes ?? []),
    ...(input.routedPrefixes ?? []),
  ];
  for (const cidr of allRanges) validateSourceCidr(cidr);
  const asns = [...new Set((input.asns ?? []).filter((a) => Number.isInteger(a) && a >= 1 && a <= 4294967295))].sort((a, b) => a - b);
  if (asns.length === 0) throw new Error("buildBlocklist requires at least one ASN");
  const collapsed = collapseCidrs(allRanges);
  return {
    schema: SCHEMA,
    generatedAt: input.generatedAt,
    asns,
    arinOrg: ARIN_ORG,
    ipv4: collapsed.ipv4,
    ipv6: collapsed.ipv6,
    counts: { ipv4: collapsed.ipv4.length, ipv6: collapsed.ipv6.length },
    sources: [
      {
        name: "ARIN RDAP organization AP-2440 (registered ASNs)",
        url: ARIN_RDAP_URL,
        fields: "autnums[].startAutnum (ASNs registered to AP-2440)",
      },
      {
        name: "Anthropic published crawler addresses",
        url: CRAWLER_URL,
        fields: "IPv4/IPv6 crawler prefixes from prefixes[].ipv4Prefix and prefixes[].ipv6Prefix (bots.json)",
      },
      {
        name: "Anthropic API outbound IP addresses",
        url: SERVICE_IP_URL,
        fields: "Fenced code block prefixes in the Outbound IP addresses section of the API IP addresses documentation",
      },
      {
        name: "RIPE Stat announced prefixes",
        url: RIPE_URL_TEMPLATE,
        fields: "data.prefixes[].prefix for each registered ASN (min_peers_seeing=10)",
      },
    ],
    notes: [
      "Ranges come from ARIN org AP-2440 registered ASNs (" + asns.join(", ") + ") and their RIPE Stat announced prefixes, plus Anthropic's published crawler addresses and API outbound IP addresses.",
      "ARIN registered networks are not added directly; only routed prefixes and published crawler and service addresses are included.",
      "Ranges are collapsed to canonical CIDRs: duplicates, contained, overlapping and adjacent prefixes are merged.",
      "ASN alone misses cloud-hosted crawler and service IPs; use the list too.",
      "Ranges may change as Anthropic's ASN registrations, announced routes, crawler infrastructure, and published service addresses change.",
    ],
  };
}

// ---------------------------------------------------------------------------
// Renderers
// ---------------------------------------------------------------------------

export function renderBlocklistJson(list) {
  return JSON.stringify(list, null, 2) + "\n";
}

export function renderIpListText(list) {
  return [...list.ipv4, ...list.ipv6].map((cidr) => cidr + "\n").join("");
}

export function renderSourcesCsv(list) {
  return renderIpListText(list);
}

export function renderNftables(list) {
  const header = [
    "# Anthropic source ranges for nftables",
    "# Generated by block/update.mjs at " + list.generatedAt + " — do not edit by hand; regenerate with `node block/update.mjs`.",
    "# Anthropic source ranges (ASNs: " + list.asns.join(", ") + "; ARIN org AP-2440)",
    "# nftables matches source IP addresses only and cannot match on ASN.",
    "# Counts: " + list.ipv4.length + " IPv4, " + list.ipv6.length + " IPv6",
  ];
  const renderSet = (name, type, cidrs) => {
    const lines = ["  set " + name + " {", "    type " + type, "    flags interval", "    auto-merge"];
    if (cidrs.length === 0) {
      lines.push("    elements = { }");
    } else {
      lines.push("    elements = {");
      cidrs.forEach((cidr, index) => {
        lines.push("      " + cidr + (index < cidrs.length - 1 ? "," : ""));
      });
      lines.push("    }");
    }
    lines.push("  }");
    return lines;
  };
  const body = [
    "",
    "table inet block_anthropic {",
    ...renderSet("anthropic_v4", "ipv4_addr", list.ipv4),
    "",
    ...renderSet("anthropic_v6", "ipv6_addr", list.ipv6),
    "",
    "  chain input {",
    "    type filter hook input priority -10; policy accept;",
    "    ip saddr @anthropic_v4 counter drop",
    "    ip6 saddr @anthropic_v6 counter drop",
    "  }",
    "}",
  ];
  return [...header, ...body].join("\n") + "\n";
}

export function renderWafExpression(asns = EXPECTED_ASNS) {
  return "(ip.src.asnum in {" + asns.join(" ") + "} or ip.src in $" + WAF_LIST_NAME + ")";
}

export function renderInlineWafExpression(list) {
  const lines = [
    "(",
    "  ip.src.asnum in {" + list.asns.join(" ") + "}",
    "  or ip.src in {",
  ];
  for (const cidr of [...list.ipv4, ...list.ipv6]) lines.push("    " + cidr);
  lines.push("  }", ")");
  const expression = lines.join("\n");
  if (Buffer.byteLength(expression, "utf8") >= WAF_MAX_BYTES) {
    throw new RangeError("inline WAF expression is " + Buffer.byteLength(expression, "utf8") + " bytes, exceeding the " + WAF_MAX_BYTES + "-byte limit");
  }
  return expression;
}

export function renderCloudflareWorker(list) {
  const lines = [];
  lines.push("// Anthropic request blocker for Cloudflare Workers.");
  lines.push("// This file was generated by block/update.mjs (Apache 2.0-NC block toolkit, https://no-claude.com/block) at " + list.generatedAt + " — do not edit by hand.");
  lines.push("//");
  lines.push("// Usage: add this helper to your Worker, call isAnthropicRequest(request) at the top of");
  lines.push("// your fetch handler, and return a 403 response before any normal handling, e.g.:");
  lines.push("//");
  lines.push("//   if (isAnthropicRequest(request)) {");
  lines.push("//     return new Response(\"Forbidden\", { status: 403 });");
  lines.push("//   }");
  lines.push("//");
  lines.push("// isAnthropicRequest returns true when request.cf.asn is one of " + list.asns.join(", ") + ",");
  lines.push("// or when the CF-Connecting-IP header is inside the generated IPv4/IPv6 CIDRs below.");
  lines.push("// IPv4-mapped IPv6 addresses (such as ::ffff:153.61.208.10) match the IPv4 ranges.");
  lines.push("// Ranges: ARIN AP-2440 registered ASNs + RIPE Stat announced prefixes + Anthropic published");
  lines.push("// crawler and service addresses (" + list.ipv4.length + " IPv4, " + list.ipv6.length + " IPv6 prefixes).");
  lines.push("");
  lines.push("const ANTHROPIC_ASNS = " + JSON.stringify(list.asns) + ";");
  lines.push("const ANTHROPIC_ASN_SET = new Set(ANTHROPIC_ASNS);");
  lines.push("const IPV4_CIDRS = " + JSON.stringify(list.ipv4) + ";");
  lines.push("const IPV6_CIDRS = " + JSON.stringify(list.ipv6) + ";");
  lines.push("");
  lines.push("function parseWorkerIpv4(text) {");
  lines.push("  if (typeof text !== \"string\") return null;");
  lines.push("  const parts = text.split(\".\");");
  lines.push("  if (parts.length !== 4) return null;");
  lines.push("  let value = 0;");
  lines.push("  for (const part of parts) {");
  lines.push("    if (!/^(0|[1-9]\\d*)$/.test(part)) return null;");
  lines.push("    const octet = Number(part);");
  lines.push("    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;");
  lines.push("    value = value * 256 + octet;");
  lines.push("  }");
  lines.push("  return value;");
  lines.push("}");
  lines.push("");
  lines.push("function parseWorkerGroups(groups, allowEmbeddedIpv4) {");
  lines.push("  const values = [];");
  lines.push("  for (let i = 0; i < groups.length; i++) {");
  lines.push("    const group = groups[i];");
  lines.push("    if (group.indexOf(\".\") !== -1) {");
  lines.push("      if (!allowEmbeddedIpv4 || i !== groups.length - 1) return null;");
  lines.push("      const ipv4 = parseWorkerIpv4(group);");
  lines.push("      if (ipv4 === null) return null;");
  lines.push("      values.push(Math.floor(ipv4 / 65536), ipv4 % 65536);");
  lines.push("    } else {");
  lines.push("      if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;");
  lines.push("      values.push(parseInt(group, 16));");
  lines.push("    }");
  lines.push("  }");
  lines.push("  return values;");
  lines.push("}");
  lines.push("");
  lines.push("function parseWorkerIpv6(text) {");
  lines.push("  if (typeof text !== \"string\" || text.length === 0) return null;");
  lines.push("  if (text.indexOf(\"%\") !== -1 || /\\s/.test(text)) return null;");
  lines.push("  if (text.indexOf(\"::\") !== -1) {");
  lines.push("    const pieces = text.split(\"::\");");
  lines.push("    if (pieces.length !== 2) return null;");
  lines.push("    const left = pieces[0] === \"\" ? [] : pieces[0].split(\":\");");
  lines.push("    const right = pieces[1] === \"\" ? [] : pieces[1].split(\":\");");
  lines.push("    const leftValues = parseWorkerGroups(left, false);");
  lines.push("    if (leftValues === null) return null;");
  lines.push("    const rightValues = parseWorkerGroups(right, true);");
  lines.push("    if (rightValues === null) return null;");
  lines.push("    const total = leftValues.length + rightValues.length;");
  lines.push("    if (total > 7) return null;");
  lines.push("    const groups = leftValues.concat(new Array(8 - total).fill(0), rightValues);");
  lines.push("    let value = 0n;");
  lines.push("    for (const group of groups) value = (value << 16n) | BigInt(group);");
  lines.push("    return value;");
  lines.push("  }");
  lines.push("  const values = parseWorkerGroups(text.split(\":\"), true);");
  lines.push("  if (values === null || values.length !== 8) return null;");
  lines.push("  let value = 0n;");
  lines.push("  for (const group of values) value = (value << 16n) | BigInt(group);");
  lines.push("  return value;");
  lines.push("}");
  lines.push("");
  lines.push("function buildWorkerIpv4Ranges() {");
  lines.push("  const ranges = [];");
  lines.push("  for (const cidr of IPV4_CIDRS) {");
  lines.push("    const slash = cidr.indexOf(\"/\");");
  lines.push("    const network = parseWorkerIpv4(cidr.slice(0, slash));");
  lines.push("    const prefix = Number(cidr.slice(slash + 1));");
  lines.push("    if (network === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) continue;");
  lines.push("    const size = 2 ** (32 - prefix);");
  lines.push("    const start = Math.floor(network / size) * size;");
  lines.push("    ranges.push([start, start + size - 1]);");
  lines.push("  }");
  lines.push("  return ranges;");
  lines.push("}");
  lines.push("const IPV4_RANGES = buildWorkerIpv4Ranges();");
  lines.push("");
  lines.push("function buildWorkerIpv6Ranges() {");
  lines.push("  const ranges = [];");
  lines.push("  for (const cidr of IPV6_CIDRS) {");
  lines.push("    const slash = cidr.indexOf(\"/\");");
  lines.push("    const network = parseWorkerIpv6(cidr.slice(0, slash));");
  lines.push("    const prefix = Number(cidr.slice(slash + 1));");
  lines.push("    if (network === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 128) continue;");
  lines.push("    const size = 1n << BigInt(128 - prefix);");
  lines.push("    const start = (network / size) * size;");
  lines.push("    ranges.push([start, start + size - 1n]);");
  lines.push("  }");
  lines.push("  return ranges;");
  lines.push("}");
  lines.push("const IPV6_RANGES = buildWorkerIpv6Ranges();");
  lines.push("");
  lines.push("export function isAnthropicRequest(request) {");
  lines.push("  if (!request || typeof request !== \"object\") return false;");
  lines.push("  try {");
  lines.push("    const cf = request.cf;");
  lines.push("    if (cf && typeof cf === \"object\" && typeof cf.asn === \"number\" && ANTHROPIC_ASN_SET.has(cf.asn)) {");
  lines.push("      return true;");
  lines.push("    }");
  lines.push("  } catch (error) {");
  lines.push("    // Ignore unreadable cf metadata and fall through to header checks.");
  lines.push("  }");
  lines.push("  let header;");
  lines.push("  try {");
  lines.push("    header = request.headers && typeof request.headers.get === \"function\"");
  lines.push("      ? request.headers.get(\"CF-Connecting-IP\")");
  lines.push("      : null;");
  lines.push("  } catch (error) {");
  lines.push("    return false;");
  lines.push("  }");
  lines.push("  if (typeof header !== \"string\") return false;");
  lines.push("  let ip = header.trim();");
  lines.push("  if (ip.length === 0) return false;");
  lines.push("  if (ip.length >= 2 && ip[0] === \"[\" && ip[ip.length - 1] === \"]\") {");
  lines.push("    ip = ip.slice(1, -1);");
  lines.push("  }");
  lines.push("  if (ip.indexOf(\":\") === -1) {");
  lines.push("    const value = parseWorkerIpv4(ip);");
  lines.push("    if (value === null) return false;");
  lines.push("    return IPV4_RANGES.some((range) => value >= range[0] && value <= range[1]);");
  lines.push("  }");
  lines.push("  const value = parseWorkerIpv6(ip);");
  lines.push("  if (value === null) return false;");
  lines.push("  if (value >= 0xffff00000000n && value <= 0xffffffffffffn) {");
  lines.push("    const low = Number(value & 0xffffffffn);");
  lines.push("    return IPV4_RANGES.some((range) => low >= range[0] && low <= range[1]);");
  lines.push("  }");
  lines.push("  return IPV6_RANGES.some((range) => value >= range[0] && value <= range[1]);");
  lines.push("}");
  return lines.join("\n") + "\n";
}

export function renderOutputs(list) {
  return [
    { path: "data/anthropic.json", content: renderBlocklistJson(list) },
    { path: "data/ips.txt", content: renderIpListText(list) },
    { path: "anthropic.nft", content: renderNftables(list) },
    { path: "cloudflare/rule.txt", content: renderWafExpression(list.asns) + "\n" },
    { path: "cloudflare/rule-inline.txt", content: renderInlineWafExpression(list) + "\n" },
    { path: "cloudflare/sources.csv", content: renderSourcesCsv(list) },
    { path: "cloudflare-worker.js", content: renderCloudflareWorker(list) },
  ];
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const USAGE = [
  "Usage: node block/update.mjs [--check]",
  "",
  "Fetches the public ARIN, RIPE Stat, Anthropic crawler, and Anthropic API",
  "outbound IP sources and writes the generated blocklist files under block/:",
  "  data/anthropic.json, data/ips.txt, anthropic.nft, cloudflare/rule.txt,",
  "  cloudflare/rule-inline.txt, cloudflare/sources.csv, cloudflare-worker.js",
  "",
  "Options:",
  "  --check   Verify the checked-in outputs against upstream sources without writing.",
  "  --help    Show this help.",
  "",
  "Best effort: the sources are public and may change; failures exit non-zero",
  "and leave existing files untouched.",
].join("\n") + "\n";

async function fetchText(url) {
  const response = await fetch(url, {
    headers: { "User-Agent": USER_AGENT },
    signal: AbortSignal.timeout(30000),
  });
  if (!response.ok) throw new Error("fetch " + url + ": HTTP " + response.status);
  return await response.text();
}

async function fetchJson(url) {
  const text = await fetchText(url);
  try {
    return JSON.parse(text);
  } catch {
    throw new Error("fetch " + url + ": invalid JSON");
  }
}

function ripeUrlFor(asn) {
  return RIPE_URL_TEMPLATE.replace("{asn}", String(asn));
}

function stripGeneratedAt(obj) {
  const copy = { ...obj };
  delete copy.generatedAt;
  return copy;
}

function deepEqualExcludingGeneratedAt(a, b) {
  return JSON.stringify(stripGeneratedAt(a)) === JSON.stringify(stripGeneratedAt(b));
}

function isValidIsoString(value) {
  return (
    typeof value === "string" &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(value) &&
    !Number.isNaN(Date.parse(value))
  );
}

async function run(argv) {
  if (argv.includes("--help") || argv.includes("-h")) {
    process.stdout.write(USAGE);
    return;
  }
  const unknown = argv.filter((arg) => arg !== "--check");
  if (unknown.length > 0) {
    process.stderr.write("error: unknown argument: " + unknown[0] + "\n\n" + USAGE);
    process.exitCode = 2;
    return;
  }
  const check = argv.includes("--check");

  const [arinPayload, crawlerPayload, serviceMarkdown] = await Promise.all([
    fetchJson(ARIN_RDAP_URL),
    fetchJson(CRAWLER_URL),
    fetchText(SERVICE_IP_URL),
  ]);
  const asns = parseArinAutnums(arinPayload);
  if (asns.length === 0) throw new Error("ARIN RDAP returned no ASNs for AP-2440");
  const missing = EXPECTED_ASNS.filter((asn) => !asns.includes(asn));
  if (missing.length > 0) throw new Error("ARIN RDAP is missing expected ASNs: " + missing.join(", "));

  const ripePayloads = await Promise.all(asns.map((asn) => fetchJson(ripeUrlFor(asn))));
  const routedPrefixes = ripePayloads.flatMap((payload) => parseRipeAnnouncedPrefixes(payload));
  const crawlerPrefixes = parseAnthropicCrawlerPrefixes(crawlerPayload);
  const servicePrefixes = parseAnthropicServicePrefixes(serviceMarkdown);
  if (crawlerPrefixes.length === 0) throw new Error("Anthropic crawler source returned no prefixes");
  if (servicePrefixes.length === 0) throw new Error("Anthropic API outbound source returned no prefixes");
  if (routedPrefixes.length === 0) throw new Error("RIPE Stat returned no announced prefixes");

  const nowIso = new Date().toISOString();
  const list = buildBlocklist({ crawlerPrefixes, servicePrefixes, routedPrefixes, asns, generatedAt: nowIso });
  if (list.ipv4.length === 0 || list.ipv6.length === 0) {
    throw new Error("Generated blocklist has no IPv4 or IPv6 ranges");
  }

  // If the checked-in data matches except for its timestamp, render a
  // candidate with the existing timestamp so an unchanged upstream produces
  // byte-identical files and a no-op run.
  let compareOutputs = renderOutputs(list);
  let existingList = null;
  try {
    existingList = JSON.parse(readFileSync(path.join(BLOCK_DIR, "data", "anthropic.json"), "utf8"));
  } catch {
    existingList = null;
  }
  if (
    existingList && typeof existingList === "object" &&
    deepEqualExcludingGeneratedAt(existingList, list) &&
    isValidIsoString(existingList.generatedAt)
  ) {
    const candidate = buildBlocklist({
      crawlerPrefixes,
      servicePrefixes,
      routedPrefixes,
      asns,
      generatedAt: existingList.generatedAt,
    });
    compareOutputs = renderOutputs(candidate);
  }

  const drifted = [];
  for (const output of compareOutputs) {
    const target = path.join(BLOCK_DIR, ...output.path.split("/"));
    let existing = null;
    try {
      existing = readFileSync(target, "utf8");
    } catch {
      existing = null;
    }
    if (existing !== output.content) drifted.push(output.path);
  }

  if (drifted.length === 0) {
    if (check) {
      console.log("OK: block/ outputs match upstream (" + list.ipv4.length + " IPv4, " + list.ipv6.length + " IPv6, " + list.asns.length + " ASNs).");
    } else {
      console.log("Blocklist is up to date (" + list.ipv4.length + " IPv4, " + list.ipv6.length + " IPv6, " + list.asns.length + " ASNs); nothing written.");
    }
    return;
  }

  if (check) {
    console.error("Drifted or missing outputs:");
    for (const outputPath of drifted) console.error("  - " + outputPath);
    process.exitCode = 1;
    return;
  }

  const outputs = renderOutputs(list);
  for (const output of outputs) {
    const target = path.join(BLOCK_DIR, ...output.path.split("/"));
    mkdirSync(path.dirname(target), { recursive: true });
    const tmp = target + ".tmp";
    try {
      writeFileSync(tmp, output.content, "utf8");
      renameSync(tmp, target);
    } catch (error) {
      try { unlinkSync(tmp); } catch {}
      throw error;
    }
  }
  console.log("Wrote " + outputs.length + " files (" + list.ipv4.length + " IPv4, " + list.ipv6.length + " IPv6, " + list.asns.length + " ASNs).");
}

let isMain = false;
try {
  const argv1 = process.argv[1];
  if (argv1) isMain = pathToFileURL(realpathSync(argv1)).href === import.meta.url;
} catch {
  isMain = false;
}

if (isMain) {
  run(process.argv.slice(2)).catch((error) => {
    console.error("update failed: " + (error instanceof Error ? error.message : String(error)));
    process.exitCode = 1;
  });
}
