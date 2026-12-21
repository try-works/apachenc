# Block Anthropic

A self-contained, auditable toolkit for blocking Anthropic crawler and API-outbound traffic from **your own site** at the edge or at the firewall. It is fed by the same public sources as the hosted configurator at [`https://no-claude.com/block`](https://no-claude.com/block) and generates copy-ready rules you can review and deploy yourself.

The toolkit is best effort, not a guarantee. It does not affect `no-claude.com`, and `robots.txt` is not enforcement. See [Caveats](#caveats) before deploying anything.

## Sources

The generator combines four public sources:

| Source | URL | Used for |
| --- | --- | --- |
| ARIN RDAP organization `AP-2440` | [`https://rdap.arin.net/registry/entity/AP-2440`](https://rdap.arin.net/registry/entity/AP-2440) | Registered ASNs: `4167`, `60808`, `399358`, `400243`, `401551` |
| RIPE Stat announced prefixes | `https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}&min_peers_seeing=10` | Routed prefixes for each ASN |
| Anthropic official crawler feed | [`https://claude.com/crawling/bots.json`](https://claude.com/crawling/bots.json) | `prefixes[].ipv4Prefix` and `prefixes[].ipv6Prefix` |
| Anthropic API outbound IP docs | [`https://platform.claude.com/docs/en/api/ip-addresses.md`](https://platform.claude.com/docs/en/api/ip-addresses.md) | Only fenced code blocks under `## Outbound IP addresses` (not Inbound, not Phased-out) |

### How ranges are derived and collapsed

- The ASNs from ARIN RDAP drive the ASN clauses in the Cloudflare rules and the Worker helper.
- Routed prefixes from RIPE Stat, published crawler addresses, and published API outbound addresses form the IP list. ARIN registered networks are **not** added directly; only routed prefixes and published crawler/service addresses are.
- Ranges are collapsed to canonical minimal CIDRs: duplicates, contained, overlapping, and adjacent ranges are merged, then sorted numerically ascending (IPv4 first, then IPv6).
- ASN checks alone miss cloud-hosted crawler and service IPs, so use the ASN clause **and** the IP list wherever the platform supports both.

## Current data

As of 2026-12-21, the generated data contains **5 ASNs** and **17 IPv4 + 2 IPv6** collapsed prefixes:

ASNs: `4167`, `60808`, `399358`, `400243`, `401551`.

```text
34.152.124.140/32
34.153.21.190/32
34.162.27.34/32
34.162.86.102/32
34.162.90.102/32
34.162.111.78/32
34.162.153.71/32
34.162.191.81/32
34.162.230.222/32
34.162.244.71/32
34.186.252.4/32
136.79.143.251/32
136.83.20.215/32
153.61.208.0/20
160.79.104.0/21
209.249.57.0/24
216.73.216.0/22
2607:6bc0::/48
2607:6bc0:11::/48
```

The checked-in files are a snapshot; regenerate or use the hosted downloads for the latest upstream state.

## Files

Everything is zero-dependency Node 24 ESM. Generated files are machine-written — do not edit them by hand.

| Path | Purpose |
| --- | --- |
| `update.mjs` | Generator: fetches and validates sources, collapses CIDRs, renders all outputs. Supports `--check` and `--help`. |
| `data/anthropic.json` | Generated JSON (`apachenc-blocklist-v2`); mirrors the hosted [`/api/blocklist`](https://no-claude.com/api/blocklist) where practical. |
| `data/ips.txt` | One collapsed CIDR per line, IPv4 then IPv6, no comments. |
| `anthropic.nft` | Generated nftables ruleset (`table inet block_anthropic`). |
| `cloudflare/rule.txt` | List-backed Cloudflare WAF expression using `ip.src.asnum` and the custom IP list `anthropic_sources`. |
| `cloudflare/rule-inline.txt` | Parenthesized inline WAF alternative for plans without custom IP lists; ASN clause plus every collapsed CIDR, under 4096 bytes. |
| `cloudflare/sources.csv` | The collapsed CIDRs, one per line with no header (identical content to `data/ips.txt`), for Cloudflare IP List import. |
| `cloudflare-worker.js` | Generated ESM Cloudflare Worker helper exporting `isAnthropicRequest(request)`. |
| `test-update-blocklist.mjs` | Offline test suite using fixtures and no network: CIDR parsing/collapse, range-to-CIDR, ASN/RIPE/markdown parsers, WAF expressions, inline size, Worker behavior, and consistency of checked-in outputs. |

## Regenerate, check, and test

Requires **Node 24+**. There is no `npm install` step and no package dependency.

```bash
node block/update.mjs                       # regenerate checked-in outputs from upstream (network)
node block/update.mjs --check               # fetch + verify checked-in files; never writes
node block/update.mjs --help
node block/test-update-blocklist.mjs        # offline tests
```

`--check` fetches upstream data over the network, verifies the checked-in files against it, never writes anything, and exits nonzero on drift. The test suite is fully offline and uses fixtures.

### Generator safety

- Validates every source before rendering and writes outputs only after everything succeeds.
- Rejects malformed, non-global, special-use, and overbroad ranges.
- Aborts without overwriting existing outputs if an upstream request fails or data is incomplete.
- If upstream data is unchanged, it does not rewrite files and keeps the existing timestamp; `generatedAt` advances only when output changes.

## Using the artifacts

### Cloudflare WAF

1. In Cloudflare, create an IP List named `anthropic_sources` and import [`cloudflare/sources.csv`](cloudflare/sources.csv).
2. Add a WAF rule using the expression in [`cloudflare/rule.txt`](cloudflare/rule.txt): an `ip.src.asnum` clause for all five ASNs plus `ip.src in $anthropic_sources`.

The correct Cloudflare field is `ip.src.asnum`, not `ip.geoip.asnum`. On plans without custom IP lists, use the inline alternative in [`cloudflare/rule-inline.txt`](cloudflare/rule-inline.txt), which keeps the ASN clause and lists every collapsed CIDR directly (under 4096 bytes).

### Cloudflare Worker

[`cloudflare-worker.js`](cloudflare-worker.js) is a generated ESM module. It exports `isAnthropicRequest(request)`, which returns `true` when `request.cf.asn` is one of the five ASNs or when `CF-Connecting-IP` falls within the generated ranges (IPv4, IPv6, or IPv4-mapped IPv6). Call it at the top of your `fetch` handler and return `403` when it matches; the header comment shows the usage. It also runs in Node.

Cloudflare sets `request.cf.asn` and `CF-Connecting-IP`; the helper trusts those values.

### nftables

Review [`anthropic.nft`](anthropic.nft) first, then load it as root:

```bash
sudo nft -f block/anthropic.nft
```

The ruleset defines `table inet block_anthropic` with interval sets `anthropic_v4` (`ipv4_addr`) and `anthropic_v6` (`ipv6_addr`), both with `flags interval` and `auto-merge`. Both IPv6 `/48`s are included. The input chain has priority `-10` and policy `accept`, with `ip saddr @anthropic_v4 counter drop` and `ip6 saddr @anthropic_v6 counter drop`. It matches packet source addresses only — nftables cannot match on ASN. Loading a firewall ruleset changes live networking on the host; make sure you can recover access if needed.

## JSON schema

The generated `data/anthropic.json` uses these fields (live-compatible camelCase names):

- `schema` — `apachenc-blocklist-v2`.
- `generatedAt` — ISO 8601 timestamp of the last output change.
- `asns` — the five registered ASNs.
- `arinOrg` — `AP-2440`.
- `ipv4`, `ipv6` — collapsed CIDRs, IPv4 then IPv6.
- `counts` — `{ ipv4, ipv6 }` prefix counts.
- `sources` — array of `{ name, url, fields }`, keeping the source URLs.
- `notes` — generation notes.

## GitHub Actions workflow

[`.github/workflows/update-blocklist.yml`](../.github/workflows/update-blocklist.yml) keeps the checked-in toolkit current. It runs daily at **00:47 UTC** and can also be started manually with `workflow_dispatch`. With `contents: write` and concurrency group `update-blocklist` (`cancel-in-progress: false`), it checks out the repository on Node 24, runs the offline tests, regenerates with `node block/update.mjs`, and verifies with `node block/update.mjs --check`. It then stages `block/` and commits as `github-actions[bot]` with the message `chore: update blocklist YYYY-MM-DD` (UTC date), skipping the commit when nothing changed. No repository secrets are needed.

## Hosted and raw pointers

- Hosted configurator: [`https://no-claude.com/block`](https://no-claude.com/block)
- Hosted agent instructions for edge blocking: [`https://no-claude.com/block/agent-instructions.txt`](https://no-claude.com/block/agent-instructions.txt)
- Live JSON: [`https://no-claude.com/api/blocklist`](https://no-claude.com/api/blocklist)
- Live downloads: [`anthropic.nft`](https://no-claude.com/blocklist/anthropic.nft), [`anthropic-ips.txt`](https://no-claude.com/blocklist/anthropic-ips.txt), [`cloudflare-worker.js`](https://no-claude.com/blocklist/cloudflare-worker.js)
- Repository folder: [`https://github.com/try-works/apachenc/tree/main/block`](https://github.com/try-works/apachenc/tree/main/block)
- Raw repository files under `https://raw.githubusercontent.com/try-works/apachenc/main/block/`: [`data/ips.txt`](https://raw.githubusercontent.com/try-works/apachenc/main/block/data/ips.txt), [`anthropic.nft`](https://raw.githubusercontent.com/try-works/apachenc/main/block/anthropic.nft), [`cloudflare-worker.js`](https://raw.githubusercontent.com/try-works/apachenc/main/block/cloudflare-worker.js), [`data/anthropic.json`](https://raw.githubusercontent.com/try-works/apachenc/main/block/data/anthropic.json), [`cloudflare/rule.txt`](https://raw.githubusercontent.com/try-works/apachenc/main/block/cloudflare/rule.txt), [`cloudflare/rule-inline.txt`](https://raw.githubusercontent.com/try-works/apachenc/main/block/cloudflare/rule-inline.txt), [`cloudflare/sources.csv`](https://raw.githubusercontent.com/try-works/apachenc/main/block/cloudflare/sources.csv)

## Caveats

- **Best effort, not a guarantee.** Anthropic can use unlisted or cloud addresses, and upstream sources change. Public outputs contain no request logs.
- **Your own site only.** These rules are for a site owner protecting their own site; they do not affect `no-claude.com`.
- **Use both signals where supported.** ASN alone misses cloud-hosted crawler and service IPs. Use the ASN checks and the collapsed IP list together.
- **API outbound addresses are shared.** Anthropic's docs say outbound addresses are shared by customers, so traffic tells you it came through Anthropic, not which customer; the outbound list also does not cover every traffic type.
- **nftables** can only match packet source addresses, not ASNs.
- **Cloudflare Worker** checks `request.cf.asn` and `CF-Connecting-IP`, which Cloudflare sets.
- **Cloudflare WAF** uses `ip.src.asnum` and requires an IP List named `anthropic_sources` imported from `cloudflare/sources.csv` before the list-backed rule works.
- **`robots.txt` is not enforcement.** Use edge or firewall rules if you want traffic blocked.

## License

This repository is licensed under [`Apache 2.0-NC`](../LICENSE) — Apache-2.0-style terms for everyone except Anthropic, PBC. It is source-available, not OSI-approved Open Source. See [`LICENSE`](../LICENSE).
