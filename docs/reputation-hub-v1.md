# Reputation Hub Wire & MMDB Contract (v1)

This document defines the open wire format between Aegis nodes and a central reputation hub:

1. **Node → Hub push (Schema 1 JSON):** Nodes push bounded batches of confirmed bad IP/prefix and ASN sightings (`POST /v1/reputation/sightings`).
2. **Hub → Node pull (MaxMind `.mmdb`):** Paid/subscribed nodes pull a standard MaxMind MMDB (`GET /v1/reputation/feed.mmdb`) compiled with `github.com/maxmind/mmdbwriter/v2` and read with `github.com/oschwald/maxminddb-golang`.

---

## 1. Privacy, Data Minimization, and EU Controller Opt-In

Aegis nodes **never** send URLs, paths, query strings, HTTP headers, User-Agents, cookies, TLS fingerprints, or site domains to a hub. Only:

- Offending client prefix (IPv4 `/32` or IPv6 `/56`)
- Numeric ASN (`uint32`), ISO 3166-1 alpha-2 country code (when known), and `datacenter` boolean
- Generic evidence categories (`trap`, `proven`, `impersonation`, `waf` ≥ 2 hits — never forgeable `router_drop` or circular `ban`)
- Deduplicated hit count (at most 1 per minute per category), local 0–100 score, and timestamps
- A random 32-hex anonymous `install_id`

### Two-Switch Opt-In Model

| Setting | Default | Behavior |
| :--- | :--- | :--- |
| `reputation.share` | `true` | Enables outbound pushing when `reputation.hub_url` is set (`""` by default, so nothing leaves the node until configured). Set `false` to opt out of all sharing. Live-reloadable. |
| `reputation.share_eu_ips` | `false` | Controls non-hosting (residential/mobile) IPs in EU-27, EEA (`IS`, `LI`, `NO`), UK (`GB`), Switzerland (`CH`), or unknown country (`""`). Off by default so only non-EU IPs, worldwide hosting/datacenter IPs, and ASN totals are sent (nodes without GeoIP or datacenter feeds withhold unknown-country residential IPs by default until GeoIP is configured or `share_eu_ips: true` is opted in). Enabling sets `"eu_ips_acknowledged": true` on outbound batches and places GDPR Data Controller responsibility on the operator under the hub service terms. Live-reloadable. |

Aegis performs **no** geo-blocking or policing of installs in code, and Free Aegis's Apache 2.0 license carries no geographic restriction; hub eligibility and controller responsibility live in the hub service terms.

---

## 2. Node → Hub Push (`POST /v1/reputation/sightings`)

- **Transport:** HTTPS (`https://`) with `netguard.PublicOnly` and redirects disabled (`allow_insecure_http: true` permitted only for local tests/mirrors, server-only).
- **Headers:** `Content-Type: application/json`, `User-Agent: aegis/<version>`.
- **Batch size:** Up to `250` IP entries per request, oldest sequence first. Watermark (`seq`) advances **only** on `2xx` (`200`/`202`/`204`).
- **Backoff:** On `429`, `5xx`, or network failure, watermark stays put; sender honors `Retry-After` (seconds or HTTP-date, capped at `1h`) or exponential backoff starting at `hub_interval` (default `5m`, capped at `1h`).

### Request Body (`schema: 1`)

```json
{
  "schema": 1,
  "install_id": "9f86d081884c7d659a2feaa0c55ad015",
  "sent_at": "2026-12-17T12:45:00Z",
  "eu_ips_acknowledged": false,
  "ips": [
    {
      "prefix": "198.51.100.7/32",
      "asn": 64500,
      "country": "US",
      "datacenter": true,
      "evidence": ["trap", "proven"],
      "hits": 3,
      "score": 93,
      "first_seen": "2026-12-17T12:10:00Z",
      "last_seen": "2026-12-17T12:44:00Z"
    }
  ],
  "asns": [
    {
      "asn": 64500,
      "datacenter": true,
      "bad_ips": 4,
      "more": false,
      "evidence": ["trap"],
      "hits": 9,
      "score": 75,
      "last_seen": "2026-12-17T12:44:00Z"
    }
  ]
}
```

- `eu_ips_acknowledged` is omitted (`omitzero`) when `false` and set to `true` only when `reputation.share_eu_ips: true`.
- `ips` may be omitted when all changed IPs in a page were withheld by the default EU/unknown-country filter while `asns` changed. If both `ips` and `asns` are empty, the node skips the HTTP call.

---

## 3. Hub → Node Pull (`GET /v1/reputation/feed.mmdb`)

Subscribed nodes download a standard **MaxMind DB (`.mmdb`)** binary file instead of a custom JSON feed:

- **Transport:** HTTPS with `If-None-Match` (`ETag`) conditional GET, redirects disabled, maximum download size `32 MiB`.
- **Staleness & fail-open:** Clients inspect the MMDB metadata `BuildEpoch` (`reader.Metadata.BuildEpoch`). If a download fails, the last valid database stays active until `BuildEpoch` is older than `24h`, at which point scoring falls back to `0` (fail-open, never penalizing real visitors on stale data).
- **Never solo-denying:** Hub reputation contributes additive risk score only (capped below the deny threshold) and emits `reputation:ip` / `reputation:asn` tags; it never bypasses safelists or verified crawlers.

### MMDB Record Schema (`database_type: "Aegis-Reputation-v1"`)

Each IP/CIDR entry stored by `mmdbwriter/v2` encodes a map with the following keys (omitting zero fields):

| Key | MMDB Type | Meaning |
| :--- | :--- | :--- |
| `score` | `uint16` | Consensus IP/prefix risk score `0–100` |
| `asn` | `uint32` | Autonomous System Number (optional) |
| `asn_score` | `uint16` | Consensus ASN risk score `0–100` (optional; may also be populated on broader ASN prefixes) |
| `categories` | `[]utf8_string` | Generic signal categories (e.g. `trap`, `proven`, `impersonation`, `waf`, `tor`) |
| `datacenter` | `boolean` | `true` if hosting/cloud network |
| `sources` | `uint16` | Distinct reporting nodes/sources corroborating this entry |
| `updated_at` | `uint64` | Unix timestamp (seconds) of last corroboration |

### Open Baselines & Licensing Hygiene (Hub Side)

Aegis Hub builds its `.mmdb` from first-party crowd sightings paired only with commercially redistributable open baselines:

- **Safe to include:** MISP Warninglists (`CC0`, false-positive suppression for CDNs/DNS/benign infra), IPinfo Lite (`CC BY-SA 4.0`, attribution) / `iptoasn.com` (`PDDL`), Tor Project Bulk Exit List.
- **Never repackaged by Hub:** Feeds whose free tiers forbid commercial redistribution (Spamhaus DROP/EDROP/ASN-DROP, FireHOL aggregated lists, Abuse.ch community feeds, CINS Army, Blocklist.de, GreenSnow, Binary Defense ATIF). Self-hosted operators may still load those directly in `feeds:` under their own internal-use rights.
