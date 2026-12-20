# JB-DNS — Local REST API Reference (v1)

Base URL: `http://127.0.0.1:17890` (loopback only).
Auth: `Authorization: Bearer <token>` — token from `data/api_token` (mode
`0600`, printed on first run) or `api.token` in config.
Rate limit: `api.rate_limit_per_min` per client IP (fixed 60 s window;
`0` disables). Exceeding it returns `429 {"error":"too_many_requests"}`.

Only `GET /api/v1/health` is unauthenticated. Every other endpoint requires
the bearer token.

Errors are JSON: `{"error": "<message>"}` with status `400` (bad request),
`401` (unauthorized), `404` (not found), `429` (rate limited), `500`
(internal).

---

## System

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/health` | Liveness. `{"ok":true,"service":"jb-dns-local-api"}` |
| GET | `/api/v1/status` | Full status: resolver stats/mode, cache, shield, license, AI state, network manager kind, data dir, queries total |
| GET | `/api/v1/logs` | Recent log lines + security events |
| GET | `/api/v1/observatory` | Dashboard metrics bundle (resolver + cache + shield + events) |

## Queries

| Method | Path | Body | Description |
|---|---|---|---|
| POST | `/api/v1/query` | `{"name":"example.com","rtype":"A","server"?:null,"cd"?:false}` | Raw query through the toolkit client; records a query-log entry |
| POST | `/api/v1/resolve` | same | Through the **smart resolver engine** (mode/pin/health apply) → `answers`, `resolver_id`, `protocol`, `latency_ms`, `attempts`, `raced` |

`rtype`: `A AAAA MX NS TXT CNAME SOA CAA DNSKEY` (query endpoint also
supports PTR-style names where meaningful).

## Resolvers

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/resolvers` | `{resolvers:[ResolverInfo], mode, pinned, stats, health}` |
| POST | `/api/v1/resolvers/mode` | `{"mode":"manual"\|"adaptive"\|"racing"}` |
| POST | `/api/v1/resolvers/pin` | `{"id":"cloudflare"\|null}` |
| POST | `/api/v1/resolvers/probe` | Real `example.com` query per endpoint; returns health snapshots |

## Cache

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/cache/stats` | hits/misses/ratio/entries/evictions/expirations/negative_hits/prefetch_suggestions |
| POST | `/api/v1/cache/flush` | `{"name"?:null}` — flush one name or everything |

## JB Shield

| Method | Path | Body / notes |
|---|---|---|
| GET | `/api/v1/shield/stats` | blocked counts, events count |
| GET | `/api/v1/shield/settings` | current `ShieldSettings` |
| PUT | `/api/v1/shield/settings` | `{"settings":{...}}` |
| GET | `/api/v1/shield/events` | `?limit=N` recent security events |
| POST | `/api/v1/shield/allow` | `{"domain":"example.com"}` |
| DELETE | `/api/v1/shield/allow/:domain` | remove allow entry |
| POST | `/api/v1/shield/deny` | `{"domain":"example.com"}` |
| DELETE | `/api/v1/shield/deny/:domain` | remove deny entry |
| POST | `/api/v1/shield/lists` | `{"name":"malware","category":"malware","content":"line-per-domain"}` or `{"url":"https://…"}` (fetched server-side, validated) |
| POST | `/api/v1/shield/test` | `{"domain":"x.example"}` → real `BlockDecision` (no side effects) |

## Toolkit

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/tools` | `{"tools":[{id,name,description,category,live,params:[…]}]}` |
| POST | `/api/v1/tools/:id/run` | `{"params":{…}}` → tool result JSON |

Tool ids: `dns_lookup dns_trace dns_ptr dns_edns dns_axfr dnssec_check
resolver_compare blacklist_check tcp_ping port_probe http_head tls_cert
route_table arp_table interfaces subnet_calc conn_stats whois_lookup
rdap_domain`.

## Network

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/network/current` | Current system DNS state (manager kind included) |
| POST | `/api/v1/network/apply` | `{"dns":["1.1.1.1"]}` — **refuses** unless a prior snapshot exists; snapshot saved to `data/system_dns_snapshot.json` |
| POST | `/api/v1/network/rollback` | Restore the last snapshot |

## License

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/license` | State: `not_configured` / `valid` / `grace` / `expired` / `device_mismatch` / … + entitlements |
| POST | `/api/v1/license/activate` | `{"token":"…"}` — Ed25519-verified, device-bound, persisted |

## AI (optional)

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/ai/state` | `{"state":"ready"\|"disabled","reason":…}` — honest, no fake readiness |
| POST | `/api/v1/ai/chat` | `{"message":"…","context":{…}}` — HTTP call to the configured OpenAI-compatible endpoint; disabled states return `400` with the reason |

## Automation

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/automation/rules` | List rules |
| POST | `/api/v1/automation/rules` | `{"rule":{name,trigger,action,permissions,…}}` |
| DELETE | `/api/v1/automation/rules/:id` | Remove |
| POST | `/api/v1/automation/rules/:id/enable` | `{"enabled":true}` |
| POST | `/api/v1/automation/rules/:id/run` | Manual fire — **permission-gated**, executes the action for real |
| GET | `/api/v1/automation/permissions` | Current permission bitmask |
| PUT | `/api/v1/automation/permissions` | `{"permissions":{notify:true,…}}` |

The server runs a 30 s automation tick and a network-change listener.

---

## Examples

```bash
TOKEN=$(cat data/api_token)
H="Authorization: Bearer $TOKEN"

curl -s -H "$H" http://127.0.0.1:17890/api/v1/status | jq .

curl -s -H "$H" -H 'content-type: application/json' \
  -d '{"name":"example.com","rtype":"A"}' \
  http://127.0.0.1:17890/api/v1/resolve | jq .

curl -s -H "$H" -H 'content-type: application/json' \
  -d '{"params":{"name":"example.com"}}' \
  http://127.0.0.1:17890/api/v1/tools/dns_lookup/run | jq .
```
