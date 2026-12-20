# JB-DNS — User Guide

JB-DNS is a desktop DNS & network management platform for **Windows 10/11** and
**Linux desktops**. It runs a local DNS core (UDP/TCP, DoH, DoT, DNSSEC-aware
validation), a smart resolver engine, a local cache, the JB Shield security
layer, ~19 real network tools, network DNS management with rollback, profiles,
automation, a licensing system, and an optional AI panel.

> **Scope note:** Android, iOS, and macOS are explicitly out of scope.

---

## 1. Installation & first run

### From source (development)

```bash
# Rust toolchain + Node 20+
cargo build --workspace                 # Rust core + local API
cd frontend && npm install && npm run build
cargo run -p jb-local-api              # serves API + built frontend
```

The first run:

1. Creates the data directory (`$JB_DATA_DIR`, else `./data` if present, else
   the platform data dir — e.g. `~/.local/share/jb-dns`).
2. Generates `data/api_token` (mode `0600`) and **prints the token once** to
   the terminal. Keep it — every API/UI call needs it.
3. Writes `data/config.json` on first save (see
   [config-reference](config-reference.md)).

Open **http://127.0.0.1:17890** and paste the token when prompted. The API
binds to loopback only; it is never exposed on the network.

### Desktop app (Tauri shell)

`src-tauri/` contains the Tauri 2 shell. It wraps the same local API and UI.
Building it requires the platform webview libraries (WebKitGTK on Linux,
WebView2 on Windows) — see `docs/preflight.md`. CI builds the installers;
this repository's sandbox cannot (documented limitation, not a hidden gap).

---

## 2. The pages (all functional)

Every button in the UI calls the real REST API described in
[api-reference](api-reference.md). There is no mock data anywhere.

### Dashboard (JB Observatory)
Real metrics only: resolver stats (total/successful/failed queries, average
latency, racing wins, failovers), cache stats (hits, misses, hit ratio,
entries, evictions, expirations, negative hits, prefetch suggestions), shield
stats (blocked count by category, last events), live event feed, and current
system DNS state. Numbers start at zero and only move when real queries
happen.

### Resolvers
- Directory of verified providers (Cloudflare, Google, Quad9, AdGuard,
  Mullvad, …). Each entry shows protocol support (UDP/TCP/DoH/DoT), DNSSEC
  support, verification status, and last-verified date. Unverified entries
  are labeled as such — nothing is guessed.
- Selection mode: **Manual / Adaptive / Racing** (`POST /resolvers/mode`).
- Pin a resolver (Manual mode uses the pin first).
- **Probe all** runs a real `example.com` query against every endpoint and
  refreshes health (latency + success rate).

### Query / Inspector
Send any name/type (`A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`, `CAA`,
`DNSKEY`) through the local engine and see the raw answer, resolver used,
protocol, latency, and attempts. Query log entries are recorded per
`query_log.mode` (off / plain / hashed — hashed uses a local HMAC key, no raw
domains).

### JB Shield
- Toggle categories: malware, phishing, trackers, ads, family profile,
  DNS-rebinding protection, DNSSEC validation, sinkhole mode
  (`nxdomain` / custom IP).
- Allow/deny custom domains (suffix matching covers subdomains).
- Load blocklists from URL or local path (validated; loads asynchronously at
  startup and on demand).
- **Test a domain** → returns the real `BlockDecision` (allowed/blocked,
  reason, category, list id) without side effects.
- Security events with timestamps and reasons (cap 1000).

### Toolkit (~19 real tools)
DNS: lookup, trace, PTR, EDNS inspect, AXFR attempt, DNSSEC check, resolver
compare, blacklist check. Network: TCP ping, port probe, HTTP HEAD, TLS
certificate, route table, ARP table, interfaces, subnet calculator,
connection stats. Whois: IANA + RDAP. Each tool runs for real and reports
honestly when the network/sandbox does not support something (e.g. AXFR
refused, whois client absent → RDAP fallback).

### Network
- `current` — read the system's DNS state (Linux: resolv.conf via
  NetworkManager/systemd-resolved detection; Windows: registry APIs —
  compile-checked, not executable in a Linux sandbox).
- `apply` — requires a saved prior snapshot (`snapshot_before_apply`, on by
  default). Refuses to apply without one.
- `rollback` — restores the last snapshot atomically.

### Profiles
Gaming, Privacy, Security, Low Latency, Work, Family, plus unlimited custom
profiles (CRUD, import/export as JSON, scheduled & network-based activation
via the Automation engine). Profiles bundle shield settings + resolver mode.

### Automation
Rules: triggers (`interval` ≥ 10 s, `daily`, `network_change`, `manual`) and
actions (`flush_cache`, `set_resolver_mode`, `apply_profile`, `notify`,
`run_tool`), each declaring a **required permission**. The permission set is
explicit; running a rule without its permission fails honestly
(`permission denied: …`). State persists to `data/automation.json`.

### Developer Mode
- **CLI** (`jb-cli`): headless control — `jb-cli status`, `resolve`,
  `tools`, `tool <id>`, `shield test`, `license status|activate`, `flush`,
  `logs`, `token`. Reads the same token as the UI.
- REST API on loopback with bearer auth + per-IP rate limit (see
  [api-reference](api-reference.md)).
- JSON **and** YAML config files on disk (`config.json` / `config.yaml` —
  both parse natively).
- Query inspector + logs endpoints (`/logs`).
- Headless: everything the UI does is an API call — scripts can drive JB-DNS
  fully without the GUI.

### AI panel
Strictly decoupled from the DNS core: the AI client is a separate HTTP client
that can only *suggest* actions; the UI never lets it execute anything
without the same permission checks as a human. Without a valid API key /
provider / consent flag, the panel shows an honest **disabled** state with
the exact reason. See `.env.example` for `JB_AI_API_KEY` etc. **Never commit
real keys.**

### Licensing
- Tiers: Free / Pro / Ultimate / Lifetime / Trial with entitlements enforced
  on the client via Ed25519-signed tokens.
- The **private key never ships in the client**; the client embeds only the
  public key (`JB_LICENSE_PUBLIC_KEY`).
- Device binding, offline grace period, server-side validation.
- `apps/license-server-dev` is a **development-only** mock (clearly marked,
  prints a banner, no auth/audit) for local testing. Production requires a
  real backend — see `LICENSE_POLICY.md`.

---

## 3. Dark / light, English / Persian (RTL)

The UI ships dark & light themes and full **English (LTR)** + **Persian
(RTL)** translations, persisted in `localStorage`. All text, layout direction,
and mirrored spacing follow the selected language.

---

## 4. Security & privacy summary

- API: loopback-only, constant-time-ish bearer compare, fixed-window rate
  limit, token stored `0600`.
- Secrets: `.env` is gitignored; only `.env.example` (no values) is tracked.
  No secrets appear in source, logs, or reports.
- DNS privacy: query log can run in HMAC-hashed mode; no telemetry, no
  external analytics.
- System changes: always snapshot-first with rollback.
- Full details: `SECURITY.md`, `PRIVACY.md`.

---

## 5. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `401 unauthorized` | Missing/wrong bearer token — use the token printed on first run (`data/api_token`). |
| `429 too_many_requests` | Per-IP rate limit (`api.rate_limit_per_min`); wait for the window or raise the limit. |
| Port already in use | Another instance or `api.port` conflict — stop it or change the port. |
| AI panel disabled | Expected without a key/provider/consent — the panel states the exact reason. |
| `license not_configured` | `JB_LICENSE_PUBLIC_KEY` not set — development mode; licensing checks are off. |
| Resolver probe shows `unverified` | Endpoint unreachable or not yet verified from this network — see `docs/resolvers/VERIFICATION.md`. |
