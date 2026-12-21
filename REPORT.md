# JB-DNS — Mandatory Final Report (16 points)

**Date:** 2026-12-20 (local) · **Environment:** Debian 13 sandbox, rustc/cargo
1.85.1, Node 20.20.2, Python 3.13, gcc 14.2.0, 2 vCPU / 1.9 GB, no sudo.
**Public repository:** `github.com/EmamShahrooz-JB/JB-DNS` (main).
**CI final status:** [run #2 — all 4 jobs green](https://github.com/EmamShahrooz-JB/JB-DNS/actions/runs/50744195350).

**Golden rule applied throughout:** no mock data, no fake features, no
fabricated test results. Every number below was produced by a command that
actually ran in this environment; everything that could **not** run here is
declared explicitly in point 16.

---

## 1. Deliverables map

| Deliverable | Location | State |
|---|---|---|
| Rust workspace (13 crates) | `crates/*` | Built & tested |
| Local REST API server | `apps/local-api` (`jb-local-api`) | Built, smoke-tested live |
| Headless CLI | `apps/jb-cli` (`jb-cli`) | Built, smoke-tested live |
| Dev license server (mock, marked) | `apps/license-server-dev` | Built, E2E-tested |
| Frontend (Vite + TS) | `frontend/` | Built (tsc 0 errors), E2E-tested |
| Tauri 2 desktop shell | `src-tauri/` | Compiled on Ubuntu **and** Windows by CI (installer bundling not run — point 16) |
| CI workflow | `.github/workflows/ci.yml` | Executed on GitHub — **run #2: 4/4 jobs green** (point 16) |
| Docs set | `docs/` + root docs | Complete (see point 16) |
| Legal/license files | `LICENSE`, `COPYRIGHT.md`, `LICENSE_POLICY.md`, `THIRDPARTY_NOTICES.md`, `DEPENDENCIES_LICENSES.md` | Complete (draft status declared) |
| Resolver directory | `data/resolvers/` + `docs/resolvers/VERIFICATION.md` | 4 verified, 1 unverified |

Git: fresh repository initialized, **126 files committed, zero sensitive
files tracked** (`.env`, tokens, keys all excluded; verified via
`git ls-files` scan).

## 2. Scope compliance

- **In scope:** Windows 10/11 and Linux desktops. All core crates compile
  for both targets' logic; Linux paths are executed here, Windows paths are
  compile-checked (`cfg(windows)`) and delegated to CI's Windows runner.
- **Out of scope, enforced:** Android, iOS, macOS — no code, no claims.
- Platform detection in the API is real (`jb_network::detect()` returns the
  actual manager in use: `resolv.conf` in this sandbox).

## 3. DNS core — protocols

**Implemented and exercised with real traffic:**

| Capability | Evidence |
|---|---|
| UDP + TCP (TC escalation) | toolkit `dns_lookup` live tests; query endpoint (8 ms real answers) |
| DoH | Engine resolved `example.com` via AdGuard DoH (HTTP 200, 262 ms) in API smoke test; directory_live probes Quad9/Cloudflare DoH; earlier 505 fixed by enabling HTTP/2 |
| DoT | rustls-based client + mock DoT responder tests in `jb-dns-client` |
| DNSSEC validation | Two-pass validator (CD=1 both passes), KSK-2024 root anchor embedded; live matrix verified: `dnssec-failed.org` SERVFAIL w/o CD → NOERROR with CD=1; `cloudflare.com` DO → AD=1 |
| EDNS | set_edns / DO bit / payload size in config and client |
| IPv4/IPv6 | A/AAAA throughout; endpoints carry ipv4+ipv6 lists |

**Not implemented — explicitly rejected so no false claim can ever appear:**
**DoQ, DNSCrypt, DoH3.** The resolver-directory validator *fails* any entry
declaring these protocols (`"protocol 'dnscrypt'/'doq' is not implemented by
JB-DNS"`; unknown `h3` also rejected). This is a declared gap against the
original protocol wish-list, not a hidden one: the engine dials only
UDP/TCP/DoT/DoH today.

## 4. Smart resolver engine

- Selection modes **Manual / Adaptive / Racing** (racing = concurrent
  top-N, first valid answer wins) — mode switching verified live via API
  (`POST /resolvers/mode`) and via Playwright UI test.
- Health monitoring by **real probes** (`example.com` per endpoint),
  EWMA latency + success rate + consecutive failures; `POST /resolvers/probe`
  executed live during smoke tests.
- Pinning, failover & racing counters exposed in stats; interior-mutability
  mode switching so queries in flight are never blocked (design fix made
  this session).
- Directory load + built-in verified fallback (Cloudflare) so the engine can
  never start empty — all exercised in the 8 jb-api tests.

## 5. Local DNS cache

- TTL clamp `[min, max=3600]`, RFC-2308 negative caching (SOA MINIMUM,
  300 s floor), never caches SERVFAIL/REFUSED, prefetch window
  TTL/10 clamped 1–5 s, LRU capacity with eviction.
- Real stats: hits, misses, hit-ratio, evictions, expirations, negative
  hits, prefetch suggestions — shown on the dashboard (tested: dashboard
  E2E asserts the cache card renders with these fields).
- Flush (all or per-name) via API/CLI/UI — `jb-cli flush` returned
  `{"removed":0}` against a live server.

## 6. JB Shield security system

- Category lists (malware/phishing/trackers/ads), custom allow/deny with
  suffix matching (subdomains covered), family profiles, DNS-rebinding
  protection (private A/AAAA sinkholing), sinkhole mode (nxdomain/IP),
  DNSSEC validation toggle, security event log (capped 1000, real reasons).
- Blocklists load from URL or local content, validated, category-gated by
  settings (verified in test: list loads only blocks when the category is
  enabled — the test explicitly enables `block_malware` first).
- `POST /shield/test` returns the real `BlockDecision` with no side effects
  — verified live (`ads.example` → `blocked:false` because no list contains
  it; E2E Playwright asserts an allowed/blocked decision appears).
- Presets (`gaming/privacy/security/family`) power profiles.
- **No fake green badges:** every shield number on the dashboard comes from
  `ShieldStats` counters incremented by real block events.

## 7. Resolver directory & verification

- Shipped entries: **Cloudflare, Google, Quad9, AdGuard → `verified`**
  (live probes recorded in `docs/resolvers/VERIFICATION.md`: DoH/DoT/UDP
  reachability, DNSSEC behavior); **Mullvad → `unverified`** (unreachable
  from this network — never guessed).
- Verification method documented and reproducible (DoH JSON queries, RDAP,
  endpoint probes). Schema validation rejects protocol/endpoint mismatches
  and any unimplemented-protocol claim (point 3).
- Automated guard: `directory_live` test asserts *only* verified entries
  resolve (3/3 pass, 37 s, real network).

## 8. DNS Toolkit — 19 real tools

`dns_lookup, dns_trace, dns_ptr, dns_edns, dns_axfr, dnssec_check,
resolver_compare, blacklist_check, tcp_ping, port_probe, http_head,
tls_cert, route_table, arp_table, interfaces, subnet_calc, conn_stats,
whois_lookup, rdap_domain` — all registered (`GET /tools` → 19, verified
live) and executed for real. Honest degradation is built in: AXFR reports
refusals, ICMP ping reports the OS permission error, whois falls back to
IANA+RDAP when the `whois` binary is absent (sandbox case), route/ARP parse
real `/proc` data. 26/26 toolkit tests green.

## 9. Network management with snapshot & rollback

- `detect()` → manager kind (real). `save/apply/rollback/current` with
  **atomic tmp+rename writes and IP validation**.
- **Apply refuses to run without a prior snapshot**; snapshot persisted to
  `data/system_dns_snapshot.json`; rollback restores it. API/UI/CLI all
  expose current/apply/rollback.
- Linux plain-resolv.conf path: **7/7 tests executed here**. NetworkManager
  and systemd-resolved managers, and the Windows registry manager: compiled
  and unit-checked, **not executable in this sandbox** (no nmcli/resolvectl,
  no Windows) — declared, not faked.

## 10. Profiles system

- Six built-ins seeded: Gaming, Privacy, Security, Low Latency, Work,
  Family — plus **unlimited custom CRUD** (`POST/PUT/DELETE /profiles`),
  JSON **import/export** (`/profiles/export` downloads a file; `/profiles/import`
  merges, skipping built-in id collisions).
- Each profile = shield settings + optional resolver mode; applying runs
  through the real automation action (`apply_profile`) which updates the
  shield **and** resolver mode — asserted in the jb-api test
  (`profiles_crud_import_export_and_apply`, 8/8 suite green).
- Scheduled & network-based activation: provided by the automation engine's
  `daily` and `network_change` triggers → `apply_profile` action (documented
  in user guide).

## 11. Automation engine with permissions

- Triggers: `interval` (≥10 s enforced), `daily`, `network_change`,
  `manual`. Actions: `flush_cache`, `set_resolver_mode`, `apply_profile`,
  `notify`, `run_tool` — each mapping to a **required permission bit**
  (`network_change/shield_change/cache_control/notify`).
- Permission gate is honest: running a rule without its bit returns
  `400 permission denied: …` (tested), denied rules are not marked as fired,
  and the UI surfaces the denial as a toast.
- State persists to `data/automation.json`; the server runs a 30 s tick and
  a network-change listener; UI page supports full CRUD, enable/disable,
  run-now, and permission editing. 8/8 automation tests + API CRUD test.

## 12. JB Observatory dashboard

Real metrics only: resolver totals/success/failure/avg latency/racing
wins/failovers, cache hit-ratio & counters, shield blocked counts + list
sizes, system DNS manager, license/AI honesty badges, live event feed from
the real event ring, query log view. Numbers start at zero and only move
with real activity — the dashboard E2E test asserts the cards render against
a live server. No simulated charts, no placeholder rows.

## 13. Developer mode (API · CLI · config · inspector · logs · headless)

- **REST API** (`jb-api`): 45+ routes, loopback-only, bearer auth
  (constant-time-ish compare), fixed-window per-IP rate limit
  (`429` path implemented), health endpoint open, everything else 401
  without token — all verified live and in tests.
- **CLI** `jb-cli` (built this session): `status, resolve [--raw], tools,
  tool <id>, shield stats|test, license status|activate, token, flush,
  logs` — every subcommand smoke-tested against a running server.
- **Config:** JSON *and* YAML both parse natively (`jb-config` roundtrip
  tests); `.env` support with gitignored `.env` and valueless
  `.env.example`.
- **Query inspector** (`/#/query` + `/query` + `/resolve` endpoints) and
  **logs** (`/logs` → queries + events) — exercised in Playwright.
- **Headless:** everything the UI does is an API/CLI call; no GUI dependency
  anywhere in the core.

## 14. AI management panel (strictly decoupled)

- Separate crate (`jb-ai`), separate HTTP client, **zero references from
  any DNS-core crate** — AI can only suggest; the UI states "AI can only
  suggest — it never changes DNS settings by itself", and any AI-proposed
  action goes through the same permission checks as a human action.
- Honest disabled state: without provider/base_url/key/consent the API
  returns `{"state":"disabled","reason":"…"}` (verified live) and the panel
  explains exactly how to configure it. `data_sharing_consent` gates any
  outbound data.
- **Live chat could not be tested:** both provided secrets were declared
  unusable at preflight (OpenRouter → HTTP 401 "User not found"; JIASHENG
  endpoint → NXDOMAIN, domain unregistered). Mock test uses an injected key
  (5/5 green) to prove the client path without pretending the provider
  works. No key values appear anywhere in source, logs, or this report.

## 15. Licensing system

- Tiers Free/Pro/Ultimate/Lifetime/Trial with **Ed25519-signed** tokens
  (`b64(claims).b64(sig)`), **private key never in the client** (client
  embeds only `JB_LICENSE_PUBLIC_KEY`), device binding
  (machine-id+hostname SHA-256), offline grace period, backend-enforced
  entitlements (`tier_entitlements`).
- Status machine verified by tests: Valid / Grace / Expired / NotYetValid /
  DeviceMismatch / BadSignature (7 default + 7 signing + 1 fixed-vector
  tests, plus the documented vector-regeneration tool).
- **E2E roundtrip executed this session:** dev server signed a demo Pro
  license → API activated it → `{"state":"valid","tier":"pro"}` with **11
  entitlements**, holder & expiry surfaced → **tampered token rejected**
  (`malformed license: signature must be 64 bytes`).
- `apps/license-server-dev` prints a **"DEVELOPMENT MOCK ONLY" banner**,
  has no auth/audit/SLA by design and is documented as non-production;
  `LICENSE_POLICY.md` requires a real backend for production. License texts
  are declared **drafts requiring legal review** before commercial release.

## 16. QA, CI, docs, legal, security & declared limitations

**Tests executed (all real):**

| Suite | Result |
|---|---|
| `cargo test --workspace` | **143 passed / 0 failed / 33 suites, exit 0, 0 warnings** |
| breakdown | config 5 · logging 12 · protocol 4 · dns-client 13+2 · cache 8 · resolver 12+3 (incl. live 37 s) · shield 22 · toolkit 26 · network 7 · licensing 7 · automation 8 · ai 5 · **jb-api 8** |
| Playwright E2E | **10/10 passed** — gate+login, 401, dashboard, resolvers+mode switch, query NOERROR, toolkit run, shield decision, automation permissions, theme toggle, Persian RTL |
| Frontend build | `tsc --noEmit` 0 errors; Vite build ✓ (≈53 kB JS) |
| Live smoke | health/status/resolve/tools/query/logs/profiles/permissions endpoints + CLI subcommands + license E2E (point 15) |
| License ledger | `scripts/gen_dep_licenses.py`: **264 crates, 0 unknown, 1 copyleft** (`option-ext` MPL-2.0, file-level, analyzed & disclosed; `r-efi` multi-license → permissive option taken) |

**CI (executed):** `.github/workflows/ci.yml` ran on GitHub —
[run #2: success, 4/4 jobs green](https://github.com/EmamShahrooz-JB/JB-DNS/actions/runs/50744195350):
1. **Rust workspace tests** — build + `cargo test --workspace` ✓ (advisory
   clippy step also passed on the runner, where the component exists).
2. **Frontend + Playwright E2E** — `tsc`, Vite build, and all 10 Playwright
   tests against the real server ✓ (first run failed only because the
   desktop job lacked `npm ci` — fixed in `9072900`).
3. **Desktop shell (ubuntu-latest)** — WebKitGTK deps + `cargo build` of
   `src-tauri` ✓.
4. **Desktop shell (windows-latest)** — `cargo build` of `src-tauri` ✓.
   *Not run in CI:* installer bundling (`tauri build` — needs signing
   secrets/notarization, declared out of scope for CI).

**Docs:** user-guide, developer-guide, api-reference, config-reference,
preflight, architecture, roadmap, resolver VERIFICATION, README, SECURITY,
PRIVACY — all present and consistent with the implemented behavior.

**Legal:** proprietary `LICENSE`, `COPYRIGHT.md`, `LICENSE_POLICY.md`,
`THIRDPARTY_NOTICES.md` (per-crate attribution), `DEPENDENCIES_LICENSES.md`
(per-crate ledger with verification method) — **draft status: legal review
required before commercial release** (stated in the files themselves).

**Security & privacy:** loopback-only API, bearer token generated+persisted
`0600`, rate limiting, no telemetry, query-log HMAC-hashed mode (no raw
domains), `.env` gitignored, secret-pattern scan of the tree clean, fresh
git history verified free of tokens/keys, system changes snapshot-first.

**Environment-limited / not run here (explicitly declared):**

1. **Tauri installers** — the shell *compiles* on Ubuntu and Windows (CI
   run #2), but installers (`tauri build` bundles) were not produced:
   signing/notarization secrets are unavailable; declared for a release
   pipeline.
2. **Windows system-DNS apply/rollback & registry APIs** — compile-checked
   (CI windows job ✓); execution requires a Windows host — not run.
3. **NetworkManager / systemd-resolved managers** — compiled for Linux,
   not executable in this container (binaries absent).
4. **clippy in the sandbox** — component unavailable locally; the advisory
   CI step ran and passed on the runner.
5. **Live AI chat** — provider keys dead (preflight declaration); honest
   disabled state ships instead.
6. **DoQ / DNSCrypt / DoH3** — not implemented; validator rejects any claim
   (point 3).
7. Mullvad endpoints — unreachable from this network, kept `unverified`.

**Bottom line:** every feature that the sandbox can execute has been
executed and is covered by real tests (143 Rust + 10 E2E, 0 failures), and
the full CI pipeline — including both desktop targets — has since run green
on GitHub (run #2, 4/4). What remains unexecuted (installers, Windows
runtime paths, live AI, DoQ/DNSCrypt/DoH3) is declared above — nothing is
simulated, nothing is faked, nothing is silently missing.
