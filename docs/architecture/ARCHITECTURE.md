# JB-DNS — Architecture

## 1. Goals

* One product: **desktop DNS & network management** for Windows 10/11 and
  Linux desktops.
* **DNS Core independent of UI and of AI** — headless-capable, testable,
  usable offline.
* Frontend is pure HTML/CSS/TypeScript; it never reaches OS-sensitive APIs
  directly — only Tauri IPC or the authenticated local REST API.
* Modular crates so every subsystem can be tested, replaced, or extended
  (new protocols, new providers, new plans) without touching the core.

## 2. Technology selection (evaluated)

| Concern | Choice | Why | Alternatives rejected |
|---|---|---|---|
| Desktop framework | **Tauri 2** (Rust) | Small binary, Rust backend, secure IPC, system webview, cross-platform Win/Linux | Electron (memory, Chromium bundle), Qt (C++ toolchain, licensing) |
| DNS core | **Rust** | Memory safety for packet parsing, performance, single language with desktop shell | C/C++ (UB risk), Go (GC pauses, larger runtime) |
| Wire codec / DNSSEC crypto | **hickory-proto** (`dnssec-ring`) | Battle-tested, MIT/Apache-2.0, avoids hand-rolled ASN.1/crypto bugs | rolling our own crypto |
| Transports | own UDP/TCP engine + **rustls** (DoT), **reqwest/rustls** (DoH), quinn (DoQ — planned) | TLS validation always on | plaintext fallbacks |
| Frontend | **Vite + TypeScript**, hand-built components & CSS | Full control of glassmorphism design system, tiny bundle, no framework license surface | React/Vue (heavier, not needed), Web Components framework (extra dep) |
| Local API | **axum** (tokio) | MIT, mature, tower middleware (rate-limit, body limit) | hand-rolled HTTP |
| AI | optional module: OpenAI-compatible + OpenRouter HTTP clients | Provider-agnostic; DNS unaffected if offline | embedding SDKs |
| Charts | custom SVG renderer | zero license issues, small, animated | Chart.js (MIT, but custom fits design) |
| Testing | cargo test (unit/integration), Playwright (UI) | real-network tests possible in CI | — |

## 3. Layering & crate map

```
apps/
  desktop/            Tauri 2 shell (IPC commands → jb-api). Standalone crate:
                      needs WebKit2GTK on Linux (not buildable in headless CI).
  local-api/          axum server: REST API + serves frontend/dist (headless
                      mode & desktop-agnostic operation).
  license-server-dev/ Loopback-only dev license server for tests (non-production).
crates/
  jb-api/             Service layer: commands, DTOs shared with frontend,
                      event bus, app state. All IPC & REST handlers call this.
  jb-dns-protocol/    Wire format: Message codec (RFC 1035/6891), EDNS0,
                      record types, name compression, DNSSEC-aware parsing
                      (uses hickory-proto for codec + crypto primitives).
  jb-dns-client/      Transports: UDP (with EDNS size), TCP (length prefix),
                      DoT (rustls :853), DoH (RFC 8484 POST), bootstrap
                      resolution, timeout/retry policy, response validation.
  jb-dns-cache/       TTL cache, negative caching (RFC 2308), stats,
                      flush, hit-ratio, optional prefetch.
  jb-resolver/        Smart resolver engine: health probes, latency & success
                      EWMA, racing (parallel queries, first valid wins),
                      failover, adaptive/manual selection, priorities,
                      provider registry (directory data model).
  jb-shield/          Blocklists (malware/phishing/ads/trackers), allow/
                      deny, family profiles, DNS-rebinding (private-answer)
                      filter, DNSSEC validation hook, security event log.
  jb-toolkit/         DNS lookup/propagation/benchmark/leak-test/DNSSEC/
                      whois/ping/traceroute/TCP/TLS/HTTP diagnostics.
  jb-network/         Adapter enumeration, per-interface DNS config with
                      snapshot + rollback (Windows: netsh/PowerShell;
                      Linux: resolvectl/NetworkManager), profiles.
  jb-licensing/       Client: Ed25519 verify, activation, device binding,
                      grace period, entitlements (server-side authoritative).
  jb-ai/              Optional AI clients (OpenRouter, OpenAI-compatible).
                      NEVER called from DNS path. Honest disabled state.
  jb-automation/      Rule engine: events → conditions → actions with a
                      permission model and confirmation gates.
  jb-config/          Typed config (JSON/YAML), migration, validation.
  jb-logging/         tracing setup, secure file logs, query log w/ hashing.
frontend/             Vite + TS SPA (pages, components, i18n, design system).
data/resolvers/       Verified resolver directory (JSON) + validation tooling.
scripts/              build/package/verify scripts.
tests/                cross-crate integration & e2e (Playwright).
docs/                 architecture, dns-core, api, build, support, security.
```

## 4. Data flow (resolution path)

```
UI action / automation
   → jb-api::resolve(name, rtype, opts)
      → Shield pre-checks (denylist? → NXDOMAIN/hijack sinkhole + event)
      → cache lookup (fresh? → hit, stats++)
      → jb-resolver selection (adaptive: health, latency EWMA, priority)
         → racing across N candidates (first valid wins)
            → jb-dns-client transport (UDP/TCP/DoT/DoH per resolver config)
      → Shield post-checks (rebinding filter, DNSSEC validation hook)
      → cache store (TTL, negative TTL)
   → DTO back to UI (JSON) + metrics event → Observatory
```

## 5. IPC contract

* Tauri commands and REST endpoints map 1:1 to the same `jb-api` functions.
* DTOs are defined once in `jb-api` (serde) and mirrored in
  `frontend/src/api/types.ts`.
* Sensitive operations (`network.apply`, `shield.update_lists`,
  `automation.run`, `license.activate`) require an explicit `confirm` token
  in the request and are logged to the security event log.

## 6. Concurrency & performance budget

* Single tokio runtime in the backend; DNS racing via `join` with per-query
  cancellation; cache behind `RwLock<Cache>` (hot path read-mostly).
* Targets: resolver selection < 1 ms, cache hit < 1 ms p95, idle RAM
  < 150 MB for the whole app, idle CPU ~0 %, startup to dashboard < 1.5 s.
  Measured values are reported honestly in docs/performance.

## 7. Extension points

* New transport → implement `Transport` trait in `jb-dns-client`.
* New provider/resolver → JSON entry in `data/resolvers/` (validated by
  `scripts/validate-resolvers`), or user-defined custom resolver.
* New plan → `jb-licensing::plans`; entitlements checked in backend.
* New automation action → registry with declared capability + confirmation
  requirement.
* Future features (JB Network Map, Threat Radar, Global Resolver
  Intelligence, Smart Alerts, JB Design Studio, JB Sync) plug into the
  event bus + directory data model when they gain real value — no
  placeholder pages.
