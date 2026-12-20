# Preflight Report — Phase 0

**Date:** 2026-12-20 · **Environment:** Debian 13 (trixie), x86_64, 2 vCPU, 1.9 GB RAM, no root/sudo

## 1. Secrets inventory & verification (values never recorded in any doc)

| Secret (name only) | Intended service | Verification performed | Result |
|---|---|---|---|
| `OPENROUTER_API_KEY` | AI Management Panel — OpenRouter LLM gateway | `GET /api/v1/auth/key`, `POST /api/v1/chat/completions` with `Authorization: Bearer` | **HTTP 401 "User not found"** → key invalid/revoked. `GET /api/v1/models` returns 200 but is a public unauthenticated endpoint and does **not** validate keys. |
| `JIASHENG_API_KEY` | Secondary AI provider | Auth header against configured base URL | **Unreachable** — host does not resolve (see below) |
| `JIASHENG_BASE_URL` | Secondary AI provider endpoint | Cloudflare DoH lookups + Verisign RDAP | `jiasheng56.com` / `www.` / `api.` → **NXDOMAIN (Status 3)**; RDAP `.com` → **404 not registered**. Domain does not exist in public DNS. |

### Declaration (per project rules §1.1)

* **Unusable secrets:** `OPENROUTER_API_KEY`, `JIASHENG_API_KEY`, `JIASHENG_BASE_URL`.
* **Reasons:** OpenRouter key is not recognized by the service (401); the
  JIASHENG domain is not registered/resolvable — a technical/access issue on
  the credential/endpoint side, not a choice to avoid the secrets.
* **Capabilities affected:** **only** live LLM inference calls from the AI
  Management Panel. Everything else in JB-DNS is unaffected by design
  (AI is architecturally decoupled from DNS Core).
* **What will be built:** the *real* integration (OpenRouter + generic
  OpenAI-compatible client reading `.env`), which will surface the genuine
  auth/network error and the correct **disabled** panel state. **No fake AI
  responses, no simulated analysis.** When valid credentials are dropped
  into `.env`, the panel works without code changes.
* The secret names remain configured in `.env` (gitignored) so corrected
  values take effect immediately.

## 2. Toolchain availability

| Tool | Version | Notes |
|---|---|---|
| rustc / cargo | 1.85.1 | workspace builds OK, crates.io reachable |
| node / npm | 20.20.2 / 10.8.2 | registry reachable |
| python3 | 3.13.18 | scripting / test helpers |
| git | 2.47.3 | |
| docker | — | not installed |
| sudo / root | — | **not available** → cannot apt-install system libs |

## 3. Constraints & honest limitations

1. **Tauri desktop bundle cannot be compiled in this sandbox**
   (`webkit2gtk-4.1`, `gtk+-3.0` dev libs missing, no sudo). Mitigation: the
   Tauri shell ships as complete source + CI workflow; the **product is fully
   runnable here** through `apps/local-api` serving the same frontend.
2. **No Windows host** → Windows integration (PowerShell/netsh/registry
   code paths) is implemented and unit-tested at the logic level, but
   **end-to-end Windows tests are not executed** and are declared as such in
   the final report.
3. **ICMP raw sockets** require `CAP_NET_RAW`; the sandbox user lacks it →
   the Ping tool attempts real ICMP and reports the OS permission error
   transparently, with TCP-connect mode as a supported alternative.
4. **System DNS configuration changes** (resolvectl / netsh) require
   privileges; operations are implemented with pre-change snapshots +
   rollback, and report `permission denied` honestly instead of pretending
   success.

## 4. Decisions taken

* Architecture & stack: see `docs/architecture/ARCHITECTURE.md`.
* License strategy: proprietary first-party + MIT/Apache-2.0-class deps only;
  see `LICENSE_POLICY.md`.
* Roadmap: `docs/roadmap/ROADMAP.md` (Phases 1–9), executed without
  unnecessary stops.
