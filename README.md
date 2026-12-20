# JB-DNS — Advanced Desktop DNS & Network Management Platform

JB-DNS is a desktop DNS & network management platform for **Windows 10/11**
and **Linux desktops** (Android/iOS/macOS are out of scope). It combines a
real Rust DNS core, a smart resolver engine, local caching, the JB Shield
security system, ~19 network tools, system-DNS management with snapshot &
rollback, profiles, automation, an Ed25519 licensing system, an optional AI
panel, a glassmorphic multilingual UI (English/Persian RTL), a local REST
API + CLI, and a Tauri 2 desktop shell.

> **Honesty rule of this repository:** no mock data, no fake features, no
> fabricated tests. Anything shown as real performs the real operation;
> environment-limited checks are declared as not run (see `REPORT.md`).

## Layout

```
crates/        13 Rust crates: config, logging, dns-protocol, dns-client,
               dns-cache, resolver, shield, toolkit, network, licensing,
               automation, ai, api
apps/          jb-local-api (server), jb-cli (headless client),
               license-server-dev (clearly-marked dev mock — NOT production)
frontend/      Vite + TypeScript UI (glassmorphism, dark/light, fa-RTL/en-LTR)
src-tauri/     Tauri 2 desktop shell (standalone package)
docs/          user guide, developer guide, API/config reference, preflight,
               architecture, roadmap, resolver verification
scripts/       dependency-license ledger generator
data/          resolver directory (verified endpoints) + runtime state
```

## Quick start

```bash
# 1. build the core + server + CLI
cargo build --workspace

# 2. build the UI
cd frontend && npm install && npm run build && cd ..

# 3. run the server (serves UI + API on loopback :17890)
cargo run -p jb-local-api
# → prints the API token on first run (also stored in data/api_token, mode 0600)

# 4. open http://127.0.0.1:17890 and paste the token — or use the CLI:
cargo run -p jb-cli -- status
```

Desktop app: `cd src-tauri && cargo build` (requires WebKitGTK on Linux /
WebView2 on Windows — see `docs/preflight.md`).

## Tests

```bash
cargo test --workspace          # Rust: 143 tests, 0 failures
cd frontend && npx playwright test   # UI E2E: 10 tests against the real API
```

## Key documents

| Document | Contents |
|---|---|
| `REPORT.md` | **Mandatory 16-point final report** (status, test results, limitations) |
| `docs/user-guide.md` | End-user manual |
| `docs/api-reference.md` | REST API |
| `docs/config-reference.md` | JSON/YAML config + env vars |
| `docs/developer-guide.md` | Architecture, conventions, extension guides |
| `DEPENDENCIES_LICENSES.md` | Full 264-crate license ledger (generated) |
| `THIRDPARTY_NOTICES.md` | Attribution list |
| `LICENSE` / `LICENSE_POLICY.md` / `COPYRIGHT.md` | Proprietary license (draft — legal review required before commercial release) |
| `SECURITY.md` / `PRIVACY.md` | Security & privacy posture |
