# JB-DNS — Developer Guide

## Repository layout

```
JB-DNS/
├─ Cargo.toml               # workspace: 13 crates + 2 apps (desktop NOT a member)
├─ crates/
│  ├─ jb-config/            # config schema, .env secret loader, data dirs
│  ├─ jb-logging/           # tracing setup, secure dirs/files, query log
│  ├─ jb-dns-protocol/      # record types, presentation, wire helpers
│  ├─ jb-dns-client/        # UDP/TCP/DoH/DoT client (hickory codec + rustls)
│  ├─ jb-dns-cache/         # TTL/negative cache, stats, prefetch hints
│  ├─ jb-resolver/          # directory, health probes, adaptive/manual/racing
│  ├─ jb-shield/            # blocklists, allow/deny, rebinding, DNSSEC, events
│  ├─ jb-toolkit/           # 19 real network/DNS tools
│  ├─ jb-network/           # system DNS snapshot/apply/rollback
│  ├─ jb-licensing/         # Ed25519 claims/verify (+ `signing` feature)
│  ├─ jb-automation/        # triggers/actions/permissions engine
│  ├─ jb-ai/                # optional OpenAI-compatible client (never in core)
│  └─ jb-api/               # axum REST router + ApiState
├─ apps/
│  ├─ local-api/            # jb-local-api server binary (API + static UI)
│  ├─ jb-cli/               # jb-cli headless client (status/resolve/tools/…)
│  └─ license-server-dev/   # development-only license signer (NOT production)
├─ frontend/                # Vite + TypeScript UI (glassmorphism, fa/en)
├─ src-tauri/               # Tauri 2 desktop shell (standalone workspace)
├─ scripts/                 # gen_dep_licenses.py etc.
├─ docs/                    # this set
└─ data/resolvers/          # verified resolver directory
```

## Build & test

```bash
export CARGO_TARGET_DIR=/var/tmp/jb-target   # /tmp may be a small tmpfs
cargo test --workspace                       # all Rust tests
cargo test -p jb-shield                      # single crate
cargo test --features signing -p jb-licensing # signing-only tests
cd frontend && npm run build && npm test      # UI build + Playwright
```

Rules of this repo (enforced by review, not slogans):

- **No mock data, no fake features.** Anything shown as real must perform the
  real operation. Unrunnable-in-CI tests are declared, not faked.
- **No secrets in source, git, logs, or reports.** `.env` is gitignored;
  `.env.example` carries names only.
- **System-changing operations snapshot first and can roll back.**
- **AI is never a dependency of the DNS core** (separate crate, separate
  client, permission-gated suggestions only).
- License texts are drafts requiring legal review before commercial release.

## Running headless

```bash
JB_DATA_DIR=$PWD/data RUST_LOG=info cargo run -p jb-local-api &
TOKEN=$(cat data/api_token)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:17890/api/v1/status

# or use the CLI (same token, no curl needed):
cargo run -p jb-cli -- status
cargo run -p jb-cli -- resolve example.com --type AAAA
cargo run -p jb-cli -- shield test ads.example
```

Everything the UI does is an API call — see [api-reference](api-reference.md).

## Dev license server (clearly non-production)

```bash
cargo run -p jb-license-server-dev
# prints: JB_LICENSE_PUBLIC_KEY=...   (export it for the client)
curl -s -X POST localhost:17891/v1/licenses/demo \
  -H 'content-type: application/json' -d '{"tier":"pro"}'
```

Signs with a local `dev_license_key` (0600). It has no auth, no audit, no
SLA — the binary prints a warning banner on startup. See `LICENSE_POLICY.md`.

## Adding a resolver

1. Create `data/resolvers/<id>.json` with only **verified** endpoints
   (check them first — see `docs/resolvers/VERIFICATION.md` for the method).
2. Set `validation_status` honestly: `"verified"` only after a live check
   from a real network; otherwise `"unverified"`.
3. `load_directory()` picks it up automatically; the UI lists it with its
   status. Never guess endpoints or protocols.

## Adding a toolkit tool

1. Implement it in `crates/jb-toolkit/src/{dns,net,whois}.rs` with a
   `ToolMeta` (id, name, description, category, params, live flag) and a real
   executor. Unsupported-in-environment cases must return an honest error.
2. Register it in `registry()` (tests assert registry/executor consistency).
3. It becomes available at `POST /api/v1/tools/:id/run` automatically.

## Adding an automation action

1. Add a variant to `jb_automation::Action` + `required_permission()`.
2. Handle it in `jb_api::routes::execute_action` (the single place actions
   touch real subsystems).
3. Permission-gate tests live in `jb-automation` and `jb-api`.

## CI

`.github/workflows/ci.yml`:

- **rust** — `cargo test --workspace` + clippy/warnings-as-errors on Linux.
- **frontend** — build + Playwright against a spawned `jb-local-api`.
- **desktop** — Tauri builds for Ubuntu (WebKitGTK) and Windows (WebView2);
  these jobs are the ones that cannot run in the development sandbox and are
  therefore the *declared* environment-limited checks.

## Testing philosophy

- Unit tests are real: DNS tests hit real resolvers, tool tests hit real
  sockets, license tests use fixed vectors with known answers.
- The `directory_live` test verifies only entries marked verified.
- Playwright tests drive the real UI against the real API.
- If something cannot run in an environment, it is **reported as not run** —
  never marked green by trickery.
