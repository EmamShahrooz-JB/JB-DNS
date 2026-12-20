# JB-DNS Roadmap (Phases 0–9)

| Phase | Scope | Exit criteria |
|---|---|---|
| **0 Preflight** | Secret audit, env audit, stack & license decisions, structure | This report; decisions recorded |
| **1 Foundation** | Workspace, config, logging, IPC/API layer, frontend shell, base tests | `cargo test` green; UI boots against local API |
| **2 DNS Core** | Protocol codec, UDP/TCP/DoT/DoH transports, cache, smart resolver engine, benchmark | Real queries succeed against public resolvers; unit + integration tests pass |
| **3 Security (JB Shield)** | Blocklists, allow/deny, rebinding filter, DNSSEC validation, event log | Shield tests incl. synthetic malicious responses |
| **4 Network** | Adapter detection, per-interface DNS set/reset with snapshot+rollback, profiles | Linux path testable (privileged ops report honest errors); Windows unit-tested logic |
| **5 Advanced** | Toolkit (20 tools), automation engine, Observatory, developer mode, resolver directory | Each tool returns real results or an explicit error |
| **6 AI** | Provider clients, log analysis, diagnostics, permissioned suggestions | Real HTTP integration; honest disabled state with invalid/absent keys |
| **7 Licensing** | Client, dev server, activation/validation, device binding, grace, entitlements | End-to-end activation test against dev server |
| **8 UI/UX polish** | Design system, animations, charts, RTL/LTR, a11y, perf pass | Playwright suite green |
| **9 QA & Release** | Security audit, packaging scripts, CI, docs, release validation | CI workflow, installers documented, final honest report |

Rules in force at every phase: no mock features in final product, no fake
test results, secrets only via `.env`, licenses recorded, rollback for system
changes, AI never in the DNS path.
