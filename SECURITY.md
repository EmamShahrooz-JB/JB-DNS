# Security Policy — JB-DNS

## Reporting a vulnerability

Report security issues privately to **security@jb-dns.example** (placeholder
until the project publishes a real address). Do not open public issues for
vulnerabilities. We aim to acknowledge within 72 hours.

## Threat model (summary)

JB-DNS runs with the privileges needed to read and modify system DNS
configuration. It therefore treats all inputs as hostile:

| Surface | Control |
|---------|---------|
| Local REST API | Binds 127.0.0.1 only, bearer token (256-bit, stored with 0600 perms), per-IP rate limiting, body size limits |
| Tauri IPC | Command allowlist, arguments validated & sanitized in Rust, no shell invocation with user strings |
| DNS responses | Parsed by length-checked codec; malformed packets rejected; response/ID/question cross-checks; optional DNSSEC validation |
| Upstream TLS (DoT/DoH) | Certificate validation **always on**, system root store, hostname verification, no insecure fallback, downgrade protection (a DoT-configured resolver is never silently downgraded to plain UDP) |
| Blocklists / config imports | Size limits, line validation, path traversal protection (resolved paths must stay inside the data dir) |
| License service | HTTPS only in production, Ed25519 signature verification offline, public key only in client |
| Secrets | `.env` gitignored, never logged, never embedded in frontend bundles |
| Command execution | No `sh -c` with interpolated user input; fixed argument vectors; allowlisted automation actions |
| Automation engine | Permission model: actions require declared capability; destructive actions require user confirmation |

## Security features

* **JB Shield** — DNS rebinding protection (private-IP answer filtering),
  blocklists (malware/phishing/tracker/ad), allowlist/denylist, family
  profiles, security event log.
* **DNS leak protection** — verifies actual system resolver state and
  configured routes; *not* claimed as a full kill-switch unless implemented
  and tested (documented per-OS in `docs/security/LEAK_PROTECTION.md`).
* **Secure logging** — query logging is opt-in, domain names can be hashed,
  log files are 0600.

## Dependency policy

All dependencies are recorded with license and version in
`DEPENDENCIES_LICENSES.md`; `cargo audit` runs in CI. Copyleft (GPL/AGPL)
dependencies are not linked into the proprietary binary without review;
LGPL/MPL components are recorded with their obligations.
