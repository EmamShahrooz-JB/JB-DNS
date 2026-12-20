# JB-DNS License Policy

## 1. Product editions

| Edition | Purpose |
|---------|---------|
| Trial | Time-limited full-feature evaluation |
| Free | Core DNS management, limited resolver profiles |
| Pro | Full protocol support, JB Shield, toolkit, automation |
| Ultimate | Everything in Pro + advanced AI panel quota + priority updates |
| Lifetime | Perpetual entitlement to a defined major-version line |

Plans are data-driven (`services/licensing/src/plans.rs`); new plans can be
added without code changes to the entitlement checker.

## 2. Enforcement model

- **Server-side validation is authoritative.** The desktop client requests
  activation/validation over HTTPS from the license service.
- **Ed25519 signatures.** Licenses issued by the service are signed with a
  private key that **never** ships in the desktop binary. The client embeds
  only the corresponding public key to verify signature integrity offline.
- **Device binding.** Activation binds to a privacy-preserving device
  fingerprint (salted hash of stable identifiers — no raw hardware serials
  leave the machine). Device limits are enforced server-side.
- **Offline grace period.** If the license service is unreachable, the app
  continues in the last validated state for `grace_days` (default 14),
  after which only security-critical functionality (DNS filtering, leak
  protection) remains available — licensing must never disable security.
- **Clock sanity.** System-clock regressions are recorded as a risk signal;
  time alone is never the sole fraud criterion.
- **Entitlement checks live in the backend.** Feature gates are enforced in
  Rust service code, not merely by hiding UI buttons.

## 3. Development vs production

- `JB_LICENSE_MODE=development` uses the **local dev license server**
  (`apps/license-server-dev`) which exists solely for tests and local
  development. It is clearly labeled non-production and refuses to run
  unless bound to loopback.
- Production mode requires a real license service URL configured at build
  time. No public license server or fake account is operated by this
  repository.

## 4. Legal review

The proprietary license text in [LICENSE](LICENSE) is a technical draft.
Commercial release requires review by qualified counsel.
