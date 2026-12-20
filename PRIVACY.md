# Privacy Policy — JB-DNS

**Effective:** 2026-12-20 · **Version:** 0.1.0 (draft)

## What JB-DNS is

JB-DNS is a desktop DNS manager. DNS queries are among the most sensitive
network data: they reveal every domain you visit. This policy explains
exactly what is processed and what never leaves your computer.

## Data that stays on your device (default)

* DNS query log — **off by default**; when enabled it is stored locally and
  can be hashed (HMAC with a local secret) instead of storing raw domains.
* Cache contents, statistics, resolver latency history.
* Profiles, blocklists, automation rules, API tokens.
* Device fingerprint used for license activation: a salted hash of stable
  local identifiers — raw hardware identifiers never leave the machine.

## Data that can leave your device — only when you enable it

| Feature | Data sent | Destination | Opt-in |
|---------|-----------|-------------|--------|
| AI Management Panel | Selected log excerpts / stats you explicitly submit | Configured AI provider (OpenRouter or your own OpenAI-compatible endpoint) | Yes, per-request or per-enabled-provider |
| License activation | Device fingerprint hash, license key, app version | Your license service | Yes (required only for paid editions) |
| Threat intelligence updates | Nothing personal — blocklist deltas | Blocklist providers you enable | Yes |

## What JB-DNS will never do

* Send your DNS queries or browsing domains to our servers — we operate no
  query-collecting service.
* Enable telemetry without explicit consent (telemetry, if ever added, will
  be opt-in, documented, and inspectable).
* Ship AI as a mandatory dependency of DNS resolution — DNS Core works fully
  offline.

## Your controls

* Toggle query logging off → no query data is written.
* "Erase stored data" in Settings deletes logs, cache and statistics.
* Uninstalling removes configuration after using the bundled cleanup script.
