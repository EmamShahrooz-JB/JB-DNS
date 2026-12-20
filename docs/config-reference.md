# JB-DNS — Configuration Reference

Config file: `<data_dir>/config.json` (or `.yaml`/`.yml` — both formats are
supported; the loader picks the parser by file extension)
(`data_dir` = `$JB_DATA_DIR` → `./data` if present → platform data dir).
Environment overrides live in `.env` (gitignored; copy `.env.example`).

```jsonc
{
  "version": 1,

  "cache": {
    "max_ttl_secs": 3600,      // TTL cap applied when record TTL is larger
    "min_ttl_secs": 0,         // TTL floor for positive records (1s minimum enforced)
    "negative_ttl_secs": 300,  // RFC 2308 negative TTL when SOA minimum absent
    "max_entries": 8192,       // hard capacity; oldest evicted first
    "prefetch": false          // prefetch hot entries before expiry
  },

  "shield": {
    "enabled": true,
    "blocklist_urls": [],      // URLs or local paths (validated on update)
    "block_malware": false,
    "block_phishing": false,
    "block_trackers": false,
    "block_ads": false,
    "family_profile": "",      // "" = off; otherwise profile name
    "rebinding_protection": true,  // drop A/AAAA answers in private space
    "dnssec_validation": true      // DO bit + validation when possible
  },

  "resolver": {
    "selection": "adaptive",   // "manual" | "adaptive" | "racing"
    "racing_candidates": 3,    // concurrent candidates in racing (2..=5)
    "timeout_ms": 3000,        // per-query timeout
    "retries": 1,              // 0..=3
    "edns_dnssec_ok": true,    // DO bit on all queries
    "edns_payload_size": 1232, // advertised EDNS payload
    "bootstrap": "1.1.1.1:53"  // resolves DoT/DoH hostnames
  },

  "query_log": {
    "mode": "off",             // "off" | "plain" | "hashed" (HMAC, no raw domains)
    "max_entries": 100000,
    "record_latency": true
  },

  "api": {
    "host": "127.0.0.1",       // loopback only — do not expose
    "port": 17890,
    "token": "",               // empty = generated on first run, stored 0600
    "rate_limit_per_min": 60   // 0 disables
  },

  "ai": {
    "provider": "none",        // "openrouter" | "openai_compatible" | "none"
    "base_url": "",
    "model": "",
    "max_context_chars": 4000,
    "data_sharing_consent": false  // must be true before any data leaves
  },

  "license": {
    "mode": "development",     // "development" | "production"
    "server_url": "http://127.0.0.1:17891",
    "grace_days": 7            // offline grace after last validation
  },

  "network": {
    "restore_on_exit": false,  // restore prior DNS on app exit
    "snapshot_before_apply": true  // REQUIRED for apply; rollback restores it
  },

  "language": "en",            // "en" | "fa"
  "theme": "dark"              // "dark" | "light" | "system"
}
```

## Environment variables (`.env`)

| Variable | Purpose |
|---|---|
| `JB_DATA_DIR` | Override data directory |
| `JB_AI_API_KEY` / `OPENROUTER_API_KEY` / `OPENAI_API_KEY` | AI provider key (never committed) |
| `JB_LICENSE_PUBLIC_KEY` | Base64 Ed25519 public key (32 bytes) for license verification |
| `JB_LICENSE_SERVER_ADDR` | Dev license server bind address (default `127.0.0.1:17891`) |
| `RUST_LOG` | Log level (`info` default) |

## Other files in the data directory

| File | Contents |
|---|---|
| `api_token` | API bearer token, mode `0600` |
| `automation.json` | Persisted automation rules + permissions |
| `license.token` | Activated license token (persisted) |
| `system_dns_snapshot.json` | Prior system DNS state for rollback |
| `blocklists/` | Fetched/validated blocklist caches |
| `query.log` | Query log when mode ≠ off (rotation at `max_entries`) |
| `resolvers/*.json` | Resolver directory entries (see `docs/resolvers/VERIFICATION.md`) |
