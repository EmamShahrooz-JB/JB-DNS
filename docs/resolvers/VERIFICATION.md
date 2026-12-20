# Resolver Directory — Live Verification Log

Every entry in `data/resolvers/` is checked by
`crates/jb-resolver/tests/directory_live.rs`, which performs **real**
queries over each declared protocol against `example.com A`.

**Run date:** 2026-12-20 (test environment: Debian 13, EU region)

| Provider | UDP/TCP | DoH | DoT | Status |
|---|---|---|---|---|
| AdGuard DNS (`adguard`) | OK | OK | OK | **verified** |
| Cloudflare (`cloudflare`) | OK | OK | OK | **verified** |
| Google Public DNS (`google`) | OK | OK | OK | **verified** |
| Quad9 (`quad9`) | OK | OK¹ | OK | **verified** |
| Mullvad (`mullvad`) | FAIL² | FAIL² | FAIL² | **unverified** |

¹ DoH initially failed with `HTTP 505` because the endpoint is HTTP/2-only
and the client lacked the `http2` feature; fixed by enabling HTTP/2
(ALPN negotiation with h1.1 fallback). Re-tested: OK.

² Mullvad endpoints were unreachable **from this test network** on
2026-12-20 (UDP timeout, DoT connection reset/timeout, DoH TLS handshake
timeout) while TCP/53 connect succeeded. The entry remains
`unverified` and is therefore excluded from the `verified`-only live
assertions. Re-verify from a different network before upgrading.

## Policy

* `validation_status: verified` ⇒ at least one live successful query per
  declared protocol, performed by the test suite in the last run.
* New/changed endpoints must pass `cargo test -p jb-resolver --test
  directory_live` before being marked `verified`.
* Unsupported protocols are **never** listed in `protocols` (enforced by
  schema validation — e.g. claiming `dnscrypt` fails validation because
  JB-DNS does not implement that protocol).
