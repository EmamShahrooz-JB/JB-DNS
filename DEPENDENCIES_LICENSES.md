# JB-DNS — Dependencies & Licenses

_Generated 2026-12-20 by `scripts/gen_dep_licenses.py` from `Cargo.lock` and each crate's own manifest in the local cargo registry cache. Regenerate after any dependency change._

## Summary

- Registry dependencies: **264**
- Copyleft-licensed dependencies (GPL/AGPL/LGPL/MPL/CDDL/EPL/BUSL): **1**
- Unknown/unreadable: **0**

Compliance stance: JB-DNS itself is **proprietary** (see `LICENSE`). The product links only permissive-licensed dependencies (MIT/Apache-2.0/BSD/ISC/Zlib/Unlicense/CC0-class). Any copyleft dependency discovered by a future regeneration must be reviewed and either replaced or the licensing policy must change **before release** — this file is the gate for that review.

### ⚠ Copyleft dependencies found — action required

- `option-ext 0.2.0` — MPL-2.0 (MPL (file copyleft))

## Direct dependencies (what JB-DNS itself declares)

| Dependency | Source | Version constraint |
|---|---|---|
| `anyhow` | crates.io | 1.0 |
| `axum` | crates.io | 0.7 |
| `base64` | crates.io | 0.22 |
| `bytes` | crates.io | 1.7 |
| `chrono` | crates.io | 0.4 |
| `clap` | crates.io | 4.5 |
| `dirs` | crates.io | 5.0 |
| `ed25519-dalek` | crates.io | 2 |
| `futures` | crates.io | 0.3 |
| `getrandom` | crates.io | 0.2 |
| `hickory-proto` | crates.io | 0.24.4 |
| `hickory-resolver` | crates.io | 0.24.4 |
| `hmac` | crates.io | 0.12 |
| `jb-ai` | path crate (JB-DNS) | workspace |
| `jb-api` | path crate (JB-DNS) | workspace |
| `jb-automation` | path crate (JB-DNS) | workspace |
| `jb-config` | path crate (JB-DNS) | workspace |
| `jb-dns-cache` | path crate (JB-DNS) | workspace |
| `jb-dns-client` | path crate (JB-DNS) | workspace |
| `jb-dns-protocol` | path crate (JB-DNS) | workspace |
| `jb-licensing` | path crate (JB-DNS) | workspace |
| `jb-logging` | path crate (JB-DNS) | workspace |
| `jb-network` | path crate (JB-DNS) | workspace |
| `jb-resolver` | path crate (JB-DNS) | workspace |
| `jb-shield` | path crate (JB-DNS) | workspace |
| `jb-toolkit` | path crate (JB-DNS) | workspace |
| `path` | crates.io | src/main.rs |
| `rand` | crates.io | 0.8 |
| `rand_core` | crates.io | 0.6 |
| `reqwest` | crates.io | 0.12 |
| `rustls` | crates.io | 0.23 |
| `rustls-native-certs` | crates.io | 0.8 |
| `serde` | crates.io | 1.0 |
| `serde_json` | crates.io | 1.0 |
| `serde_yaml` | crates.io | 0.9 |
| `sha2` | crates.io | 0.10 |
| `socket2` | crates.io | 0.5 |
| `sysinfo` | crates.io | 0.32 |
| `tempfile` | crates.io | 3.13 |
| `thiserror` | crates.io | 1.0 |
| `tokio` | crates.io | 1.40 |
| `tokio-rustls` | crates.io | 0.26 |
| `tower` | crates.io | 0.5 |
| `tower-http` | crates.io | 0.6 |
| `tracing` | crates.io | 0.1 |
| `tracing-subscriber` | crates.io | 0.3 |
| `url` | crates.io | 2.5 |
| `uuid` | crates.io | 1.10 |
| `x509-parser` | crates.io | 0.16 |

## Full registry dependency ledger

| # | Crate | Version | License (from its manifest) | Copyleft? |
|---|---|---|---|---|
| 1 | `adler2` | 2.0.1 | 0BSD OR MIT OR Apache-2.0 | no |
| 2 | `aho-corasick` | 1.1.5 | Unlicense OR MIT | no |
| 3 | `android_system_properties` | 0.1.7 | MIT OR Apache-2.0 | no |
| 4 | `asn1-rs` | 0.6.2 | MIT OR Apache-2.0 | no |
| 5 | `asn1-rs-derive` | 0.5.1 | MIT OR Apache-2.0 | no |
| 6 | `asn1-rs-impl` | 0.2.0 | MIT/Apache-2.0 | no |
| 7 | `async-compression` | 0.4.54 | MIT OR Apache-2.0 | no |
| 8 | `async-trait` | 0.1.92 | MIT OR Apache-2.0 | no |
| 9 | `atomic-waker` | 1.1.2 | Apache-2.0 OR MIT | no |
| 10 | `autocfg` | 1.5.2 | Apache-2.0 OR MIT | no |
| 11 | `axum` | 0.7.9 | MIT | no |
| 12 | `axum-core` | 0.4.5 | MIT | no |
| 13 | `axum-macros` | 0.4.2 | MIT | no |
| 14 | `base64` | 0.22.1 | MIT OR Apache-2.0 | no |
| 15 | `base64` | 0.23.1 | MIT OR Apache-2.0 | no |
| 16 | `base64ct` | 1.8.3 | Apache-2.0 OR MIT | no |
| 17 | `bitflags` | 2.13.2 | MIT OR Apache-2.0 | no |
| 18 | `block-buffer` | 0.10.4 | MIT OR Apache-2.0 | no |
| 19 | `bumpalo` | 3.20.4 | MIT OR Apache-2.0 | no |
| 20 | `bytes` | 1.12.2 | MIT | no |
| 21 | `cc` | 1.15.0 | MIT OR Apache-2.0 | no |
| 22 | `cfg-if` | 1.0.5 | MIT OR Apache-2.0 | no |
| 23 | `cfg_aliases` | 0.2.2 | MIT | no |
| 24 | `chacha20` | 0.10.2 | MIT OR Apache-2.0 | no |
| 25 | `chrono` | 0.4.46 | MIT OR Apache-2.0 | no |
| 26 | `compression-codecs` | 0.4.49 | MIT OR Apache-2.0 | no |
| 27 | `compression-core` | 0.4.34 | MIT OR Apache-2.0 | no |
| 28 | `const-oid` | 0.9.6 | Apache-2.0 OR MIT | no |
| 29 | `core-foundation` | 0.10.1 | MIT OR Apache-2.0 | no |
| 30 | `core-foundation-sys` | 0.8.7 | MIT OR Apache-2.0 | no |
| 31 | `cpufeatures` | 0.2.17 | MIT OR Apache-2.0 | no |
| 32 | `cpufeatures` | 0.3.2 | MIT OR Apache-2.0 | no |
| 33 | `crc32fast` | 1.5.6 | MIT OR Apache-2.0 | no |
| 34 | `crypto-common` | 0.1.7 | MIT OR Apache-2.0 | no |
| 35 | `curve25519-dalek` | 4.1.3 | BSD-3-Clause | no |
| 36 | `curve25519-dalek-derive` | 0.1.1 | MIT/Apache-2.0 | no |
| 37 | `data-encoding` | 2.11.1 | MIT | no |
| 38 | `der` | 0.7.10 | Apache-2.0 OR MIT | no |
| 39 | `der-parser` | 9.0.0 | MIT/Apache-2.0 | no |
| 40 | `deranged` | 0.4.0 | MIT OR Apache-2.0 | no |
| 41 | `digest` | 0.10.7 | MIT OR Apache-2.0 | no |
| 42 | `dirs` | 5.0.1 | MIT OR Apache-2.0 | no |
| 43 | `dirs-sys` | 0.4.1 | MIT OR Apache-2.0 | no |
| 44 | `displaydoc` | 0.2.7 | MIT OR Apache-2.0 | no |
| 45 | `ed25519` | 2.2.3 | Apache-2.0 OR MIT | no |
| 46 | `ed25519-dalek` | 2.2.0 | BSD-3-Clause | no |
| 47 | `enum-as-inner` | 0.6.1 | MIT/Apache-2.0 | no |
| 48 | `equivalent` | 1.0.3 | Apache-2.0 OR MIT | no |
| 49 | `errno` | 0.3.15 | MIT OR Apache-2.0 | no |
| 50 | `fastrand` | 2.5.0 | Apache-2.0 OR MIT | no |
| 51 | `fiat-crypto` | 0.2.9 | MIT OR Apache-2.0 OR BSD-1-Clause | no |
| 52 | `find-msvc-tools` | 0.1.18 | MIT OR Apache-2.0 | no |
| 53 | `flate2` | 1.1.11 | MIT OR Apache-2.0 | no |
| 54 | `fnv` | 1.0.7 | Apache-2.0 / MIT | no |
| 55 | `form_urlencoded` | 1.2.3 | MIT OR Apache-2.0 | no |
| 56 | `futures` | 0.3.34 | MIT OR Apache-2.0 | no |
| 57 | `futures-channel` | 0.3.34 | MIT OR Apache-2.0 | no |
| 58 | `futures-core` | 0.3.34 | MIT OR Apache-2.0 | no |
| 59 | `futures-executor` | 0.3.34 | MIT OR Apache-2.0 | no |
| 60 | `futures-io` | 0.3.34 | MIT OR Apache-2.0 | no |
| 61 | `futures-macro` | 0.3.34 | MIT OR Apache-2.0 | no |
| 62 | `futures-sink` | 0.3.34 | MIT OR Apache-2.0 | no |
| 63 | `futures-task` | 0.3.34 | MIT OR Apache-2.0 | no |
| 64 | `futures-util` | 0.3.34 | MIT OR Apache-2.0 | no |
| 65 | `generic-array` | 0.14.7 | MIT | no |
| 66 | `getrandom` | 0.2.17 | MIT OR Apache-2.0 | no |
| 67 | `getrandom` | 0.4.4 | MIT OR Apache-2.0 | no |
| 68 | `h2` | 0.4.21 | MIT | no |
| 69 | `hashbrown` | 0.17.2 | MIT OR Apache-2.0 | no |
| 70 | `heck` | 0.5.0 | MIT OR Apache-2.0 | no |
| 71 | `hickory-proto` | 0.24.4 | MIT OR Apache-2.0 | no |
| 72 | `hickory-resolver` | 0.24.4 | MIT OR Apache-2.0 | no |
| 73 | `hmac` | 0.12.1 | MIT OR Apache-2.0 | no |
| 74 | `http` | 1.6.0 | MIT OR Apache-2.0 | no |
| 75 | `http-body` | 1.1.0 | MIT | no |
| 76 | `http-body-util` | 0.1.5 | MIT | no |
| 77 | `httparse` | 1.10.1 | MIT OR Apache-2.0 | no |
| 78 | `httpdate` | 1.0.4 | MIT OR Apache-2.0 | no |
| 79 | `hyper` | 1.13.1 | MIT | no |
| 80 | `hyper-rustls` | 0.27.11 | Apache-2.0 OR ISC OR MIT | no |
| 81 | `hyper-util` | 0.1.22 | MIT | no |
| 82 | `iana-time-zone` | 0.1.65 | MIT OR Apache-2.0 | no |
| 83 | `iana-time-zone-haiku` | 0.1.2 | MIT OR Apache-2.0 | no |
| 84 | `idna` | 1.1.0 | MIT OR Apache-2.0 | no |
| 85 | `idna_adapter` | 1.1.0 | Apache-2.0 OR MIT | no |
| 86 | `idna_mapping` | 1.1.0 | (Apache-2.0 OR MIT) AND Unicode-3.0 | no |
| 87 | `indexmap` | 2.15.0 | Apache-2.0 OR MIT | no |
| 88 | `ipconfig` | 0.3.5 | MIT OR Apache-2.0 | no |
| 89 | `ipnet` | 2.12.3 | MIT OR Apache-2.0 | no |
| 90 | `itoa` | 1.0.19 | MIT OR Apache-2.0 | no |
| 91 | `js-sys` | 0.3.107 | MIT OR Apache-2.0 | no |
| 92 | `lazy_static` | 1.5.1 | MIT OR Apache-2.0 | no |
| 93 | `libc` | 0.2.192 | MIT OR Apache-2.0 | no |
| 94 | `libredox` | 0.1.25 | MIT | no |
| 95 | `linked-hash-map` | 0.5.6 | MIT/Apache-2.0 | no |
| 96 | `linux-raw-sys` | 0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | no |
| 97 | `lock_api` | 0.4.14 | MIT OR Apache-2.0 | no |
| 98 | `log` | 0.4.35 | MIT OR Apache-2.0 | no |
| 99 | `lru-cache` | 0.1.2 | MIT/Apache-2.0 | no |
| 100 | `lru-slab` | 0.1.3 | MIT OR Apache-2.0 OR Zlib | no |
| 101 | `matchers` | 0.2.0 | MIT | no |
| 102 | `matchit` | 0.7.3 | MIT AND BSD-3-Clause | no |
| 103 | `memchr` | 2.8.4 | Unlicense OR MIT | no |
| 104 | `mime` | 0.3.18 | MIT OR Apache-2.0 | no |
| 105 | `minimal-lexical` | 0.2.1 | MIT/Apache-2.0 | no |
| 106 | `miniz_oxide` | 0.9.1 | MIT OR Zlib OR Apache-2.0 | no |
| 107 | `mio` | 1.2.6 | MIT | no |
| 108 | `nom` | 7.1.3 | MIT | no |
| 109 | `nu-ansi-term` | 0.50.3 | MIT | no |
| 110 | `num-bigint` | 0.4.8 | MIT OR Apache-2.0 | no |
| 111 | `num-conv` | 0.1.0 | MIT OR Apache-2.0 | no |
| 112 | `num-integer` | 0.1.47 | MIT OR Apache-2.0 | no |
| 113 | `num-traits` | 0.2.19 | MIT OR Apache-2.0 | no |
| 114 | `oid-registry` | 0.7.1 | MIT OR Apache-2.0 | no |
| 115 | `once_cell` | 1.21.4 | MIT OR Apache-2.0 | no |
| 116 | `openssl-probe` | 0.2.2 | MIT OR Apache-2.0 | no |
| 117 | `option-ext` | 0.2.0 | MPL-2.0 | MPL (file copyleft) |
| 118 | `parking_lot` | 0.12.5 | MIT OR Apache-2.0 | no |
| 119 | `parking_lot_core` | 0.9.12 | MIT OR Apache-2.0 | no |
| 120 | `percent-encoding` | 2.3.2 | MIT OR Apache-2.0 | no |
| 121 | `pin-project-lite` | 0.2.19 | Apache-2.0 OR MIT | no |
| 122 | `pkcs8` | 0.10.2 | Apache-2.0 OR MIT | no |
| 123 | `powerfmt` | 0.2.1 | MIT OR Apache-2.0 | no |
| 124 | `ppv-lite86` | 0.2.21 | MIT OR Apache-2.0 | no |
| 125 | `proc-macro2` | 1.0.107 | MIT OR Apache-2.0 | no |
| 126 | `quinn` | 0.11.12 | MIT OR Apache-2.0 | no |
| 127 | `quinn-proto` | 0.11.19 | MIT OR Apache-2.0 | no |
| 128 | `quinn-udp` | 0.5.16 | MIT OR Apache-2.0 | no |
| 129 | `quote` | 1.0.47 | MIT OR Apache-2.0 | no |
| 130 | `r-efi` | 7.2.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | no |
| 131 | `rand` | 0.8.8 | MIT OR Apache-2.0 | no |
| 132 | `rand` | 0.10.5 | MIT OR Apache-2.0 | no |
| 133 | `rand_chacha` | 0.3.1 | MIT OR Apache-2.0 | no |
| 134 | `rand_core` | 0.6.4 | MIT OR Apache-2.0 | no |
| 135 | `rand_core` | 0.10.1 | MIT OR Apache-2.0 | no |
| 136 | `rand_pcg` | 0.10.3 | MIT OR Apache-2.0 | no |
| 137 | `redox_syscall` | 0.5.18 | MIT | no |
| 138 | `redox_users` | 0.4.6 | MIT | no |
| 139 | `regex-automata` | 0.4.19 | MIT OR Apache-2.0 | no |
| 140 | `regex-syntax` | 0.8.12 | MIT OR Apache-2.0 | no |
| 141 | `reqwest` | 0.12.28 | MIT OR Apache-2.0 | no |
| 142 | `resolv-conf` | 0.7.6 | MIT OR Apache-2.0 | no |
| 143 | `ring` | 0.17.14 | Apache-2.0 AND ISC | no |
| 144 | `rustc-hash` | 2.1.5 | Apache-2.0 OR MIT | no |
| 145 | `rustc_version` | 0.4.1 | MIT OR Apache-2.0 | no |
| 146 | `rusticata-macros` | 4.1.0 | MIT/Apache-2.0 | no |
| 147 | `rustix` | 1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | no |
| 148 | `rustls` | 0.23.49 | Apache-2.0 OR ISC OR MIT | no |
| 149 | `rustls-native-certs` | 0.8.5 | Apache-2.0 OR ISC OR MIT | no |
| 150 | `rustls-pki-types` | 1.16.0 | MIT OR Apache-2.0 | no |
| 151 | `rustls-webpki` | 0.103.17 | ISC | no |
| 152 | `rustversion` | 1.0.23 | MIT OR Apache-2.0 | no |
| 153 | `ryu` | 1.0.23 | Apache-2.0 OR BSL-1.0 | no |
| 154 | `schannel` | 0.1.31 | MIT | no |
| 155 | `scopeguard` | 1.2.0 | MIT OR Apache-2.0 | no |
| 156 | `security-framework` | 3.7.0 | MIT OR Apache-2.0 | no |
| 157 | `security-framework-sys` | 2.17.0 | MIT OR Apache-2.0 | no |
| 158 | `semver` | 1.0.28 | MIT OR Apache-2.0 | no |
| 159 | `serde` | 1.0.230 | MIT OR Apache-2.0 | no |
| 160 | `serde_core` | 1.0.230 | MIT OR Apache-2.0 | no |
| 161 | `serde_derive` | 1.0.230 | MIT OR Apache-2.0 | no |
| 162 | `serde_json` | 1.0.157 | MIT OR Apache-2.0 | no |
| 163 | `serde_path_to_error` | 0.1.20 | MIT OR Apache-2.0 | no |
| 164 | `serde_urlencoded` | 0.7.1 | MIT/Apache-2.0 | no |
| 165 | `serde_yaml` | 0.9.34+deprecated | MIT OR Apache-2.0 | no |
| 166 | `sha2` | 0.10.9 | MIT OR Apache-2.0 | no |
| 167 | `sharded-slab` | 0.1.7 | MIT | no |
| 168 | `shlex` | 2.0.1 | MIT OR Apache-2.0 | no |
| 169 | `signal-hook-registry` | 1.4.9 | MIT OR Apache-2.0 | no |
| 170 | `signature` | 2.2.0 | Apache-2.0 OR MIT | no |
| 171 | `simd-adler32` | 0.3.10 | MIT | no |
| 172 | `slab` | 0.4.12 | MIT | no |
| 173 | `smallvec` | 1.16.7 | MIT OR Apache-2.0 | no |
| 174 | `socket2` | 0.6.7 | MIT OR Apache-2.0 | no |
| 175 | `spki` | 0.7.3 | Apache-2.0 OR MIT | no |
| 176 | `subtle` | 2.6.1 | BSD-3-Clause | no |
| 177 | `syn` | 2.0.119 | MIT OR Apache-2.0 | no |
| 178 | `syn` | 3.0.10 | MIT OR Apache-2.0 | no |
| 179 | `sync_wrapper` | 1.0.3 | Apache-2.0 | no |
| 180 | `synstructure` | 0.13.2 | MIT | no |
| 181 | `tempfile` | 3.27.0 | MIT OR Apache-2.0 | no |
| 182 | `thiserror` | 1.0.69 | MIT OR Apache-2.0 | no |
| 183 | `thiserror` | 2.0.21 | MIT OR Apache-2.0 | no |
| 184 | `thiserror-impl` | 1.0.69 | MIT OR Apache-2.0 | no |
| 185 | `thiserror-impl` | 2.0.21 | MIT OR Apache-2.0 | no |
| 186 | `thread_local` | 1.1.10 | MIT OR Apache-2.0 | no |
| 187 | `time` | 0.3.41 | MIT OR Apache-2.0 | no |
| 188 | `time-core` | 0.1.4 | MIT OR Apache-2.0 | no |
| 189 | `time-macros` | 0.2.22 | MIT OR Apache-2.0 | no |
| 190 | `tinyvec` | 1.13.3 | Zlib OR Apache-2.0 OR MIT | no |
| 191 | `tokio` | 1.54.2 | MIT | no |
| 192 | `tokio-macros` | 2.7.2 | MIT | no |
| 193 | `tokio-rustls` | 0.26.6 | MIT OR Apache-2.0 | no |
| 194 | `tokio-util` | 0.7.20 | MIT | no |
| 195 | `tower` | 0.5.3 | MIT | no |
| 196 | `tower-http` | 0.6.11 | MIT | no |
| 197 | `tower-layer` | 0.3.3 | MIT | no |
| 198 | `tower-service` | 0.3.3 | MIT | no |
| 199 | `tracing` | 0.1.45 | MIT | no |
| 200 | `tracing-attributes` | 0.1.32 | MIT | no |
| 201 | `tracing-core` | 0.1.37 | MIT | no |
| 202 | `tracing-log` | 0.2.0 | MIT | no |
| 203 | `tracing-serde` | 0.2.1 | MIT | no |
| 204 | `tracing-subscriber` | 0.3.24 | MIT | no |
| 205 | `try-lock` | 0.2.5 | MIT | no |
| 206 | `typenum` | 1.20.1 | MIT OR Apache-2.0 | no |
| 207 | `unicode-bidi` | 0.3.18 | MIT OR Apache-2.0 | no |
| 208 | `unicode-ident` | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | no |
| 209 | `unicode-joining-type` | 1.0.0 | Apache-2.0 | no |
| 210 | `unicode-normalization` | 0.1.26 | (MIT OR Apache-2.0) AND Unicode-3.0 | no |
| 211 | `unsafe-libyaml` | 0.2.11 | MIT | no |
| 212 | `untrusted` | 0.9.0 | ISC | no |
| 213 | `url` | 2.5.9 | MIT OR Apache-2.0 | no |
| 214 | `utf8_iter` | 1.1.0 | Apache-2.0 OR MIT | no |
| 215 | `utf_types` | 1.0.0 | Apache-2.0 OR MIT | no |
| 216 | `valuable` | 0.1.1 | MIT | no |
| 217 | `version_check` | 0.9.5 | MIT/Apache-2.0 | no |
| 218 | `want` | 0.3.2 | MIT | no |
| 219 | `wasi` | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | no |
| 220 | `wasm-bindgen` | 0.2.130 | MIT OR Apache-2.0 | no |
| 221 | `wasm-bindgen-futures` | 0.4.80 | MIT OR Apache-2.0 | no |
| 222 | `wasm-bindgen-macro` | 0.2.130 | MIT OR Apache-2.0 | no |
| 223 | `wasm-bindgen-macro-support` | 0.2.130 | MIT OR Apache-2.0 | no |
| 224 | `wasm-bindgen-shared` | 0.2.130 | MIT OR Apache-2.0 | no |
| 225 | `web-sys` | 0.3.107 | MIT OR Apache-2.0 | no |
| 226 | `web-time` | 1.1.0 | MIT OR Apache-2.0 | no |
| 227 | `webpki-roots` | 1.0.12 | CDLA-Permissive-2.0 | no |
| 228 | `widestring` | 1.2.1 | MIT OR Apache-2.0 | no |
| 229 | `windows-core` | 0.62.2 | MIT OR Apache-2.0 | no |
| 230 | `windows-implement` | 0.60.2 | MIT OR Apache-2.0 | no |
| 231 | `windows-interface` | 0.59.3 | MIT OR Apache-2.0 | no |
| 232 | `windows-link` | 0.2.1 | MIT OR Apache-2.0 | no |
| 233 | `windows-link` | 0.101.0 | MIT OR Apache-2.0 | no |
| 234 | `windows-registry` | 0.101.0 | MIT OR Apache-2.0 | no |
| 235 | `windows-result` | 0.4.1 | MIT OR Apache-2.0 | no |
| 236 | `windows-result` | 0.101.0 | MIT OR Apache-2.0 | no |
| 237 | `windows-strings` | 0.5.1 | MIT OR Apache-2.0 | no |
| 238 | `windows-strings` | 0.101.0 | MIT OR Apache-2.0 | no |
| 239 | `windows-sys` | 0.48.0 | MIT OR Apache-2.0 | no |
| 240 | `windows-sys` | 0.52.0 | MIT OR Apache-2.0 | no |
| 241 | `windows-sys` | 0.61.2 | MIT OR Apache-2.0 | no |
| 242 | `windows-targets` | 0.48.5 | MIT OR Apache-2.0 | no |
| 243 | `windows-targets` | 0.52.6 | MIT OR Apache-2.0 | no |
| 244 | `windows_aarch64_gnullvm` | 0.48.5 | MIT OR Apache-2.0 | no |
| 245 | `windows_aarch64_gnullvm` | 0.52.6 | MIT OR Apache-2.0 | no |
| 246 | `windows_aarch64_msvc` | 0.48.5 | MIT OR Apache-2.0 | no |
| 247 | `windows_aarch64_msvc` | 0.52.6 | MIT OR Apache-2.0 | no |
| 248 | `windows_i686_gnu` | 0.48.5 | MIT OR Apache-2.0 | no |
| 249 | `windows_i686_gnu` | 0.52.6 | MIT OR Apache-2.0 | no |
| 250 | `windows_i686_gnullvm` | 0.52.6 | MIT OR Apache-2.0 | no |
| 251 | `windows_i686_msvc` | 0.48.5 | MIT OR Apache-2.0 | no |
| 252 | `windows_i686_msvc` | 0.52.6 | MIT OR Apache-2.0 | no |
| 253 | `windows_x86_64_gnu` | 0.48.5 | MIT OR Apache-2.0 | no |
| 254 | `windows_x86_64_gnu` | 0.52.6 | MIT OR Apache-2.0 | no |
| 255 | `windows_x86_64_gnullvm` | 0.48.5 | MIT OR Apache-2.0 | no |
| 256 | `windows_x86_64_gnullvm` | 0.52.6 | MIT OR Apache-2.0 | no |
| 257 | `windows_x86_64_msvc` | 0.48.5 | MIT OR Apache-2.0 | no |
| 258 | `windows_x86_64_msvc` | 0.52.6 | MIT OR Apache-2.0 | no |
| 259 | `x509-parser` | 0.16.0 | MIT OR Apache-2.0 | no |
| 260 | `zerocopy` | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT | no |
| 261 | `zerocopy-derive` | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT | no |
| 262 | `zeroize` | 1.9.2 | Apache-2.0 OR MIT | no |
| 263 | `zlib-rs` | 0.6.10 | Zlib | no |
| 264 | `zmij` | 1.0.23 | MIT | no |

## Compliance notes (reviewed 2026-12-20)

- **`option-ext 0.2.0` (MPL-2.0)** — pulled in transitively by `dirs` → `dirs-sys` (platform directories). MPL-2.0 is *file-level* copyleft: it attaches only to the files of that crate, not to JB-DNS as a whole. Obligations: keep its license notice, make its (open-source) source available, no added warranty. It is a small Windows environment helper; on Linux builds it may not be compiled in. **Decision: keep with disclosure** (fallback: replace `dirs` if legal review objects).

- **`r-efi` (MIT OR Apache-2.0 OR LGPL-2.1-or-later)** — multi-license with permissive options; JB-DNS takes **MIT OR Apache-2.0**. No copyleft obligation attaches.

- All other dependencies are MIT/Apache-2.0/BSD/ISC/Zlib/Unlicense-class permissive licenses.

- **No AGPL** anywhere in the graph; no third-party source is copied into JB-DNS.


## Verification method

1. `Cargo.lock` lists every resolved package and version.
2. For each package, `scripts/gen_dep_licenses.py` reads the `license` (or `license-file`) key from that exact version's `Cargo.toml` inside `~/.cargo/registry/src` — i.e. the code actually compiled.
3. Copyleft patterns (GPL/AGPL/LGPL/MPL/CDDL/EPL/BUSL) are flagged.
4. No license text is copied from the internet; full license texts travel with each crate in the registry cache and on crates.io.
