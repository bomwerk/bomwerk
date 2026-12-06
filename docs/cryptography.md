# Cryptography

Every cryptographic algorithm bomwerk Community uses, what it is used for, how
exposed it is to a future quantum computer, and what is planned. A security
review can start here. If the code and this page disagree, the code is right
and this page has a bug: please report it.

Last checked: 4 December 2026, bomwerk `1.0.0-rc.2` built on OpenSSL 3.6.3 and
libcurl 8.21.0 (the versions pinned by this repository's vcpkg).

## Summary

- **Network connections** use TLS 1.3 with the hybrid post-quantum key exchange
  `X25519MLKEM768`. It combines classical X25519 with ML-KEM-768 (FIPS 203), so
  a recorded session stays confidential unless both are broken. This is shown
  from the bomwerk binary itself for OSV, NVD and crates.io (see
  [How to check it yourself](#how-to-check-it-yourself)).
- **Server authentication** in those connections still rests on the servers'
  classical certificates (RSA or ECDSA). That is the certificate authorities'
  part of the transition, not something a client can change.
- **Hashes** (SHA-256, SHA-1) identify content. None of them protects a secret
  or proves who made something, and a quantum computer does not materially
  weaken them for that use.
- **Release signing** is planned, not built. Its post-quantum status is
  recorded below so that nothing here reads as already shipped.

## Inventory

| Use | Where | Algorithm today | Quantum exposure | Plan |
| --- | --- | --- | --- | --- |
| TLS to OSV (`api.osv.dev`), NVD (`services.nvd.nist.gov`) and the crates.io, PyPI and RubyGems registry APIs | `src/vuln/http_curl.cpp`, `src/vuln/curl_posture.cpp`, through libcurl on OpenSSL | TLS 1.3; key exchange `X25519MLKEM768`, OpenSSL's default from 3.5 on; bomwerk sets no TLS version, cipher or group list | Key exchange: post-quantum hybrid, checked for OSV, NVD and crates.io (PyPI and RubyGems use the same client and were not checked). Server certificates: classical | Keep OpenSSL's defaults. The build refuses OpenSSL older than 3.5 and `tls_group` fails if the default stops offering the hybrid group |
| Content identity of files (fingerprint index matching) | `src/core/sha256.cpp` | SHA-256 (FIPS 180-4), bomwerk's own implementation | Not materially weakened; not used for any security decision | Unchanged |
| Deterministic ids: CycloneDX `serialNumber` and bom-refs, SPDX ids and `documentNamespace` | `src/core/uuid.cpp` | UUIDv5 (SHA-1 based, RFC 9562) | None: an id derivation, not a security control | Unchanged |
| Cheap prefilter before SHA-256 | `src/core/file_io.cpp` | xxh3-64 | Not cryptographic, and not used as if it were | Unchanged |
| Digests read from lockfiles and build files (Cargo, npm, pnpm, NuGet, Composer, CMake `URL_HASH`, ESP-IDF) | parsers | SHA-1, SHA-256, SHA-512 as each file states them | bomwerk copies or validates the format of these values; it does not compute or trust them | Unchanged |
| Release artifacts | planned release pipeline | Planned: `SHA256SUMS` over every artifact, keyless cosign signatures (Sigstore, ECDSA P-256 certificates) and GitHub build provenance | Checksums: sound. Signatures: classical | See [Decisions](#decisions). Prebuilt binaries are listed as planned in [capabilities](capabilities.md) |

bomwerk Community generates no keys, encrypts nothing, uses no random numbers
for security and stores no secret. The one secret it handles, an optional NVD
API key, travels only as an HTTPS request header and is never logged.

This page is about bomwerk itself. What bomwerk reports about the cryptography
libraries in the releases it scans is in
[post-quantum libraries](post-quantum-libraries.md).

The paid edition adds components of its own (entitlement verification and
outbound notifications). They are documented with that distribution.

## How to check it yourself

Each completed request to a feed logs the TLS it used at debug level. Raise the
log level, run a scan that reaches the network, and filter the lines:

```sh
SPDLOG_LEVEL=debug bomwerk scan . --cpe-fallback 2>&1 | grep 'vuln: TLS'
```

A scan answered entirely from the local cache makes no request and logs no
line; an empty `XDG_CACHE_HOME` forces fresh requests. On 4 December 2026
(scanning `fixtures/vuln/known-vulnerable`, then `fixtures/vuln/cpe-fallback`
with `--cpe-fallback` and `fixtures/vuln/license-fallback` with
`--license-fallback`) this printed:

```text
debug: vuln: TLS to api.osv.dev: TLSv1.3, key exchange X25519MLKEM768
debug: vuln: TLS to services.nvd.nist.gov: TLSv1.3, key exchange X25519MLKEM768
debug: vuln: TLS to crates.io: TLSv1.3, key exchange X25519MLKEM768
```

The group is what the server and bomwerk agreed on, read from OpenSSL after the
handshake. It is not a setting echoed back.

The test `tls_group` checks the same thing without the network. It starts a
local TLS server that accepts only `X25519MLKEM768`, connects with exactly the
options bomwerk uses for feeds, and fails if the connection does not agree on
that group. It also checks a server limited to classical X25519, so the
reported group cannot be a fixed string.

## What can change the result

- **The OpenSSL version.** Hybrid key exchange is OpenSSL's default only from
  3.5. CMake refuses an older OpenSSL, and so does the compiler
  (`static_assert` in `src/vuln/curl_posture.cpp`), so a build cannot drop it
  by linking an older library.
- **bomwerk's own code.** bomwerk sets no TLS option. A group or curve list
  added later that leaves out the hybrid group fails `tls_group`.
- **The machine's OpenSSL configuration.** OpenSSL reads its configuration file
  (`/etc/ssl/openssl.cnf`, or the file named by `OPENSSL_CONF`), and an
  administrator can restrict TLS groups there. That is the operator's choice;
  the debug line shows what was actually used.
- **The server or a proxy.** A server that does not offer the hybrid group gets
  classical X25519 or P-256. A TLS-intercepting proxy decides for itself what it
  offers upstream. The debug line shows what bomwerk negotiated with whatever
  answered.

## Decisions

- **TLS:** stay on OpenSSL's default groups instead of pinning a list, so
  future defaults arrive with an OpenSSL update. Decided 4 December 2026.
- **Content hashes:** stay on SHA-256. A quantum computer does not change that
  choice. Whether SBOMs should also carry SHA-512 is a separate question, asked
  for other reasons, with its own task.
- **Release signing:** ship checksums plus keyless cosign as planned. Do not add
  a second, post-quantum signature over `SHA256SUMS` now: the checksums stay
  sound, and a second signature scheme is better taken from the signing tool
  once it supports one than built by hand next to it. Revisit when cosign
  offers a post-quantum or hybrid signature. Decided 4 December 2026.
