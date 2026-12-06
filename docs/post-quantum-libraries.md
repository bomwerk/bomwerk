# Post-quantum support of the libraries you ship

For each cryptography library bomwerk finds in a release, the SBOM says whether
**that library version supports** ML-KEM (FIPS 203) and ML-DSA (FIPS 204). It
answers the first question of a post-quantum migration plan: which shipped
releases need a library upgrade before they can migrate.

It does not say a product is quantum-safe. bomwerk does not detect which
algorithms the product calls, how it configures them, or whether it uses them at
all. That would be a cryptographic bill of materials (CBOM), which bomwerk does
not build.

## What the SBOM carries

A component that matches a library in the table below gets two CycloneDX
properties, after any other `bomwerk:` property:

| Property | Value |
| --- | --- |
| `bomwerk:pqc-capable` | `yes`, `no` or `unknown` |
| `bomwerk:pqc-capable:reason` | One sentence saying why, and the date the table was checked |

- `yes`: this version is at or after the first release with both ML-KEM and
  ML-DSA.
- `no`: this version is before the first release with at least one of them.
  The reason names which, and the release to upgrade to.
- `unknown`: the answer cannot be proven. Either the version is not a release
  number (a submodule pinned to a commit, a header bomwerk could not read), the
  version is newer than the last release checked, or the upstream sources did
  not settle the row.

`unknown` is the default. A row is never filled in from memory.

The HTML report shows the same verdict in the components table's
**Post-quantum** column, with the reason on hover. A component that is not in
the table shows a dash. SPDX output does not carry the verdict: bomwerk writes
no `bomwerk:` properties to SPDX.

A submodule is identified by its commit, so an OpenSSL submodule is `unknown`
until the commit is mapped to a release. `scan --fingerprint-index` does that
for vendored and submodule copies it can match against a corpus you supply.

## The table

The table lives in `src/core/pqc.hpp` (`kPqcLibraries`); this page copies it
for review. Checked on 6 December 2026 against each project's own release notes.

| Library | Matched by | ML-KEM | ML-DSA | Source |
| --- | --- | --- | --- | --- |
| OpenSSL | name `openssl` | from 3.5.0 | from 3.5.0 | [OpenSSL 3.5 release notes](https://openssl-library.org/news/openssl-3.5-notes/) |
| wolfSSL | name `wolfssl` | from 5.9.1; 5.7.4 up to 5.9.1 unknown | from 5.9.1; 5.7.4 up to 5.9.1 unknown | [ChangeLog](https://github.com/wolfSSL/wolfssl/blob/master/ChangeLog.md) |
| Mbed TLS | name `mbedtls`, `mbed-tls` | none up to 4.3.0 | none up to 4.3.0 | [Releases](https://github.com/Mbed-TLS/mbedtls/releases) |
| TF-PSA-Crypto | name `tf-psa-crypto` | none up to 1.3.0 | none up to 1.3.0 | [Releases](https://github.com/Mbed-TLS/TF-PSA-Crypto/releases) |
| BoringSSL | name `boringssl` | not settled | not settled | [Source](https://boringssl.googlesource.com/boringssl/) |
| liboqs | name `liboqs` | from 0.11.0 | from 0.12.0 | [0.11.0](https://github.com/open-quantum-safe/liboqs/releases/tag/0.11.0), [0.12.0](https://github.com/open-quantum-safe/liboqs/releases/tag/0.12.0) |
| Bouncy Castle (Java) | purl `pkg:maven/org.bouncycastle/bcprov*` | not settled | not settled | [Download page](https://www.bouncycastle.org/download/bouncy-castle-java/) |
| Go standard library | purl `pkg:golang/stdlib` | from 1.24 | from 1.27 | [Go 1.24](https://go.dev/doc/go1.24), [Go 1.27](https://go.dev/doc/go1.27) |

Notes on the rows:

- **wolfSSL.** 5.7.4 updated Kyber and Dilithium toward the final
  specifications, and 5.8.0 renamed the Kyber API to ML-KEM. The changelog
  first names FIPS 203, and makes the FIPS 204 API the default, in 5.9.1. Until
  an earlier release is confirmed as the final standard, 5.7.4 up to 5.9.1
  stays `unknown`.
- **TF-PSA-Crypto.** 1.3.0 has a limited ML-DSA subset in the driver layer
  that is not exposed to applications, so it does not count.
- **BoringSSL** publishes no versioned releases, only date tags for the Bazel
  registry, so no version can be compared.
- **Bouncy Castle.** The release notes could not be reached when the table was
  checked.
- **Go.** bomwerk does not report the Go standard library as a component today,
  so this row has no effect until it does.

A release newer than the last one checked gives `unknown`, not `yes`. To update
a row, read the project's release notes, change `kPqcLibraries` and this page
together, and update the date.
