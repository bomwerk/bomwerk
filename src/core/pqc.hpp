#pragma once
#include <array>
#include <optional>
#include <string>
#include <string_view>

namespace bomwerk::core
{

/// Whether a shipped cryptography library VERSION supports both ML-KEM
/// (FIPS 203) and ML-DSA (FIPS 204). It says nothing about whether the
/// product calls them: that would be a cryptographic BOM, which bomwerk does
/// not build. `Unknown` is the default whenever the table or the version
/// cannot prove the answer.
enum class PqcCapable
{
  Yes,
  No,
  Unknown
};

/// The CycloneDX property value for a verdict.
constexpr const char* to_string(PqcCapable capable)
{
  switch (capable)
  {
    case PqcCapable::Yes:
      return "yes";
    case PqcCapable::No:
      return "no";
    case PqcCapable::Unknown:
      return "unknown";
  }
  return "unknown";  // unreachable: all enumerators handled above
}

/// CycloneDX property names the verdict and its reason are written under.
/// Shared here so every writer (CycloneDX, HTML, the registry) agrees.
inline constexpr std::string_view kPqcCapablePropertyName = "bomwerk:pqc-capable";
inline constexpr std::string_view kPqcReasonPropertyName = "bomwerk:pqc-capable:reason";

/// A verdict and the sentence that justifies it, always non-empty.
struct PqcAssessment
{
  PqcCapable status = PqcCapable::Unknown;
  std::string reason;
};

/// What the upstream sources establish for one algorithm in one library.
enum class SupportKnowledge
{
  FirstRelease,  ///< `version` is the first release with the final standard
  NoneAsOf,      ///< no release up to and including `version` supports it
  Unsettled      ///< the upstream sources read did not settle it
};

struct AlgorithmSupport
{
  SupportKnowledge knowledge = SupportKnowledge::Unsettled;
  std::string_view version;
  /// FirstRelease only, may be empty: from this release up to `version` the
  /// changelog names the algorithm without confirming the final standard, so
  /// those releases are unknown rather than no.
  std::string_view unsettled_from;
  std::string_view source_url;  ///< the upstream page this row was checked against
};

struct PqcLibrary
{
  std::string_view display_name;
  std::array<std::string_view, 2> names;  ///< lower-case component or purl names; empty = unused
  std::string_view purl_prefix;           ///< matched instead of a name when not empty
  AlgorithmSupport ml_kem;
  AlgorithmSupport ml_dsa;
  std::string_view checked_on;  ///< ISO-8601 date the sources were read
};

/// The reviewed table. Every row cites the upstream release note it was
/// checked against; nothing in it comes from memory. A row that could not be
/// settled stays `Unsettled`, which can only ever produce `unknown`.
inline constexpr std::array<PqcLibrary, 8> kPqcLibraries = {{
    {"OpenSSL",
     {"openssl", ""},
     "",
     {SupportKnowledge::FirstRelease, "3.5.0", "",
      "https://openssl-library.org/news/openssl-3.5-notes/"},
     {SupportKnowledge::FirstRelease, "3.5.0", "",
      "https://openssl-library.org/news/openssl-3.5-notes/"},
     "2026-12-06"},
    // 5.7.4 updated Kyber and Dilithium toward the final specifications, but
    // the changelog first names FIPS 203 and the FIPS 204 default in 5.9.1.
    {"wolfSSL",
     {"wolfssl", ""},
     "",
     {SupportKnowledge::FirstRelease, "5.9.1", "5.7.4",
      "https://github.com/wolfSSL/wolfssl/blob/master/ChangeLog.md"},
     {SupportKnowledge::FirstRelease, "5.9.1", "5.7.4",
      "https://github.com/wolfSSL/wolfssl/blob/master/ChangeLog.md"},
     "2026-12-06"},
    {"Mbed TLS",
     {"mbedtls", "mbed-tls"},
     "",
     {SupportKnowledge::NoneAsOf, "4.3.0", "", "https://github.com/Mbed-TLS/mbedtls/releases"},
     {SupportKnowledge::NoneAsOf, "4.3.0", "", "https://github.com/Mbed-TLS/mbedtls/releases"},
     "2026-12-06"},
    // 1.3.0 has a driver-layer ML-DSA subset that is not exposed to applications.
    {"TF-PSA-Crypto",
     {"tf-psa-crypto", ""},
     "",
     {SupportKnowledge::NoneAsOf, "1.3.0", "",
      "https://github.com/Mbed-TLS/TF-PSA-Crypto/releases"},
     {SupportKnowledge::NoneAsOf, "1.3.0", "",
      "https://github.com/Mbed-TLS/TF-PSA-Crypto/releases"},
     "2026-12-06"},
    // No versioned releases, only date tags for the Bazel registry.
    {"BoringSSL",
     {"boringssl", ""},
     "",
     {SupportKnowledge::Unsettled, "", "", "https://boringssl.googlesource.com/boringssl/"},
     {SupportKnowledge::Unsettled, "", "", "https://boringssl.googlesource.com/boringssl/"},
     "2026-12-06"},
    {"liboqs",
     {"liboqs", ""},
     "",
     {SupportKnowledge::FirstRelease, "0.11.0", "",
      "https://github.com/open-quantum-safe/liboqs/releases/tag/0.11.0"},
     {SupportKnowledge::FirstRelease, "0.12.0", "",
      "https://github.com/open-quantum-safe/liboqs/releases/tag/0.12.0"},
     "2026-12-06"},
    // The release notes could not be reached when the table was checked.
    {"Bouncy Castle (Java)",
     {"", ""},
     "pkg:maven/org.bouncycastle/bcprov",
     {SupportKnowledge::Unsettled, "", "",
      "https://www.bouncycastle.org/download/bouncy-castle-java/"},
     {SupportKnowledge::Unsettled, "", "",
      "https://www.bouncycastle.org/download/bouncy-castle-java/"},
     "2026-12-06"},
    {"Go standard library",
     {"", ""},
     "pkg:golang/stdlib",
     {SupportKnowledge::FirstRelease, "1.24", "", "https://go.dev/doc/go1.24"},
     {SupportKnowledge::FirstRelease, "1.27", "", "https://go.dev/doc/go1.27"},
     "2026-12-06"},
}};

/// Order two release versions: negative, zero or positive like `compare`.
/// Leading text a tag or header carries (`v`, `go`, `OpenSSL `, `openssl-`)
/// is skipped; a missing trailing part reads as zero; a pre-release
/// (`-alpha1`, `-beta2`, `-rc1`, `-pre`, `-dev`) sorts below its release;
/// any other suffix (`1.1.1w`, `-stable`) is ignored. Returns `nullopt` when
/// either side has no dotted release number (a commit id, a branch name),
/// so nothing is ever ordered by a guess.
/// Example: `compare_release_versions("3.4.9", "3.5.0")` -> a negative value.
[[nodiscard]] std::optional<int> compare_release_versions(std::string_view left,
                                                          std::string_view right);

/// The post-quantum verdict for one component, or `nullopt` when the
/// component is not a library in `kPqcLibraries`. Matched by the purl prefix,
/// the component name, or the purl's name segment, ignoring ASCII case.
/// Example: `assess_pqc("openssl", "3.0.13", "")` -> `No`, "ML-KEM needs
/// OpenSSL 3.5.0 or later; ML-DSA needs OpenSSL 3.5.0 or later".
[[nodiscard]] std::optional<PqcAssessment> assess_pqc(std::string_view name,
                                                      std::string_view version,
                                                      std::string_view purl);

}  // namespace bomwerk::core
