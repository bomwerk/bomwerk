// ctest unit test for the post-quantum support verdict of shipped crypto libraries
#include <optional>
#include <string>

#include "core/pqc.hpp"
#include "support/check.hpp"

using bomwerk::core::assess_pqc;
using bomwerk::core::compare_release_versions;
using bomwerk::core::kPqcLibraries;
using bomwerk::core::PqcAssessment;
using bomwerk::core::PqcCapable;
using bomwerk::core::to_string;

namespace
{

PqcCapable status_of(std::string_view name, std::string_view version, std::string_view purl = "")
{
  const std::optional<PqcAssessment> assessment = assess_pqc(name, version, purl);
  BOMWERK_TEST_CHECK(assessment.has_value());
  return assessment->status;
}

bool reason_mentions(std::string_view name, std::string_view version, std::string_view needle)
{
  const std::optional<PqcAssessment> assessment = assess_pqc(name, version, "");
  return assessment.has_value() && assessment->reason.find(needle) != std::string::npos;
}

}  // namespace

int main()
{
  // Version comparison: dotted release numbers, compared part by part, with a
  // missing trailing part read as zero.
  BOMWERK_TEST_CHECK(compare_release_versions("3.5.0", "3.5.0") == 0);
  BOMWERK_TEST_CHECK(compare_release_versions("3.5", "3.5.0") == 0);
  BOMWERK_TEST_CHECK(compare_release_versions("3.4.9", "3.5.0") < 0);
  BOMWERK_TEST_CHECK(compare_release_versions("3.10.0", "3.9.0") > 0);
  BOMWERK_TEST_CHECK(compare_release_versions("4.0.3", "3.5.0") > 0);
  // Prefixes a tag or a header carries are read past, not compared.
  BOMWERK_TEST_CHECK(compare_release_versions("v0.12.0", "0.12.0") == 0);
  BOMWERK_TEST_CHECK(compare_release_versions("go1.27.1", "1.27") > 0);
  BOMWERK_TEST_CHECK(compare_release_versions("OpenSSL 1.1.1w  11 Sep 2023", "3.5.0") < 0);
  BOMWERK_TEST_CHECK(compare_release_versions("openssl-3.5.4", "3.5.0") > 0);
  BOMWERK_TEST_CHECK(compare_release_versions("v5.9.1-stable", "5.9.1") == 0);
  // A pre-release sorts below its release.
  BOMWERK_TEST_CHECK(compare_release_versions("3.5.0-alpha1", "3.5.0") < 0);
  BOMWERK_TEST_CHECK(compare_release_versions("0.17.0-rc1", "0.17.0") < 0);
  BOMWERK_TEST_CHECK(compare_release_versions("3.5.0-beta1", "3.4.0") > 0);
  // Anything that is not a dotted release never gets a guessed order.
  BOMWERK_TEST_CHECK(!compare_release_versions(std::string(40, 'a'), "3.5.0").has_value());
  BOMWERK_TEST_CHECK(!compare_release_versions("3e5a1c0", "3.5.0").has_value());
  BOMWERK_TEST_CHECK(!compare_release_versions("", "3.5.0").has_value());
  BOMWERK_TEST_CHECK(!compare_release_versions("main", "3.5.0").has_value());

  // A component that is not a known crypto library gets no verdict at all.
  BOMWERK_TEST_CHECK(!assess_pqc("zlib", "1.3.1", "pkg:conan/zlib@1.3.1").has_value());
  BOMWERK_TEST_CHECK(!assess_pqc("pyopenssl", "24.0.0", "pkg:pypi/pyopenssl@24.0.0").has_value());

  // OpenSSL: ML-KEM and ML-DSA both arrive in 3.5.0.
  BOMWERK_TEST_CHECK(status_of("openssl", "3.5.0") == PqcCapable::Yes);
  BOMWERK_TEST_CHECK(status_of("OpenSSL", "4.0.3") == PqcCapable::Yes);
  BOMWERK_TEST_CHECK(status_of("openssl", "3.4.9") == PqcCapable::No);
  BOMWERK_TEST_CHECK(status_of("openssl", "3.0.13") == PqcCapable::No);
  BOMWERK_TEST_CHECK(status_of("openssl", "OpenSSL 1.1.1w  11 Sep 2023") == PqcCapable::No);
  BOMWERK_TEST_CHECK(reason_mentions("openssl", "3.0.13", "3.5.0"));
  // Matched by purl when the name is something else (a Conan reference).
  BOMWERK_TEST_CHECK(status_of("whatever", "3.5.1", "pkg:conan/openssl@3.5.1") == PqcCapable::Yes);

  // A submodule pinned to a commit has no release to compare: unknown, and it says why.
  BOMWERK_TEST_CHECK(status_of("openssl", std::string(40, 'b')) == PqcCapable::Unknown);
  BOMWERK_TEST_CHECK(reason_mentions("openssl", std::string(40, 'b'), "not a release"));
  BOMWERK_TEST_CHECK(status_of("openssl", "") == PqcCapable::Unknown);

  // wolfSSL: final ML-KEM and ML-DSA are confirmed from 5.9.1; before 5.7.4
  // only the pre-standard Kyber and Dilithium existed; in between is not settled.
  BOMWERK_TEST_CHECK(status_of("wolfssl", "5.9.1") == PqcCapable::Yes);
  BOMWERK_TEST_CHECK(status_of("wolfSSL", "v5.9.4-stable") == PqcCapable::Yes);
  BOMWERK_TEST_CHECK(status_of("wolfssl", "5.8.0") == PqcCapable::Unknown);
  BOMWERK_TEST_CHECK(status_of("wolfssl", "5.7.4") == PqcCapable::Unknown);
  BOMWERK_TEST_CHECK(status_of("wolfssl", "5.7.2") == PqcCapable::No);

  // Mbed TLS and TF-PSA-Crypto: no release supports either yet, up to the
  // last release checked; a newer release is unknown, not assumed.
  BOMWERK_TEST_CHECK(status_of("mbedtls", "3.6.2") == PqcCapable::No);
  BOMWERK_TEST_CHECK(status_of("mbedtls", "4.3.0") == PqcCapable::No);
  BOMWERK_TEST_CHECK(status_of("mbedtls", "4.4.0") == PqcCapable::Unknown);
  BOMWERK_TEST_CHECK(status_of("tf-psa-crypto", "1.3.0") == PqcCapable::No);
  BOMWERK_TEST_CHECK(status_of("tf-psa-crypto", "1.4.0") == PqcCapable::Unknown);

  // liboqs: ML-KEM final in 0.11.0, ML-DSA final in 0.12.0.
  BOMWERK_TEST_CHECK(status_of("liboqs", "0.12.0") == PqcCapable::Yes);
  BOMWERK_TEST_CHECK(status_of("liboqs", "0.11.0") == PqcCapable::No);
  BOMWERK_TEST_CHECK(reason_mentions("liboqs", "0.11.0", "ML-DSA"));
  BOMWERK_TEST_CHECK(status_of("liboqs", "0.10.1") == PqcCapable::No);

  // Go standard library: crypto/mlkem in 1.24, crypto/mldsa in 1.27.
  BOMWERK_TEST_CHECK(status_of("stdlib", "go1.27.0", "pkg:golang/stdlib@go1.27.0") ==
                     PqcCapable::Yes);
  BOMWERK_TEST_CHECK(status_of("stdlib", "1.26.3", "pkg:golang/stdlib@1.26.3") == PqcCapable::No);
  BOMWERK_TEST_CHECK(status_of("stdlib", "1.23.0", "pkg:golang/stdlib@1.23.0") == PqcCapable::No);

  // Rows whose upstream sources did not settle the answer stay unknown at any version.
  BOMWERK_TEST_CHECK(status_of("boringssl", "0.20261105.0") == PqcCapable::Unknown);
  BOMWERK_TEST_CHECK(
      status_of("bcprov-jdk18on", "1.80", "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.80") ==
      PqcCapable::Unknown);

  // Every reason that is not a plain yes says something.
  BOMWERK_TEST_CHECK(!assess_pqc("openssl", "3.0.13", "")->reason.empty());
  BOMWERK_TEST_CHECK(!assess_pqc("boringssl", "0.20261105.0", "")->reason.empty());

  // Every table row cites the upstream page it was checked against, and the date.
  for (const auto& library : kPqcLibraries)
  {
    BOMWERK_TEST_CHECK(!library.display_name.empty());
    BOMWERK_TEST_CHECK(library.ml_kem.source_url.rfind("https://", 0) == 0);
    BOMWERK_TEST_CHECK(library.ml_dsa.source_url.rfind("https://", 0) == 0);
    BOMWERK_TEST_CHECK(library.checked_on.size() == 10);
    // and every version it records is itself a release number the verdict can compare against.
    for (const auto* support : {&library.ml_kem, &library.ml_dsa})
    {
      if (support->knowledge != bomwerk::core::SupportKnowledge::Unsettled)
      {
        BOMWERK_TEST_CHECK(compare_release_versions(support->version, support->version) == 0);
      }
      if (!support->unsettled_from.empty())
      {
        BOMWERK_TEST_CHECK(compare_release_versions(support->unsettled_from, support->version) < 0);
      }
    }
  }

  // The CycloneDX property values.
  BOMWERK_TEST_CHECK(std::string(to_string(PqcCapable::Yes)) == "yes");
  BOMWERK_TEST_CHECK(std::string(to_string(PqcCapable::No)) == "no");
  BOMWERK_TEST_CHECK(std::string(to_string(PqcCapable::Unknown)) == "unknown");

  std::puts("pqc: ok");
  return 0;
}
