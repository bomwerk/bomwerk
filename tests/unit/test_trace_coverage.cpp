// ctest unit test for the coverage gate (observe/trace_coverage.hpp): whether
// a trace saw the build produce anything, and so may call a component unused.
//
// Driven through the real map_compiles_to_roots / map_links_to_roots rather
// than hand-filled maps: the gate reads their counters, so a change in how a
// record is classified (a compile-only line, an `ar` line) must show up here.
#include <cstdio>
#include <filesystem>
#include <set>
#include <string>
#include <vector>

#include "core/result.hpp"
#include "observe/compile_map.hpp"
#include "observe/link_map.hpp"
#include "observe/trace_coverage.hpp"
#include "observe/trace_read.hpp"
#include "support/check.hpp"

namespace fs = std::filesystem;

using bomwerk::core::Result;
using bomwerk::observe::assess_trace_coverage;
using bomwerk::observe::CompileMap;
using bomwerk::observe::LinkMap;
using bomwerk::observe::map_compiles_to_roots;
using bomwerk::observe::map_links_to_roots;
using bomwerk::observe::TraceCoverage;
using bomwerk::observe::TraceRecord;

namespace
{

/// Absolute and deliberately not a real directory, as in test_link_map.cpp:
/// nothing here needs a file on disk.
const std::string kRepositoryRootText = "/bomwerk-test-repo";
const fs::path kRepositoryRoot = kRepositoryRootText;
const std::string kBuildDirectoryText = kRepositoryRootText + "/build";

TraceRecord record_of(const std::vector<std::string>& arguments)
{
  TraceRecord record;
  record.tool = arguments.front();
  record.arguments = arguments;
  record.working_directory = kBuildDirectoryText;
  record.process_id = 1;
  return record;
}

TraceCoverage coverage_of(const std::vector<TraceRecord>& records)
{
  const std::set<fs::path> roots{"third_party/cjson"};
  const Result<CompileMap> compile_map = map_compiles_to_roots(records, kRepositoryRoot, roots);
  const Result<LinkMap> link_map = map_links_to_roots(records, kRepositoryRoot, roots);
  return assess_trace_coverage(compile_map.value, link_map.value);
}

}  // namespace

int main()
{
  // Given the trace a mixed build leaves behind (one wrapped host compile, the
  // firmware built by a cross compiler observe never saw), when coverage is
  // assessed, then it does not cover the build and the reason says so.
  {
    const TraceCoverage coverage =
        coverage_of({record_of({"clang", "-c", "../tools/gen.c", "-o", "gen.o"})});
    BOMWERK_TEST_CHECK(!coverage.covers_build);
    BOMWERK_TEST_CHECK(coverage.gap_reason.find("1 compile invocation(s)") != std::string::npos);
    BOMWERK_TEST_CHECK(coverage.gap_reason.find("no link or archive step") != std::string::npos);
  }

  // Given a trace with a compiler-driver link, when assessed, then it covers.
  {
    const TraceCoverage coverage =
        coverage_of({record_of({"cc", "-c", "../main.c", "-o", "main.o"}),
                     record_of({"cc", "-o", "app", "main.o"})});
    BOMWERK_TEST_CHECK(coverage.covers_build);
    BOMWERK_TEST_CHECK(coverage.gap_reason.empty());
  }

  // Given a trace whose only product is a bare `ld` link, when assessed, then
  // it covers.
  {
    const TraceCoverage coverage = coverage_of({record_of({"ld", "-o", "app", "main.o"})});
    BOMWERK_TEST_CHECK(coverage.covers_build);
  }

  // Given a static-library-only build (compiles, then `ar`), when assessed,
  // then it covers: the archive is the product.
  {
    const TraceCoverage coverage =
        coverage_of({record_of({"cc", "-c", "../third_party/cjson/cJSON.c", "-o", "cJSON.o"}),
                     record_of({"ar", "rcs", "libcjson.a", "cJSON.o"})});
    BOMWERK_TEST_CHECK(coverage.covers_build);
  }

  // Given a compile-only trace with several compiles, when assessed, then the
  // count in the reason is the real one.
  {
    const TraceCoverage coverage = coverage_of({record_of({"cc", "-c", "../a.c", "-o", "a.o"}),
                                                record_of({"cc", "-c", "../b.c", "-o", "b.o"}),
                                                record_of({"cc", "-S", "../c.c", "-o", "c.s"})});
    BOMWERK_TEST_CHECK(!coverage.covers_build);
    BOMWERK_TEST_CHECK(coverage.gap_reason.find("3 compile invocation(s)") != std::string::npos);
  }

  // Given an empty trace, when assessed, then it does not cover. (The CLI
  // stops earlier on an empty trace; the gate must still never say "covered".)
  {
    const TraceCoverage coverage = coverage_of({});
    BOMWERK_TEST_CHECK(!coverage.covers_build);
  }

  std::puts("test_trace_coverage: OK");
  return 0;
}
