#include "observe/trace_coverage.hpp"

namespace bomwerk::observe
{

TraceCoverage assess_trace_coverage(const CompileMap& compile_map, const LinkMap& link_map)
{
  TraceCoverage coverage;
  if (link_map.link_invocations > 0 || link_map.archive_invocations > 0)
  {
    coverage.covers_build = true;
    return coverage;
  }

  coverage.gap_reason =
      "the trace records " + std::to_string(compile_map.compile_invocations) +
      " compile invocation(s) but no link or archive step, so it cannot show which components "
      "reached the product; every component was kept. Observe the whole build, including the "
      "final link. A compiler or linker bomwerk does not wrap (one called by absolute path, or "
      "a cross toolchain) leaves no record at all";
  return coverage;
}

}  // namespace bomwerk::observe
