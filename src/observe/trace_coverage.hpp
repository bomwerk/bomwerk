#pragma once
#include <string>

#include "observe/compile_map.hpp"
#include "observe/link_map.hpp"

namespace bomwerk::observe
{

/// Whether a trace covers enough of the build to call a component unused.
struct TraceCoverage
{
  bool covers_build = false;  ///< true when the trace saw the build produce something
  std::string gap_reason;     ///< why it does not, for the operator; empty when it does
};

/// Decide whether `compile_map` and `link_map` show the build producing a
/// product: at least one link-mode invocation, or at least one archive step.
///
/// "Unused" is a claim about what reached the product, so a trace that never
/// saw the product being made cannot back it. The case that motivated this is
/// a mixed build: one host tool compiled by a wrapped `clang -c`, the firmware
/// compiled and linked by a toolchain observe did not wrap. Such a trace is not
/// empty, so without this check every component the firmware used looked
/// unused and was dropped with exit 0.
///
/// The check is deliberately coarse. A recorded link proves that SOME product
/// was made, not that the one the SBOM describes was; a compiler called by
/// absolute path from outside PATH, beside a wrapped host link, still passes.
/// It catches the silent case that needs no further evidence, and a trace
/// that fails it costs the operator a kept component, never a dropped one.
///
/// The one place this is decided: trim and `scan --trace` both ask here.
[[nodiscard]] TraceCoverage assess_trace_coverage(const CompileMap& compile_map,
                                                  const LinkMap& link_map);

}  // namespace bomwerk::observe
