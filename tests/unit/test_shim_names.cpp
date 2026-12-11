// ctest unit test for the shim-name contract (observe/shim_names).
//
// The parent process sets BOMWERK_REAL_* and the shim reads it. Nothing checks
// at compile time that the two agree, so this test is what keeps them honest:
// a silent disagreement would leave every shim unable to find its real tool.
#include <cstdio>
#include <initializer_list>
#include <set>
#include <string>
#include <string_view>

#include "observe/shim_names.hpp"
#include "support/check.hpp"

using bomwerk::observe::classify_tool_name;
using bomwerk::observe::is_shimmed_tool_name;
using bomwerk::observe::kShimmedToolNames;
using bomwerk::observe::shim_env_var_name;
using bomwerk::observe::ToolFamily;

int main()
{
  // Given a plain tool name, when mapped, then it is upper-cased behind the
  // shared prefix.
  {
    BOMWERK_TEST_CHECK(shim_env_var_name("cc") == "BOMWERK_REAL_CC");
    BOMWERK_TEST_CHECK(shim_env_var_name("gcc") == "BOMWERK_REAL_GCC");
    BOMWERK_TEST_CHECK(shim_env_var_name("clang") == "BOMWERK_REAL_CLANG");
    BOMWERK_TEST_CHECK(shim_env_var_name("ld") == "BOMWERK_REAL_LD");
    BOMWERK_TEST_CHECK(shim_env_var_name("ar") == "BOMWERK_REAL_AR");
  }

  // Given a C++ driver name, when mapped, then each '+' becomes 'P': '+' is
  // not legal in an environment variable name.
  {
    BOMWERK_TEST_CHECK(shim_env_var_name("c++") == "BOMWERK_REAL_CPP");
    BOMWERK_TEST_CHECK(shim_env_var_name("g++") == "BOMWERK_REAL_GPP");
    BOMWERK_TEST_CHECK(shim_env_var_name("clang++") == "BOMWERK_REAL_CLANGPP");
  }

  // Given every shimmed tool, when all names are mapped, then no two collide.
  // A collision would silently point one tool's shim at another tool's binary
  //: a C file handed to the linker, or worse, quietly compiled by the wrong
  // driver.
  {
    std::set<std::string> variable_names;
    for (const std::string_view tool_name : kShimmedToolNames)
    {
      const std::string variable_name = shim_env_var_name(tool_name);
      BOMWERK_TEST_CHECK(!variable_name.empty());
      const bool inserted = variable_names.insert(variable_name).second;
      BOMWERK_TEST_CHECK(inserted);
    }
    BOMWERK_TEST_CHECK(variable_names.size() == kShimmedToolNames.size());
  }

  // Given a name carrying characters illegal in a variable name, when mapped,
  // then they become underscores and the result stays a legal name.
  {
    BOMWERK_TEST_CHECK(shim_env_var_name("x86_64-linux-gnu-gcc") ==
                       "BOMWERK_REAL_X86_64_LINUX_GNU_GCC");
    BOMWERK_TEST_CHECK(shim_env_var_name("a.b") == "BOMWERK_REAL_A_B");
  }

  // Given an empty name (argv[0] absent), when mapped, then the result is
  // empty: the shim must not look up a bare "BOMWERK_REAL_" and exec whatever
  // it finds.
  {
    BOMWERK_TEST_CHECK(shim_env_var_name("").empty());
  }

  // Given a tool name, when membership is tested, then only the shimmed set
  // matches.
  {
    BOMWERK_TEST_CHECK(is_shimmed_tool_name("cc"));
    BOMWERK_TEST_CHECK(is_shimmed_tool_name("clang++"));
    BOMWERK_TEST_CHECK(is_shimmed_tool_name("ar"));
    BOMWERK_TEST_CHECK(!is_shimmed_tool_name("python3"));
    BOMWERK_TEST_CHECK(!is_shimmed_tool_name("CC"));
    BOMWERK_TEST_CHECK(!is_shimmed_tool_name(""));
  }

  // Given the fixed names, when classified, then each has its family: the
  // classifier must agree with what observe always shimmed.
  {
    BOMWERK_TEST_CHECK(classify_tool_name("cc") == ToolFamily::CompilerDriver);
    BOMWERK_TEST_CHECK(classify_tool_name("c++") == ToolFamily::CompilerDriver);
    BOMWERK_TEST_CHECK(classify_tool_name("gcc") == ToolFamily::CompilerDriver);
    BOMWERK_TEST_CHECK(classify_tool_name("g++") == ToolFamily::CompilerDriver);
    BOMWERK_TEST_CHECK(classify_tool_name("clang") == ToolFamily::CompilerDriver);
    BOMWERK_TEST_CHECK(classify_tool_name("clang++") == ToolFamily::CompilerDriver);
    BOMWERK_TEST_CHECK(classify_tool_name("ld") == ToolFamily::Linker);
    BOMWERK_TEST_CHECK(classify_tool_name("ar") == ToolFamily::Archiver);
    for (const std::string_view tool_name : kShimmedToolNames)
    {
      BOMWERK_TEST_CHECK(classify_tool_name(tool_name) != ToolFamily::None);
    }
  }

  // Given cross and versioned toolchain names, when classified, then the
  // target prefix and the version suffix are read through.
  {
    BOMWERK_TEST_CHECK(classify_tool_name("arm-none-eabi-gcc") == ToolFamily::CompilerDriver);
    BOMWERK_TEST_CHECK(classify_tool_name("riscv64-unknown-elf-g++") == ToolFamily::CompilerDriver);
    BOMWERK_TEST_CHECK(classify_tool_name("x86_64-linux-gnu-gcc-12") == ToolFamily::CompilerDriver);
    BOMWERK_TEST_CHECK(classify_tool_name("arm-none-eabi-gcc-12.2.1") ==
                       ToolFamily::CompilerDriver);
    BOMWERK_TEST_CHECK(classify_tool_name("gcc-12") == ToolFamily::CompilerDriver);
    BOMWERK_TEST_CHECK(classify_tool_name("clang-17") == ToolFamily::CompilerDriver);
    BOMWERK_TEST_CHECK(classify_tool_name("clang++-17") == ToolFamily::CompilerDriver);
    BOMWERK_TEST_CHECK(classify_tool_name("aarch64-linux-gnu-clang") == ToolFamily::CompilerDriver);
    BOMWERK_TEST_CHECK(classify_tool_name("arm-none-eabi-ld") == ToolFamily::Linker);
    BOMWERK_TEST_CHECK(classify_tool_name("arm-none-eabi-ld.bfd") == ToolFamily::Linker);
    BOMWERK_TEST_CHECK(classify_tool_name("ld.lld") == ToolFamily::Linker);
    BOMWERK_TEST_CHECK(classify_tool_name("ld.gold") == ToolFamily::Linker);
    BOMWERK_TEST_CHECK(classify_tool_name("arm-none-eabi-ar") == ToolFamily::Archiver);
    BOMWERK_TEST_CHECK(classify_tool_name("gcc-ar") == ToolFamily::Archiver);
    BOMWERK_TEST_CHECK(classify_tool_name("gcc-ar-12") == ToolFamily::Archiver);
    BOMWERK_TEST_CHECK(classify_tool_name("llvm-ar") == ToolFamily::Archiver);
  }

  // Given tool names that merely look like toolchain names, when classified,
  // then they are not: shimming them would record noise, and reading their
  // arguments as compiles would invent evidence.
  {
    BOMWERK_TEST_CHECK(classify_tool_name("gcc-nm") == ToolFamily::None);
    BOMWERK_TEST_CHECK(classify_tool_name("arm-none-eabi-objcopy") == ToolFamily::None);
    BOMWERK_TEST_CHECK(classify_tool_name("clang-format-17") == ToolFamily::None);
    BOMWERK_TEST_CHECK(classify_tool_name("clang-tidy") == ToolFamily::None);
    BOMWERK_TEST_CHECK(classify_tool_name("c++filt") == ToolFamily::None);
    BOMWERK_TEST_CHECK(classify_tool_name("ccache") == ToolFamily::None);
    BOMWERK_TEST_CHECK(classify_tool_name("cc1") == ToolFamily::None);
    BOMWERK_TEST_CHECK(classify_tool_name("ldd") == ToolFamily::None);
    BOMWERK_TEST_CHECK(classify_tool_name("CC") == ToolFamily::None);
    BOMWERK_TEST_CHECK(classify_tool_name("-12") == ToolFamily::None);
    BOMWERK_TEST_CHECK(classify_tool_name("arm-none-eabi-") == ToolFamily::None);
    BOMWERK_TEST_CHECK(classify_tool_name("") == ToolFamily::None);
  }

  // Given the cross names observe now shims, when mapped to variables, then
  // they stay distinct from each other and from the fixed names.
  {
    std::set<std::string> variable_names;
    for (const std::string_view tool_name : kShimmedToolNames)
    {
      variable_names.insert(shim_env_var_name(tool_name));
    }
    for (const std::string_view tool_name :
         {"arm-none-eabi-gcc", "arm-none-eabi-g++", "arm-none-eabi-ld", "arm-none-eabi-ar",
          "ld.lld", "gcc-12", "g++-12"})
    {
      BOMWERK_TEST_CHECK(variable_names.insert(shim_env_var_name(tool_name)).second);
    }
  }

  std::puts("test_shim_names: OK");
  return 0;
}
