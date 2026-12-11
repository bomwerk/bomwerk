// ctest unit test for toolchain discovery (observe/shim_dir.hpp):
// which prefixed and versioned tools on PATH observe wraps.
//
// Real files in a temp tree, because the answer depends on what the
// filesystem says: whether an entry is executable, and which PATH directory
// holds it first. No tool is ever run.
#include <sys/stat.h>

#include <cstdio>
#include <filesystem>
#include <map>
#include <string>

#include "core/result.hpp"
#include "observe/shim_dir.hpp"
#include "support/check.hpp"
#include "support/temp_tree.hpp"

namespace fs = std::filesystem;

using bomwerk::core::Result;
using bomwerk::observe::discover_toolchain_tools;
using bomwerk::observe::find_executable_in_path;
using bomwerk::test::TempTree;

namespace
{

/// Write a file and set its mode, so a case can make it executable or not.
void write_tool(const TempTree& tree, const fs::path& relative_path, bool executable)
{
  tree.write(relative_path, "#!/bin/sh\nexit 0\n");
  ::chmod((tree.root() / relative_path).c_str(), executable ? 0755 : 0644);
}

}  // namespace

int main()
{
  // Given two PATH directories holding cross and versioned tools, tools that
  // only look like them, a non-executable compiler, a fixed name and a
  // shadowed duplicate, when discovered, then only executable toolchain tools
  // come back, each from the first directory that has it, sorted by name.
  {
    const TempTree tree;
    write_tool(tree, "first/arm-none-eabi-gcc", true);
    write_tool(tree, "first/arm-none-eabi-ar", true);
    write_tool(tree, "first/gcc-nm", true);
    write_tool(tree, "first/arm-none-eabi-objcopy", true);
    write_tool(tree, "first/riscv64-unknown-elf-gcc", false);
    write_tool(tree, "first/gcc", true);
    write_tool(tree, "second/arm-none-eabi-gcc", true);
    write_tool(tree, "second/ld.lld", true);
    write_tool(tree, "second/gcc-12", true);

    const std::string search_path =
        (tree.root() / "first").string() + ":" + (tree.root() / "second").string();
    const Result<std::map<std::string, fs::path>> found =
        discover_toolchain_tools(search_path, tree.root() / "shims");

    BOMWERK_TEST_CHECK(found.warnings.empty());
    BOMWERK_TEST_CHECK(found.value.size() == 4);
    BOMWERK_TEST_CHECK(found.value.count("arm-none-eabi-gcc") == 1);
    BOMWERK_TEST_CHECK(found.value.at("arm-none-eabi-gcc") ==
                       tree.root() / "first" / "arm-none-eabi-gcc");
    BOMWERK_TEST_CHECK(found.value.count("arm-none-eabi-ar") == 1);
    BOMWERK_TEST_CHECK(found.value.count("ld.lld") == 1);
    BOMWERK_TEST_CHECK(found.value.count("gcc-12") == 1);
    // Not toolchain tools, not executable, or already a fixed name.
    BOMWERK_TEST_CHECK(found.value.count("gcc-nm") == 0);
    BOMWERK_TEST_CHECK(found.value.count("arm-none-eabi-objcopy") == 0);
    BOMWERK_TEST_CHECK(found.value.count("riscv64-unknown-elf-gcc") == 0);
    BOMWERK_TEST_CHECK(found.value.count("gcc") == 0);
    BOMWERK_TEST_CHECK(found.value.begin()->first == "arm-none-eabi-ar");
  }

  // Given the shim directory on PATH, when discovered, then nothing in it is
  // returned: a shim taken for its own real tool would exec itself forever.
  {
    const TempTree tree;
    write_tool(tree, "shims/arm-none-eabi-gcc", true);
    write_tool(tree, "toolchain/arm-none-eabi-gcc", true);
    const std::string search_path =
        (tree.root() / "shims").string() + ":" + (tree.root() / "toolchain").string();

    const Result<std::map<std::string, fs::path>> found =
        discover_toolchain_tools(search_path, tree.root() / "shims");
    BOMWERK_TEST_CHECK(found.value.size() == 1);
    BOMWERK_TEST_CHECK(found.value.at("arm-none-eabi-gcc") ==
                       tree.root() / "toolchain" / "arm-none-eabi-gcc");
    BOMWERK_TEST_CHECK(
        find_executable_in_path("arm-none-eabi-gcc", search_path, tree.root() / "shims") ==
        tree.root() / "toolchain" / "arm-none-eabi-gcc");
  }

  // Given PATH entries that are empty or missing, when discovered, then they
  // are skipped without a warning: a stale PATH entry is normal.
  {
    const TempTree tree;
    write_tool(tree, "bin/arm-none-eabi-gcc", true);
    const std::string search_path =
        ":" + (tree.root() / "missing").string() + ":" + (tree.root() / "bin").string();

    const Result<std::map<std::string, fs::path>> found =
        discover_toolchain_tools(search_path, tree.root() / "shims");
    BOMWERK_TEST_CHECK(found.warnings.empty());
    BOMWERK_TEST_CHECK(found.value.size() == 1);
  }

  std::puts("test_shim_dir: OK");
  return 0;
}
