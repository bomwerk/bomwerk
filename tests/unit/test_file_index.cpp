// ctest unit test for the shared directory-walk primitive (core/file_index).
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <set>
#include <string>
#include <vector>

#include "core/file_index.hpp"
#include "core/warning_code.hpp"
#include "support/check.hpp"
#include "support/temp_tree.hpp"

namespace fs = std::filesystem;

using bomwerk::core::build_file_index;
using bomwerk::core::file_name_of;
using bomwerk::core::FileIndex;
using bomwerk::core::normalized_subtree_path;
using bomwerk::core::path_in_scan_scope;
using bomwerk::core::WarningCode;
using bomwerk::test::TempTree;

namespace
{

/// Lowers this process's open-file limit for one scope.
class OpenFileLimit
{
 public:
  explicit OpenFileLimit(rlim_t soft_limit)
  {
    BOMWERK_TEST_CHECK(::getrlimit(RLIMIT_NOFILE, &previous_) == 0);
    rlimit lowered = previous_;
    lowered.rlim_cur = soft_limit;
    BOMWERK_TEST_CHECK(::setrlimit(RLIMIT_NOFILE, &lowered) == 0);
  }

  ~OpenFileLimit() { BOMWERK_TEST_CHECK(::setrlimit(RLIMIT_NOFILE, &previous_) == 0); }

  OpenFileLimit(const OpenFileLimit&) = delete;
  OpenFileLimit& operator=(const OpenFileLimit&) = delete;

 private:
  rlimit previous_{};
};

}  // namespace

int main()
{
  // Given a tree nested far deeper than the process may hold files open, when
  // indexed, then every file is still found and nothing needs warning about.
  {
    constexpr int kDepth = 200;
    constexpr int kSiblings = 40;
    constexpr rlim_t kFewOpenFiles = 64;

    TempTree tree;
    fs::path nested;
    for (int level = 0; level < kDepth; ++level)
    {
      nested /= "a";
    }
    std::vector<fs::path> expected{nested / "bottom.txt"};
    for (int sibling = 0; sibling < kSiblings; ++sibling)
    {
      expected.push_back(fs::path("s" + std::to_string(sibling)) / "file.txt");
    }
    for (const fs::path& relative_path : expected)
    {
      tree.write(relative_path, "1");
    }
    std::sort(expected.begin(), expected.end());

    const OpenFileLimit limit(kFewOpenFiles);
    const auto result = build_file_index(tree.root(), {}, {});
    BOMWERK_TEST_CHECK(result.warnings.empty());
    BOMWERK_TEST_CHECK(result.value.files == expected);
  }

  // Given a process that cannot open one more directory, when indexed, then the
  // walk says it is incomplete instead of answering with an empty tree.
  {
    constexpr rlim_t kOnlyTheStandardStreams = 3;

    TempTree tree;
    tree.write("a.txt", "1");
    const OpenFileLimit limit(kOnlyTheStandardStreams);
    const auto result = build_file_index(tree.root(), {}, {});
    BOMWERK_TEST_CHECK(result.value.files.empty());
    BOMWERK_TEST_CHECK(result.warnings.size() == 1);
    BOMWERK_TEST_CHECK(result.warnings[0].code == WarningCode::kDirectoryWalkError);
  }

  // Given directories the user may not read among readable ones, when indexed,
  // then each is named in a warning, in path order, and the walk goes on.
  // Root reads everything, so there is nothing to observe for it.
  if (::geteuid() != 0)
  {
    TempTree tree;
    tree.write("a/first.txt", "1");
    tree.write("m_locked/hidden.txt", "2");
    tree.write("k_locked/hidden.txt", "3");
    tree.write("z/last.txt", "4");
    fs::permissions(tree.root() / "m_locked", fs::perms::none, fs::perm_options::replace);
    fs::permissions(tree.root() / "k_locked", fs::perms::none, fs::perm_options::replace);
    const auto result = build_file_index(tree.root(), {}, {});
    fs::permissions(tree.root() / "m_locked", fs::perms::owner_all, fs::perm_options::replace);
    fs::permissions(tree.root() / "k_locked", fs::perms::owner_all, fs::perm_options::replace);

    const std::vector<fs::path> expected{"a/first.txt", "z/last.txt"};
    BOMWERK_TEST_CHECK(result.value.files == expected);
    BOMWERK_TEST_CHECK(result.warnings.size() == 2);
    BOMWERK_TEST_CHECK(result.warnings[0].code == WarningCode::kDirectoryWalkError);
    BOMWERK_TEST_CHECK(result.warnings[1].code == WarningCode::kDirectoryWalkError);
    BOMWERK_TEST_CHECK(result.warnings[0].message.find("'k_locked'") != std::string::npos);
    BOMWERK_TEST_CHECK(result.warnings[1].message.find("'m_locked'") != std::string::npos);
  }

  // Given a link to a directory and a link to a file, when indexed, then the
  // linked directory is not walked a second time and the linked file is listed.
  {
    TempTree tree;
    tree.write("real/inner.txt", "1");
    fs::create_directory_symlink(tree.root() / "real", tree.root() / "link_dir");
    fs::create_symlink(tree.root() / "real" / "inner.txt", tree.root() / "link_file.txt");
    const auto result = build_file_index(tree.root(), {}, {});
    const std::vector<fs::path> expected{"link_file.txt", "real/inner.txt"};
    BOMWERK_TEST_CHECK(result.value.files == expected);
    BOMWERK_TEST_CHECK(result.warnings.empty());
  }

  // Given a link into a directory the user may not read, when indexed, then the
  // link is named, since the manifest behind it would otherwise vanish without a
  // word. A link that leads to nothing, to itself or through a file stays quiet,
  // and so does a named pipe, which is neither a file nor a failure.
  // Root reads everything, so there is nothing to observe for it.
  if (::geteuid() != 0)
  {
    TempTree outside;
    outside.write("locked/vcpkg.json", "{}");
    const fs::path target = outside.root() / "locked" / "vcpkg.json";
    TempTree tree;
    tree.write("keep.txt", "1");
    fs::create_symlink(target, tree.root() / "vcpkg.json");
    fs::create_symlink(tree.root() / "absent", tree.root() / "dangling");
    fs::create_symlink(tree.root() / "itself", tree.root() / "itself");
    fs::create_symlink(tree.root() / "keep.txt" / "below", tree.root() / "through_a_file");
    BOMWERK_TEST_CHECK(::mkfifo((tree.root() / "pipe").c_str(), 0600) == 0);
    TempTree scoped;
    scoped.write("app/keep.txt", "1");
    fs::create_symlink(target, scoped.root() / "app" / "inside.json");
    fs::create_symlink(target, scoped.root() / "elsewhere.json");
    fs::create_symlink(target, scoped.root() / "app" / "build");
    fs::create_symlink(target, scoped.root() / "app" / "vendored");

    fs::permissions(outside.root() / "locked", fs::perms::none, fs::perm_options::replace);
    const auto result = build_file_index(tree.root(), {}, {});
    // Scope that would keep the entry out of the walk keeps it out of the
    // warnings too: outside the includes, an excluded name, an excluded subtree.
    const auto scoped_result =
        build_file_index(scoped.root(), {"build"}, {fs::path("app/vendored")}, {fs::path("app")});
    fs::permissions(outside.root() / "locked", fs::perms::owner_all, fs::perm_options::replace);

    BOMWERK_TEST_CHECK(result.value.files == std::vector<fs::path>{"keep.txt"});
    BOMWERK_TEST_CHECK(result.warnings.size() == 1);
    BOMWERK_TEST_CHECK(result.warnings[0].code == WarningCode::kDirectoryWalkError);
    BOMWERK_TEST_CHECK(result.warnings[0].message.find("'vcpkg.json'") != std::string::npos);
    BOMWERK_TEST_CHECK(scoped_result.value.files == std::vector<fs::path>{"app/keep.txt"});
    BOMWERK_TEST_CHECK(scoped_result.warnings.size() == 1);
    BOMWERK_TEST_CHECK(scoped_result.warnings[0].message.find("'app/inside.json'") !=
                       std::string::npos);
  }

  // Given root-relative paths at several depths, when their file name is
  // taken, then it is exactly what filename().string() gives, without a copy.
  {
    for (const fs::path& relative_path :
         {fs::path("Cargo.lock"), fs::path("app/Cargo.lock"), fs::path("a/b/c/.gitmodules"),
          fs::path(".github/workflows/ci.yml"), fs::path("")})
    {
      BOMWERK_TEST_CHECK(file_name_of(relative_path) == relative_path.filename().string());
    }
  }

  // Given a small tree with no exclusions, when indexed, then every regular
  // file is present as a root-relative path, sorted.
  {
    TempTree tree;
    tree.write("a.txt", "1");
    tree.write("sub/b.txt", "2");
    tree.write("sub/deeper/c.txt", "3");
    const auto result = build_file_index(tree.root(), {}, {});
    BOMWERK_TEST_CHECK(result.complete);
    BOMWERK_TEST_CHECK(result.warnings.empty());
    const std::vector<fs::path> expected{"a.txt", "sub/b.txt", "sub/deeper/c.txt"};
    BOMWERK_TEST_CHECK(result.value.files == expected);
  }

  // Given a directory named in excluded_dir_names, when indexed, then none of
  // its contents (however deep) appear in the index. Neither file inside is a
  // recognized manifest name, so: a genuine build-output shape: this must
  // stay silent (most "build/" directories are exactly this, and the
  // new shallow-manifest peek must not turn every one of them noisy).
  {
    TempTree tree;
    tree.write("keep.txt", "1");
    tree.write("build/generated.txt", "2");
    tree.write("build/nested/also_generated.txt", "3");
    const auto result = build_file_index(tree.root(), {"build"}, {});
    const std::vector<fs::path> expected{"keep.txt"};
    BOMWERK_TEST_CHECK(result.value.files == expected);
    BOMWERK_TEST_CHECK(result.warnings.empty());
  }

  // Given a collision-prone excluded directory that holds a recognized
  // manifest two levels below it: vscode's real shape,
  // build/win32/Cargo.lock: when indexed, then the directory is still fully
  // pruned (nothing under it enters the index) but one warning names it, so
  // the loss is visible instead of silent.
  {
    TempTree tree;
    tree.write("keep.txt", "1");
    tree.write("build/win32/Cargo.lock", "2");
    const auto result = build_file_index(tree.root(), {"build"}, {});
    const std::vector<fs::path> expected{"keep.txt"};
    BOMWERK_TEST_CHECK(result.value.files == expected);
    BOMWERK_TEST_CHECK(result.warnings.size() == 1);
    BOMWERK_TEST_CHECK(result.warnings[0].message.find("build") != std::string::npos);
  }

  // Given the same shadowed-manifest shape but directly one level below
  // (rather than two), when indexed, then the peek still finds it. Uses
  // Cargo.lock, not package.json: default_manifest_names() lists the
  // *lockfile*, not the loose npm manifest, so package.json here would not
  // actually be a recognized name and must not be mistaken for one.
  {
    TempTree tree;
    tree.write("build/Cargo.lock", "1");
    const auto result = build_file_index(tree.root(), {"build"}, {});
    BOMWERK_TEST_CHECK(result.value.files.empty());
    BOMWERK_TEST_CHECK(result.warnings.size() == 1);
  }

  // Given the identical shadowed-manifest shape under a NON-collision-prone
  // excluded name (a dependency cache, never expected to hold first-party
  // source by convention), when indexed, then no warning fires: that
  // distinction is the whole point of collision_prone_excluded_dir_names().
  {
    TempTree tree;
    tree.write(".cache/win32/Cargo.lock", "2");
    const auto result = build_file_index(tree.root(), {".cache"}, {});
    BOMWERK_TEST_CHECK(result.value.files.empty());
    BOMWERK_TEST_CHECK(result.warnings.empty());
  }

  // Given a manifest three levels below a collision-prone excluded directory
  //: past the two-level bound: when indexed, then the peek does not reach
  // it and no warning fires. Documents the known, bounded limit rather than
  // asserting an accident.
  {
    TempTree tree;
    tree.write("build/a/b/Cargo.lock", "2");
    const auto result = build_file_index(tree.root(), {"build"}, {});
    BOMWERK_TEST_CHECK(result.value.files.empty());
    BOMWERK_TEST_CHECK(result.warnings.empty());
  }

  // Given a subtree rooted at a path in excluded_subtrees (a vendored
  // submodule), when indexed, then that subtree is skipped even though its
  // directory name is not otherwise excluded.
  {
    TempTree tree;
    tree.write("keep.txt", "1");
    tree.write("vendor/thirdparty/inside.txt", "2");
    const std::set<fs::path> excluded_subtrees{fs::path("vendor/thirdparty")};
    const auto result = build_file_index(tree.root(), {}, excluded_subtrees);
    const std::vector<fs::path> expected{"keep.txt"};
    BOMWERK_TEST_CHECK(result.value.files == expected);
  }

  // Given a root that is not a directory, when indexed, then the result is an
  // empty, complete index: never an error, never a crash.
  {
    TempTree tree;
    const auto result = build_file_index(tree.root() / "does_not_exist", {}, {});
    BOMWERK_TEST_CHECK(result.complete);
    BOMWERK_TEST_CHECK(result.value.files.empty());
  }

  // Given included subtrees (bomwerk.toml [scan] include), when indexed,
  // then only files inside them appear: a root-level file and a sibling tree
  // stay out, while a nested include is still reached through its ancestor.
  {
    TempTree tree;
    tree.write("root_level.txt", "1");
    tree.write("app/a.txt", "2");
    tree.write("app/deeper/b.txt", "3");
    tree.write("libs/core/c.txt", "4");
    tree.write("libs/other/d.txt", "5");
    tree.write("outside/e.txt", "6");
    const std::set<fs::path> included_subtrees{fs::path("app"), fs::path("libs/core")};
    const auto result = build_file_index(tree.root(), {}, {}, included_subtrees);
    const std::vector<fs::path> expected{"app/a.txt", "app/deeper/b.txt", "libs/core/c.txt"};
    BOMWERK_TEST_CHECK(result.value.files == expected);
  }

  // Given a component-wise near-miss ("src2" vs include "src"), when indexed,
  // then it stays out: inclusion matches path components, never a textual
  // prefix.
  {
    TempTree tree;
    tree.write("src/in.txt", "1");
    tree.write("src2/out.txt", "2");
    const std::set<fs::path> included_subtrees{fs::path("src")};
    const auto result = build_file_index(tree.root(), {}, {}, included_subtrees);
    const std::vector<fs::path> expected{"src/in.txt"};
    BOMWERK_TEST_CHECK(result.value.files == expected);
  }

  // Given a directory outside every included subtree, when indexed, then it is
  // not walked at all, so nothing under it can raise a warning.
  {
    TempTree tree;
    tree.write("app/keep.txt", "1");
    tree.write("elsewhere/build/vcpkg.json", "{}");
    const std::set<std::string> excluded_dir_names{"build"};
    const std::set<fs::path> included_subtrees{fs::path("app")};
    const auto result = build_file_index(tree.root(), excluded_dir_names, {}, included_subtrees);
    BOMWERK_TEST_CHECK(result.value.files == std::vector<fs::path>{"app/keep.txt"});
    BOMWERK_TEST_CHECK(result.warnings.empty());
  }

  // Given an excluded subtree nested inside an included one, when indexed,
  // then exclusion beats inclusion.
  {
    TempTree tree;
    tree.write("app/keep.txt", "1");
    tree.write("app/playground/drop.txt", "2");
    const std::set<fs::path> included_subtrees{fs::path("app")};
    const std::set<fs::path> excluded_subtrees{fs::path("app/playground")};
    const auto result = build_file_index(tree.root(), {}, excluded_subtrees, included_subtrees);
    const std::vector<fs::path> expected{"app/keep.txt"};
    BOMWERK_TEST_CHECK(result.value.files == expected);
  }

  // Given an empty include set, when indexed, then everything is present :
  // "no includes" means "no restriction", the earlier behavior.
  {
    TempTree tree;
    tree.write("a.txt", "1");
    tree.write("sub/b.txt", "2");
    const auto result = build_file_index(tree.root(), {}, {}, {});
    const std::vector<fs::path> expected{"a.txt", "sub/b.txt"};
    BOMWERK_TEST_CHECK(result.value.files == expected);
  }

  // Given a path outside every included subtree, when checked directly (not
  // via a directory walk: the shape a producer like submodules::parse needs,
  // since it discovers its components from .gitmodules rather than file_index
  // itself), then it is out of scan scope.
  {
    const std::set<fs::path> included_subtrees{fs::path("app")};
    BOMWERK_TEST_CHECK(!path_in_scan_scope(fs::path("vendor/lib"), {}, included_subtrees));
    BOMWERK_TEST_CHECK(path_in_scan_scope(fs::path("app/vendored"), {}, included_subtrees));
  }

  // Given an empty include set (no restriction) and a path inside an excluded
  // subtree, when checked, then exclusion still applies even with nothing
  // included yet: exclusion never depends on inclusion being configured.
  {
    const std::set<fs::path> excluded_subtrees{fs::path("vendor/lib")};
    BOMWERK_TEST_CHECK(!path_in_scan_scope(fs::path("vendor/lib"), excluded_subtrees, {}));
    BOMWERK_TEST_CHECK(path_in_scan_scope(fs::path("app"), excluded_subtrees, {}));
  }

  // Given no include or exclude restriction at all, when checked, then every
  // path is in scope: the earlier default.
  {
    BOMWERK_TEST_CHECK(path_in_scan_scope(fs::path("anything/at/all"), {}, {}));
  }

  // Given the spellings that must collapse to one subtree, when normalized,
  // then they do. Both sides of every subtree comparison in the codebase go
  // through here (bomwerk.toml's include/exclude lists, and the component
  // roots a build trace is matched against), so a disagreement here looks
  // like "that subtree was never configured" rather than like a bug.
  {
    BOMWERK_TEST_CHECK(normalized_subtree_path("third_party/zlib/") ==
                       fs::path("third_party/zlib"));
    BOMWERK_TEST_CHECK(normalized_subtree_path("third_party/./zlib") ==
                       fs::path("third_party/zlib"));
    BOMWERK_TEST_CHECK(normalized_subtree_path("third_party/zlib") == fs::path("third_party/zlib"));
    BOMWERK_TEST_CHECK(normalized_subtree_path("") == fs::path(""));
  }

  // Given a bare filesystem root, when normalized, then it comes back rather
  // than hanging. This is the input that used to spin forever: "/" has an
  // EMPTY filename and is its own parent, so a strip-trailing-separators loop
  // that only tests emptiness never terminates. It is reachable from
  // untrusted input in two places: a scanned repo's own bomwerk.toml
  // (`[scan] include = ["/"]`) and a component location in an SBOM handed to
  // `bomwerk trim`: and both reach here BEFORE the guard that rejects an
  // absolute path, so this function has to survive it on its own (rule 1: a
  // hang on hostile input is worse than a crash). If this test ever times out
  // instead of failing, that is the regression.
  {
    BOMWERK_TEST_CHECK(normalized_subtree_path("/") == fs::path("/"));
    BOMWERK_TEST_CHECK(!normalized_subtree_path("/").empty());
  }

  std::puts("test_file_index: OK");
  return 0;
}
