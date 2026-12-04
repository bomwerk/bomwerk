#include "core/file_index.hpp"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <system_error>
#include <type_traits>
#include <utility>

#include "core/exclusions.hpp"
#include "core/manifest_names.hpp"
#include "core/warning_code.hpp"

namespace fs = std::filesystem;

namespace bomwerk::core
{
namespace
{

/// True when `directory_path`: about to be pruned as a collision-prone
/// build-output directory: directly holds, or holds one level below it, a
/// file whose name is a recognized manifest (`default_manifest_names()`).
/// Bounded to two levels (vscode's real shape, `build/win32/Cargo.lock`, is
/// exactly this deep) so the cost is at most one extra `directory_iterator`
/// pass per child directory of the about-to-be-excluded tree, never
/// proportional to the whole pruned subtree's size. A best-effort heuristic,
/// not exhaustive: exact filename match only, no manifest-family variants
/// (see `matches_manifest_name`), and nothing past two levels. Filesystem
/// errors degrade to "nothing found" (rule 1): a permission error here must
/// never turn into a scan failure over a directory that is being skipped
/// either way.
bool excluded_directory_may_hide_a_manifest(const fs::path& directory_path)
{
  const std::set<std::string>& manifest_names = default_manifest_names();
  std::error_code walk_error;
  for (auto entry = fs::directory_iterator(
           directory_path, fs::directory_options::skip_permission_denied, walk_error);
       !walk_error && entry != fs::directory_iterator(); entry.increment(walk_error))
  {
    if (walk_error)
    {
      break;
    }
    std::error_code type_error;
    if (entry->is_regular_file(type_error) && !type_error &&
        manifest_names.count(entry->path().filename().string()) > 0)
    {
      return true;
    }
    if (!entry->is_directory(type_error) || type_error)
    {
      continue;
    }
    std::error_code nested_walk_error;
    for (auto nested_entry = fs::directory_iterator(
             entry->path(), fs::directory_options::skip_permission_denied, nested_walk_error);
         !nested_walk_error && nested_entry != fs::directory_iterator();
         nested_entry.increment(nested_walk_error))
    {
      if (nested_walk_error)
      {
        break;
      }
      std::error_code nested_type_error;
      if (nested_entry->is_regular_file(nested_type_error) && !nested_type_error &&
          manifest_names.count(nested_entry->path().filename().string()) > 0)
      {
        return true;
      }
    }
  }
  return false;
}

/// True when `candidate` equals `prefix` or lies inside it, compared
/// component-wise (a textual prefix would wrongly match "src2" under "src").
/// Both paths are root-relative and lexically normal.
bool path_is_within(const fs::path& candidate, const fs::path& prefix)
{
  auto candidate_iterator = candidate.begin();
  for (auto prefix_iterator = prefix.begin(); prefix_iterator != prefix.end();
       ++prefix_iterator, ++candidate_iterator)
  {
    if (candidate_iterator == candidate.end() || *candidate_iterator != *prefix_iterator)
    {
      return false;
    }
  }
  return true;
}

/// True when the walk must enter `relative_dir`: either the directory leads
/// down to an included subtree (it is an ancestor of one) or it lies inside
/// one. Only called when `included_subtrees` is non-empty.
bool directory_reaches_include(const fs::path& relative_dir,
                               const std::set<fs::path>& included_subtrees)
{
  for (const fs::path& included_subtree : included_subtrees)
  {
    if (path_is_within(included_subtree, relative_dir) ||
        path_is_within(relative_dir, included_subtree))
    {
      return true;
    }
  }
  return false;
}

/// True when a file at `relative_path` belongs to the index under the include
/// restriction. Only called when `included_subtrees` is non-empty: an
/// ancestor directory of an include is traversed to reach it, but its own
/// files are outside every included subtree and stay out.
bool file_is_included(const fs::path& relative_path, const std::set<fs::path>& included_subtrees)
{
  for (const fs::path& included_subtree : included_subtrees)
  {
    if (path_is_within(relative_path, included_subtree))
    {
      return true;
    }
  }
  return false;
}

/// One pass over a tree that holds a single directory open at a time and keeps
/// the rest as paths still to visit. A walk that keeps one handle per level
/// runs out of descriptors on a deep tree, and a directory that cannot be read
/// then costs only its own subtree, which a warning names.
/// True when asking what an entry is failed only because there is nothing behind
/// it: a link to a missing path, through a file, or round to itself.
bool leads_nowhere(const std::error_code& type_error)
{
  return type_error == std::errc::no_such_file_or_directory ||
         type_error == std::errc::not_a_directory ||
         type_error == std::errc::too_many_symbolic_link_levels;
}

class DirectoryWalk
{
 public:
  DirectoryWalk(const fs::path& root, const std::set<std::string>& excluded_dir_names,
                const std::set<fs::path>& excluded_subtrees,
                const std::set<fs::path>& included_subtrees, Result<FileIndex>& result)
      : root_(root),
        excluded_dir_names_(excluded_dir_names),
        excluded_subtrees_(excluded_subtrees),
        included_subtrees_(included_subtrees),
        result_(result)
  {
  }

  void run()
  {
    pending_directories_.push_back(root_);
    while (!pending_directories_.empty())
    {
      const fs::path directory = std::move(pending_directories_.back());
      pending_directories_.pop_back();
      read_directory(directory);
    }
  }

 private:
  void read_directory(const fs::path& directory)
  {
    std::error_code read_error;
    // The error is checked after the loop, not inside it: a failed `increment`
    // leaves the iterator equal to end, so the body never sees it.
    for (auto entry = fs::directory_iterator(directory, read_error);
         !read_error && entry != fs::directory_iterator(); entry.increment(read_error))
    {
      visit(*entry);
    }
    if (read_error)
    {
      result_.warn(WarningCode::kDirectoryWalkError,
                   "directory walk: could not read '" +
                       directory.lexically_relative(root_).generic_string() +
                       "', so files under it may be missing: " + read_error.message());
    }
  }

  void visit(const fs::directory_entry& entry)
  {
    std::error_code type_error;
    if (entry.is_directory(type_error))
    {
      visit_directory(entry);
    }
    else if (entry.is_regular_file(type_error))
    {
      visit_file(entry.path());
    }
    else if (type_error && !leads_nowhere(type_error))
    {
      warn_unless_out_of_scope(entry.path(), type_error);
    }
  }

  /// An entry the walk cannot look behind, such as a link into a directory it
  /// may not read, may stand for a manifest. It is named, unless its name or
  /// place would keep it out of the walk whatever it turned out to be.
  void warn_unless_out_of_scope(const fs::path& entry_path, const std::error_code& type_error)
  {
    const fs::path relative_path = entry_path.lexically_relative(root_);
    if (excluded_dir_names_.count(entry_path.filename().string()) == 0 &&
        path_in_scan_scope(relative_path, excluded_subtrees_, included_subtrees_))
    {
      result_.warn(WarningCode::kDirectoryWalkError,
                   "directory walk: could not examine '" + relative_path.generic_string() +
                       "', so the file behind it may be missing: " + type_error.message());
    }
  }

  /// Queue a subdirectory, unless its name or place keeps it out of the walk.
  /// A link to a directory is never followed.
  void visit_directory(const fs::directory_entry& entry)
  {
    const std::string entry_name = entry.path().filename().string();
    if (excluded_dir_names_.count(entry_name) > 0)
    {
      warn_if_hiding_a_manifest(entry.path(), entry_name);
      return;  // build, VCS and cache trees
    }
    std::error_code link_error;
    if (!entry.is_symlink(link_error) && is_walkable(entry.path()))
    {
      pending_directories_.push_back(entry.path());
    }
  }

  void warn_if_hiding_a_manifest(const fs::path& directory, const std::string& directory_name)
  {
    if (collision_prone_excluded_dir_names().contains(directory_name) &&
        excluded_directory_may_hide_a_manifest(directory))
    {
      result_.warn(WarningCode::kBuildOutputDirectoryHoldsManifest,
                   "directory walk: skipped '" +
                       directory.lexically_relative(root_).generic_string() +
                       "' as a build-output directory, but it holds a recognized manifest file "
                       "within two levels: if this is real source rather than build output, "
                       "rerun with -A/--all or configure [scan] include for this path");
    }
  }

  [[nodiscard]] bool is_walkable(const fs::path& directory) const
  {
    if (excluded_subtrees_.empty() && included_subtrees_.empty())
    {
      return true;
    }
    // Every walked path was built by appending to root, so the relative form is
    // recoverable textually. Never fs::relative here: it re-resolves both paths
    // against the filesystem (one stat per path component) on every call, which
    // dominates the whole scan on a large tree.
    const fs::path relative_dir = directory.lexically_relative(root_).lexically_normal();
    // A vendored submodule or a configured [scan] exclude is already reported
    // elsewhere or deliberately out of scope. Checked before the include filter
    // so exclusion always beats inclusion.
    if (excluded_subtrees_.contains(relative_dir))
    {
      return false;
    }
    return included_subtrees_.empty() ||
           directory_reaches_include(relative_dir, included_subtrees_);
  }

  void visit_file(const fs::path& file_path)
  {
    // Same textual recovery as in `is_walkable`. The appended component chain
    // contains no '.'/'..', so the result is already lexically normal.
    fs::path relative_path = file_path.lexically_relative(root_);
    if (included_subtrees_.empty() || file_is_included(relative_path, included_subtrees_))
    {
      result_.value.files.push_back(std::move(relative_path));
    }
  }

  const fs::path& root_;
  const std::set<std::string>& excluded_dir_names_;
  const std::set<fs::path>& excluded_subtrees_;
  const std::set<fs::path>& included_subtrees_;
  Result<FileIndex>& result_;
  std::vector<fs::path> pending_directories_;
};

}  // namespace

std::string_view file_name_of(const fs::path& relative_path) noexcept
{
  // POSIX hosts only (Linux and macOS; Windows is a Phase-2 target): there the
  // native string is `char` and `/` is the only separator, so the last segment
  // is a plain substring of storage the path already owns.
  static_assert(std::is_same_v<fs::path::value_type, char>,
                "file_name_of assumes a POSIX path representation");
  const std::string_view native_path(relative_path.native());
  const std::size_t last_separator = native_path.rfind('/');
  if (last_separator == std::string_view::npos)
  {
    return native_path;
  }
  return native_path.substr(last_separator + 1);
}

Result<FileIndex> build_file_index(const fs::path& root,
                                   const std::set<std::string>& excluded_dir_names,
                                   const std::set<fs::path>& excluded_subtrees,
                                   const std::set<fs::path>& included_subtrees)
{
  Result<FileIndex> result;

  std::error_code directory_error;
  if (!fs::is_directory(root, directory_error) || directory_error)
  {
    spdlog::debug("file index: '{}' is not a scannable directory", root.string());
    return result;  // nothing to index; not an error
  }

  DirectoryWalk(root, excluded_dir_names, excluded_subtrees, included_subtrees, result).run();

  // Deterministic order (Hard Rule 3): directory iteration order is
  // unspecified, so sort what the walk found and what it complained about.
  std::sort(result.value.files.begin(), result.value.files.end());
  std::sort(result.warnings.begin(), result.warnings.end(),
            [](const Warning& left, const Warning& right) { return left.message < right.message; });
  return result;
}

fs::path normalized_subtree_path(const fs::path& raw_path)
{
  fs::path normalized = raw_path.lexically_normal();
  // Strip trailing separators. Termination compares against the PREVIOUS
  // value rather than testing emptiness alone, because `parent_path()` is a
  // fixed point at the filesystem root: "/" has an empty filename AND is its
  // own parent, so the obvious loop never ends. That input is reachable: a
  // scanned repo's own bomwerk.toml can say `include = ["/"]`, and an SBOM
  // handed to `bomwerk trim` can carry `"location": "/"`: and both reach
  // here BEFORE the guards that would reject an absolute path. A hang on
  // hostile input is worse than a crash (rule 1), and pre-screening is not
  // the caller's job.
  while (!normalized.empty() && normalized.filename().empty())
  {
    fs::path parent = normalized.parent_path();
    if (parent == normalized)
    {
      break;
    }
    normalized = std::move(parent);
  }
  return normalized;
}

bool path_in_scan_scope(const fs::path& relative_path, const std::set<fs::path>& excluded_subtrees,
                        const std::set<fs::path>& included_subtrees)
{
  for (const fs::path& excluded_subtree : excluded_subtrees)
  {
    if (path_is_within(relative_path, excluded_subtree))
    {
      return false;
    }
  }
  if (included_subtrees.empty())
  {
    return true;
  }
  return file_is_included(relative_path, included_subtrees);
}

}  // namespace bomwerk::core
