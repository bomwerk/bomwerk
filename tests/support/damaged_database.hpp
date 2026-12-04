#pragma once

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <ios>
#include <vector>

#include "support/check.hpp"

namespace bomwerk::test
{

/// sqlite's default page size, which every store in the product keeps.
inline constexpr std::uintmax_t kSqlitePageBytes = 4096;

/// Call `probe(scratch)` once for every page of the database `healthy` after
/// the first (which holds the schema), each time on a fresh copy at `scratch`
/// with that one page overwritten. A read that meets such a page fails part
/// way through its rows, which is how a real disk fault shows up. The store
/// that wrote `healthy` must be closed.
template <typename Probe>
void for_each_damaged_copy(const std::filesystem::path& healthy,
                           const std::filesystem::path& scratch, Probe probe)
{
  const std::uintmax_t database_bytes = std::filesystem::file_size(healthy);
  BOMWERK_TEST_CHECK(database_bytes % kSqlitePageBytes == 0);
  const std::vector<char> garbage(kSqlitePageBytes, '\x5a');
  for (std::uintmax_t page = 1; page < database_bytes / kSqlitePageBytes; ++page)
  {
    std::filesystem::copy_file(healthy, scratch, std::filesystem::copy_options::overwrite_existing);
    {
      std::fstream database(scratch, std::ios::in | std::ios::out | std::ios::binary);
      database.seekp(static_cast<std::streamoff>(page * kSqlitePageBytes));
      database.write(garbage.data(), static_cast<std::streamsize>(garbage.size()));
    }
    probe(scratch);
  }
}

}  // namespace bomwerk::test
