#include "observe/shim_names.hpp"

#include <algorithm>
#include <array>
#include <cstddef>

namespace bomwerk::observe
{
namespace
{

/// ASCII-only upper-casing. `std::toupper` is locale-dependent and takes an
/// int; tool names are ASCII by construction, so the plain arithmetic is both
/// correct and free of the locale trap.
constexpr char to_upper_ascii(char character)
{
  if (character >= 'a' && character <= 'z')
  {
    return static_cast<char>(character - 'a' + 'A');
  }
  return character;
}

constexpr bool is_ascii_alphanumeric(char character)
{
  return (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
         (character >= '0' && character <= '9');
}

constexpr bool is_ascii_digit(char character)
{
  return character >= '0' && character <= '9';
}

constexpr std::array<std::string_view, 6> kCompilerDriverBases{"cc",  "c++",   "gcc",
                                                               "g++", "clang", "clang++"};
constexpr std::array<std::string_view, 5> kLinkerBases{"ld", "ld.bfd", "ld.gold", "ld.lld",
                                                       "ld.mold"};
constexpr std::string_view kArchiverBase = "ar";

ToolFamily family_of_base(std::string_view base)
{
  if (std::find(kCompilerDriverBases.begin(), kCompilerDriverBases.end(), base) !=
      kCompilerDriverBases.end())
  {
    return ToolFamily::CompilerDriver;
  }
  if (std::find(kLinkerBases.begin(), kLinkerBases.end(), base) != kLinkerBases.end())
  {
    return ToolFamily::Linker;
  }
  if (base == kArchiverBase)
  {
    return ToolFamily::Archiver;
  }
  return ToolFamily::None;
}

/// `name` without a trailing `-<version>`: a `-` followed by a digit and then
/// only digits and dots. Unchanged when there is none.
std::string_view without_version_suffix(std::string_view name)
{
  const std::size_t dash = name.rfind('-');
  if (dash == std::string_view::npos || dash == 0 || dash + 1 >= name.size() ||
      !is_ascii_digit(name[dash + 1]))
  {
    return name;
  }
  for (std::size_t index = dash + 1; index < name.size(); ++index)
  {
    if (!is_ascii_digit(name[index]) && name[index] != '.')
    {
      return name;
    }
  }
  return name.substr(0, dash);
}

}  // namespace

std::string shim_env_var_name(std::string_view tool_name)
{
  if (tool_name.empty())
  {
    return std::string();
  }
  std::string variable_name(kRealToolEnvVarPrefix);
  variable_name.reserve(kRealToolEnvVarPrefix.size() + tool_name.size());
  for (const char character : tool_name)
  {
    if (character == '+')
    {
      // `c++` => `BOMWERK_REAL_CPP`, `clang++` => `BOMWERK_REAL_CLANGPP`. Every
      // name in kShimmedToolNames stays distinct under this mapping.
      variable_name.push_back('P');
    }
    else if (is_ascii_alphanumeric(character))
    {
      variable_name.push_back(to_upper_ascii(character));
    }
    else
    {
      variable_name.push_back('_');
    }
  }
  return variable_name;
}

bool is_shimmed_tool_name(std::string_view tool_name)
{
  return std::find(kShimmedToolNames.begin(), kShimmedToolNames.end(), tool_name) !=
         kShimmedToolNames.end();
}

ToolFamily classify_tool_name(std::string_view tool_name)
{
  const std::string_view name = without_version_suffix(tool_name);
  if (name.empty())
  {
    return ToolFamily::None;
  }
  const ToolFamily whole = family_of_base(name);
  if (whole != ToolFamily::None)
  {
    return whole;
  }
  const std::size_t dash = name.rfind('-');
  if (dash == std::string_view::npos)
  {
    return ToolFamily::None;
  }
  return family_of_base(name.substr(dash + 1));
}

}  // namespace bomwerk::observe
