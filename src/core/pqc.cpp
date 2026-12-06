#include "core/pqc.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include "core/text.hpp"

namespace bomwerk::core
{
namespace
{

/// The most digits one version part may carry before it stops being a
/// release number (and before it could overflow `unsigned long`).
constexpr std::size_t kMaxPartDigits = 9;

constexpr std::array<std::string_view, 5> kPreReleaseMarkers = {"alpha", "beta", "rc", "pre",
                                                                "dev"};

struct ReleaseNumber
{
  std::vector<unsigned long> parts;
  bool pre_release = false;
};

bool is_digit(char character)
{
  return character >= '0' && character <= '9';
}

/// Read one run of digits starting at `position`; `nullopt` if it is too long.
std::optional<unsigned long> read_part(std::string_view text, std::size_t& position)
{
  const std::size_t start = position;
  while (position < text.size() && is_digit(text[position]))
  {
    ++position;
  }
  if (position - start > kMaxPartDigits)
  {
    return std::nullopt;
  }
  return std::stoul(std::string(text.substr(start, position - start)));
}

bool starts_pre_release(std::string_view suffix)
{
  const std::string lowered = to_lower_ascii(suffix);
  std::string_view rest = lowered;
  if (!rest.empty() &&
      (rest.front() == '-' || rest.front() == '.' || rest.front() == '_' || rest.front() == '~'))
  {
    rest.remove_prefix(1);
  }
  return std::any_of(kPreReleaseMarkers.begin(), kPreReleaseMarkers.end(),
                     [rest](std::string_view marker) { return rest.rfind(marker, 0) == 0; });
}

/// The dotted release number in `text`, or `nullopt` when there is none: at
/// least two numeric parts are required, which is what keeps a commit id
/// (hex, no dots) from ever reading as a release.
std::optional<ReleaseNumber> parse_release(std::string_view text)
{
  std::size_t position = 0;
  while (position < text.size() && !is_digit(text[position]))
  {
    ++position;
  }
  ReleaseNumber release;
  while (position < text.size())
  {
    const std::optional<unsigned long> part = read_part(text, position);
    if (!part.has_value())
    {
      return std::nullopt;
    }
    release.parts.push_back(*part);
    if (position + 1 < text.size() && text[position] == '.' && is_digit(text[position + 1]))
    {
      ++position;
      continue;
    }
    break;
  }
  if (release.parts.size() < 2)
  {
    return std::nullopt;
  }
  release.pre_release = starts_pre_release(text.substr(position));
  return release;
}

int compare_parsed(const ReleaseNumber& left, const ReleaseNumber& right)
{
  const std::size_t length = std::max(left.parts.size(), right.parts.size());
  for (std::size_t index = 0; index < length; ++index)
  {
    const unsigned long left_part = index < left.parts.size() ? left.parts[index] : 0;
    const unsigned long right_part = index < right.parts.size() ? right.parts[index] : 0;
    if (left_part != right_part)
    {
      return left_part < right_part ? -1 : 1;
    }
  }
  if (left.pre_release == right.pre_release)
  {
    return 0;
  }
  return left.pre_release ? -1 : 1;
}

/// The name segment of a purl (`pkg:conan/openssl@3.5.1` -> `openssl`), or
/// empty when `purl` is not purl-shaped.
std::string_view purl_name(std::string_view purl)
{
  if (purl.rfind("pkg:", 0) != 0)
  {
    return {};
  }
  const std::size_t end = purl.find_first_of("@?#");
  const std::string_view path = purl.substr(0, end);
  return path.substr(path.find_last_of('/') + 1);
}

bool library_matches(const PqcLibrary& library, std::string_view name, std::string_view purl)
{
  if (!library.purl_prefix.empty())
  {
    return purl.rfind(library.purl_prefix, 0) == 0;
  }
  return std::any_of(
      library.names.begin(), library.names.end(), [name, purl](std::string_view candidate)
      { return !candidate.empty() && (name == candidate || purl_name(purl) == candidate); });
}

enum class AlgorithmState
{
  Supported,
  Missing,
  Unknown
};

struct AlgorithmVerdict
{
  AlgorithmState state = AlgorithmState::Unknown;
  std::string note;
};

std::string library_release(const PqcLibrary& library, std::string_view version)
{
  return std::string(library.display_name) + " " + std::string(version);
}

AlgorithmVerdict judge_first_release(const ReleaseNumber& release, const PqcLibrary& library,
                                     std::string_view algorithm, const AlgorithmSupport& support)
{
  const std::string first = library_release(library, support.version);
  if (compare_parsed(release, *parse_release(support.version)) >= 0)
  {
    return {AlgorithmState::Supported, std::string(algorithm) + " from " + first};
  }
  if (!support.unsettled_from.empty() &&
      compare_parsed(release, *parse_release(support.unsettled_from)) >= 0)
  {
    return {AlgorithmState::Unknown, std::string(algorithm) +
                                         " is confirmed as the final standard "
                                         "only from " +
                                         first};
  }
  return {AlgorithmState::Missing, std::string(algorithm) + " needs " + first + " or later"};
}

AlgorithmVerdict judge_algorithm(const ReleaseNumber& release, const PqcLibrary& library,
                                 std::string_view algorithm, const AlgorithmSupport& support)
{
  switch (support.knowledge)
  {
    case SupportKnowledge::FirstRelease:
      return judge_first_release(release, library, algorithm, support);
    case SupportKnowledge::NoneAsOf:
      if (compare_parsed(release, *parse_release(support.version)) <= 0)
      {
        return {AlgorithmState::Missing, "no " + library_release(library, support.version) +
                                             " or earlier release supports " +
                                             std::string(algorithm)};
      }
      return {AlgorithmState::Unknown, std::string(algorithm) + " was not checked for " +
                                           std::string(library.display_name) + " after " +
                                           std::string(support.version)};
    case SupportKnowledge::Unsettled:
      break;
  }
  return {AlgorithmState::Unknown, std::string(algorithm) + " support in " +
                                       std::string(library.display_name) +
                                       " is not settled by its upstream sources"};
}

/// Join the notes of the verdicts in `state`, in table order (ML-KEM first).
std::string notes_in_state(const std::array<AlgorithmVerdict, 2>& verdicts, AlgorithmState state)
{
  std::string joined;
  for (const AlgorithmVerdict& verdict : verdicts)
  {
    if (verdict.state != state)
    {
      continue;
    }
    joined += joined.empty() ? "" : "; ";
    joined += verdict.note;
  }
  return joined;
}

/// Both algorithms supported is yes; either one missing is no; otherwise unknown.
PqcAssessment combine(const std::array<AlgorithmVerdict, 2>& verdicts)
{
  const auto any_in = [&verdicts](AlgorithmState state)
  {
    return std::any_of(verdicts.begin(), verdicts.end(),
                       [state](const AlgorithmVerdict& verdict) { return verdict.state == state; });
  };
  if (any_in(AlgorithmState::Missing))
  {
    return {PqcCapable::No, notes_in_state(verdicts, AlgorithmState::Missing)};
  }
  if (any_in(AlgorithmState::Unknown))
  {
    return {PqcCapable::Unknown, notes_in_state(verdicts, AlgorithmState::Unknown)};
  }
  return {PqcCapable::Yes,
          "library version supports " + notes_in_state(verdicts, AlgorithmState::Supported)};
}

std::string checked_suffix(const PqcLibrary& library)
{
  return " (table checked " + std::string(library.checked_on) + ")";
}

}  // namespace

std::optional<int> compare_release_versions(std::string_view left, std::string_view right)
{
  const std::optional<ReleaseNumber> left_release = parse_release(left);
  const std::optional<ReleaseNumber> right_release = parse_release(right);
  if (!left_release.has_value() || !right_release.has_value())
  {
    return std::nullopt;
  }
  return compare_parsed(*left_release, *right_release);
}

std::optional<PqcAssessment> assess_pqc(std::string_view name, std::string_view version,
                                        std::string_view purl)
{
  const std::string lowered_name = to_lower_ascii(name);
  const std::string lowered_purl = to_lower_ascii(purl);
  const auto library =
      std::find_if(kPqcLibraries.begin(), kPqcLibraries.end(), [&](const PqcLibrary& candidate)
                   { return library_matches(candidate, lowered_name, lowered_purl); });
  if (library == kPqcLibraries.end())
  {
    return std::nullopt;
  }
  const std::optional<ReleaseNumber> release = parse_release(version);
  if (!release.has_value())
  {
    const std::string why = version.empty()
                                ? std::string("no version recorded")
                                : "version " + std::string(version) + " is not a release number";
    return PqcAssessment{PqcCapable::Unknown, why + ", so it cannot be checked against the " +
                                                  std::string(library->display_name) +
                                                  " releases in the table" +
                                                  checked_suffix(*library)};
  }
  PqcAssessment assessment =
      combine({judge_algorithm(*release, *library, "ML-KEM", library->ml_kem),
               judge_algorithm(*release, *library, "ML-DSA", library->ml_dsa)});
  assessment.reason += checked_suffix(*library);
  return assessment;
}

}  // namespace bomwerk::core
