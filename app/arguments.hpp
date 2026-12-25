#pragma once

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace ecmp::app {

// One accepted option: a flag, a text value, or a number up to `max`.
struct OptionRule {
  enum class Kind { FLAG, TEXT, NUMBER };
  std::string_view name;
  Kind kind = Kind::FLAG;
  std::uint64_t max = 0;
  std::uint64_t min = 0;
};

// Checks a service command line as a whole, so that a mistyped option or number is
// refused instead of being replaced by a default.  Returns an empty text when
// everything is accepted, otherwise the reason.
[[nodiscard]] inline std::string argument_problem(const std::vector<std::string>& arguments,
                                                  std::initializer_list<OptionRule> rules) {
  std::vector<std::string_view> seen;
  for (std::size_t index = 0; index < arguments.size(); ++index) {
    const std::string& name = arguments[index];
    const auto rule = std::find_if(rules.begin(), rules.end(), [&name](const OptionRule& entry) {
      return entry.name == name;
    });
    if (rule == rules.end()) {
      return "unknown_option:" + name;
    }
    if (std::find(seen.begin(), seen.end(), rule->name) != seen.end()) {
      return "repeated_option:" + name;
    }
    seen.push_back(rule->name);
    if (rule->kind == OptionRule::Kind::FLAG) {
      continue;
    }
    if (index + 1 >= arguments.size()) {
      return "missing_value:" + name;
    }
    const std::string& value = arguments[++index];
    if (rule->kind == OptionRule::Kind::TEXT) {
      if (value.empty() || value.rfind("--", 0) == 0) {
        return "missing_value:" + name;
      }
      continue;
    }
    std::uint64_t number = 0;
    const char* const end = value.data() + value.size();
    const std::from_chars_result parsed = std::from_chars(value.data(), end, number);
    if (parsed.ec != std::errc{} || parsed.ptr != end || number < rule->min ||
        number > rule->max) {
      return "invalid_value:" + name;
    }
  }
  return {};
}

}  // namespace ecmp::app
