#pragma once

#include <string>
#include <string_view>

namespace fusefixer {
enum class IgnorableRule { Unknown, Preserve, Fold };
using DirectoryRule = IgnorableRule (*)(const std::string& parent_path);

// Reads the daemon's lower view. Failure to observe a rule never implies folding.
IgnorableRule lower_directory_rule(const std::string& parent_path);
std::string normalize_lower_path(std::string_view path,
        DirectoryRule rule = lower_directory_rule);
std::string normalize_child_name(const std::string& parent_path, std::string_view name,
        DirectoryRule rule = lower_directory_rule);
}
