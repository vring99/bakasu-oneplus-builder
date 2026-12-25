#include "path_policy.h"
#include "unicode_names.h"

namespace fusefixer {
std::string normalize_child_name(const std::string& parent_path, std::string_view name,
        DirectoryRule rule) {
    std::string normalized{name};
    if (normalized.find_first_of("/\0", 0, 2) != std::string::npos ||
            !has_default_ignorable_code_point(normalized) || !valid_utf8(name) ||
            rule(parent_path) != IgnorableRule::Fold) {
        return normalized;
    }
    remove_default_ignorable_code_point(normalized);
    // Normalizing a component into '.', '..' or empty would change path structure.
    if (normalized.empty() || normalized == "." || normalized == "..") return std::string{name};
    return normalized;
}

std::string normalize_lower_path(std::string_view path, DirectoryRule rule) {
    std::string result;
    if (path.empty() || path.front() != '/' || path.find('\0') != std::string_view::npos ||
            !valid_utf8(path)) {
        return std::string{path};
    }
    if (!has_default_ignorable_code_point(std::string{path})) return std::string{path};
    size_t start = 1;
    result = "/";
    while (start < path.size()) {
        const auto end = path.find('/', start);
        const auto component = path.substr(start, end == std::string_view::npos ? end : end - start);
        if (component == "." || component == "..") return std::string{path};
        const auto name = normalize_child_name(result, component, rule);
        if (result.size() > 1 && result.back() != '/') result += '/';
        result += name;
        if (end == std::string_view::npos) break;
        result += '/';
        start = end + 1;
    }
    return result;
}
}
