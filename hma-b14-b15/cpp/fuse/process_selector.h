#pragma once
#include <string_view>

namespace fusefixer {
inline bool is_media_package(std::string_view name) {
    return name == "com.android.providers.media.module"
        || name == "com.google.android.providers.media.module"
        || name == "com.android.providers.media";
}

inline bool is_media_process(std::string_view app_data_dir, std::string_view nice_name) {
    // Prefer the actual package data directory over a shared/custom process name.
    if (!app_data_dir.empty()) {
        const auto slash = app_data_dir.rfind('/');
        return slash != std::string_view::npos && is_media_package(app_data_dir.substr(slash + 1));
    }
    const auto colon = nice_name.find(':');
    const auto process = nice_name.substr(0, colon);
    return process == "android.process.media" || is_media_package(process);
}
}
