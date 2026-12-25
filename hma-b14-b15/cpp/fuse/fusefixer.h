#pragma once

#include <string_view>

namespace fusefixer {
inline bool is_fuse_library(std::string_view path) {
    const auto slash = path.rfind('/');
    return path.substr(slash == std::string_view::npos ? 0 : slash + 1) == "libfuse_jni.so";
}
}

using HookFunction = int (*)(void* target, void* replacement, void** original);

void set_hook_function(HookFunction hook);
void on_library_loaded(const char* name, void* handle);
// -1: FUSE library has not loaded; 0..7: installed repair hook categories.
int fuse_hook_count();
