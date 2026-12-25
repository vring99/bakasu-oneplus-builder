#include "media_provider.h"

#include <link.h>
#include <string>
#include <string_view>

#include "dobby_hook.h"
#include "fusefixer.h"
#include "logging.h"
#include "process_selector.h"

namespace hma::fuse {
namespace {
jstring (*original_native_load)(JNIEnv*, jclass, jstring, jobject, jclass) = nullptr;

// Convert a process or library name without retaining JNI local references.
std::string string_value(JNIEnv* env, jstring value) {
    if (!value) return {};
    const char* chars = env->GetStringUTFChars(value, nullptr);
    if (!chars) return {};
    std::string result(chars);
    env->ReleaseStringUTFChars(value, chars);
    return result;
}

bool identity_string(JNIEnv* env, jstring value, std::string& result) {
    result = string_value(env, value);
    if (!env->ExceptionCheck()) return true;
    env->ExceptionClear();
    return false;
}

// Observe successful library loads after the platform has completed initialization.
jstring observed_native_load(JNIEnv* env, jclass runtime, jstring filename,
                             jobject loader, jclass caller) {
    jstring error = original_native_load(env, runtime, filename, loader, caller);
    if (error || env->ExceptionCheck()) return error;
    const auto path = string_value(env, filename);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        LOGW("Cannot inspect the loaded library name");
        return error;
    }
    if (fusefixer::is_fuse_library(path)) on_library_loaded(path.c_str(), nullptr);
    return error;
}
}

bool prepare(zygisk::Api* api, JNIEnv* env, const zygisk::AppSpecializeArgs& args) {
    if (env->ExceptionCheck()) return false;
    std::string directory, process;
    if (!identity_string(env, args.app_data_dir, directory) ||
            !identity_string(env, args.nice_name, process)) {
        LOGW("Cannot inspect the application identity");
        return false;
    }
    if (!fusefixer::is_media_process(directory, process)) return false;
    set_hook_function(fusefixer::dobby_hook);
    JNINativeMethod methods[] = {{
        const_cast<char*>("nativeLoad"),
        const_cast<char*>("(Ljava/lang/String;Ljava/lang/ClassLoader;Ljava/lang/Class;)Ljava/lang/String;"),
        reinterpret_cast<void*>(observed_native_load),
    }};
    api->hookJniNativeMethods(env, "java/lang/Runtime", methods, 1);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        // A registered callback must remain mapped even if the hook API also raised an exception.
        LOGW("JNI exception while installing Runtime.nativeLoad observer");
    }
    original_native_load = reinterpret_cast<decltype(original_native_load)>(methods[0].fnPtr);
    if (!original_native_load || methods[0].fnPtr == reinterpret_cast<void*>(observed_native_load)) {
        original_native_load = nullptr;
        LOGE("Runtime.nativeLoad observer is unavailable");
        return false;
    }
    LOGI("MediaProvider selected: %s", process.c_str());
    return true;
}

void after_specialize() {
    std::string path;
    dl_iterate_phdr([](dl_phdr_info* info, size_t, void* output) {
        if (info->dlpi_name && fusefixer::is_fuse_library(info->dlpi_name)) {
            *static_cast<std::string*>(output) = info->dlpi_name;
            return 1;
        }
        return 0;
    }, &path);
    if (!path.empty()) on_library_loaded(path.c_str(), nullptr);
}
}
