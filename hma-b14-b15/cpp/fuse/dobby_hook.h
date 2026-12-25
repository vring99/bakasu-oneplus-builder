#pragma once
#include "dobby.h"

namespace fusefixer {
inline int dobby_hook(void* target, void* replacement, void** original) {
    dobby_dummy_func_t trampoline = nullptr;
    const int result = DobbyHook(target, reinterpret_cast<dobby_dummy_func_t>(replacement), &trampoline);
    if (result == 0) *original = reinterpret_cast<void*>(trampoline);
    return result;
}
}
