#pragma once

#include "../include/zygisk.hpp"

namespace hma::fuse {
// Returns true when MediaProvider has installed callbacks that require a resident library.
bool prepare(zygisk::Api* api, JNIEnv* env, const zygisk::AppSpecializeArgs& args);
void after_specialize();
}
