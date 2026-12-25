#pragma once

#include <android/log.h>
#include <cerrno>
#include <cstring>

#define HMA_FUSE_TAG "HMA-FUSE"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, HMA_FUSE_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, HMA_FUSE_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, HMA_FUSE_TAG, __VA_ARGS__)
#define PLOGE(format, ...) LOGE("errno=%d (%s): " format, errno, strerror(errno) __VA_OPT__(,) __VA_ARGS__)
#define LOGD(...) ((void)0)
#define LOGV(...) ((void)0)
