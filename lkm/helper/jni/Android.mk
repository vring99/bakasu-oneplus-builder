LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := rkpvb_va
LOCAL_SRC_FILES := rkpvb_va.c rkpvb_kimg.c
LOCAL_CFLAGS := -std=c11 -O2 -Wall -Wextra -fvisibility=hidden
# static so it runs in any context (post-fs-data, a bare adb shell) with no
# dependency on the device's dynamic linker state
LOCAL_LDFLAGS := -static
include $(BUILD_EXECUTABLE)

# rkpvb_jstr: Build.MANUFACTURER's String objects in zygote64 (the feasibility test for moving the manufacturer spoof
# into the kernel object; rkpvb_jstr_diag_v2.sh). zygote64 only, so arm64 only.
ifeq ($(TARGET_ARCH_ABI),arm64-v8a)
include $(CLEAR_VARS)
LOCAL_MODULE := rkpvb_jstr
LOCAL_SRC_FILES := rkpvb_jstr.c
LOCAL_CFLAGS := -std=c11 -O2 -Wall -Wextra -fvisibility=hidden
LOCAL_LDFLAGS := -static
include $(BUILD_EXECUTABLE)
endif
