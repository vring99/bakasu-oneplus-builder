#!/bin/sh
# Reproduce one matrix artifact in its digest-pinned Linux DDK environment.
set -eu
KMI=${1:?Android KMI required}
SOURCE_DIR=$(cd "$(dirname "$0")" && pwd)
case "$KMI" in
    android12-5.10) CLANG=clang-r416183b ;;
    android13-5.15) CLANG=clang-r450784e ;;
    android14-6.1) CLANG=clang-r487747c ;;
    android15-6.6) CLANG=clang-r510928 ;;
    android16-6.12|android16-6.12-6) CLANG=clang-r536225 ;;
    android17-6.18) CLANG=clang-r584948c ;;
    *) echo 'Unsupported Android KMI' >&2; exit 1 ;;
esac
export PATH="/opt/ddk/clang/$CLANG/bin:$PATH"
case "$KMI" in
    android16-6.12|android16-6.12-6) export PATH="/opt/ddk/rust/rust-1.82.0/bin:$PATH" ;;
    android17-6.18) export PATH="/opt/ddk/rust/rust-1.91.1.p3/bin:$PATH" ;;
esac
export LD_LIBRARY_PATH="/opt/ddk/clang/$CLANG/lib:/opt/ddk/clang/$CLANG/lib64"
export LIBCLANG_PATH="/opt/ddk/clang/$CLANG/lib"
[ -f "$LIBCLANG_PATH/libclang.so" ] || export LIBCLANG_PATH="/opt/ddk/clang/$CLANG/lib64"
export KBUILD_GENDWARFKSYMS_STABLE=1
KERNEL_BUILD=${HMA_KERNEL_BUILD:?Prepared kernel build directory required}
test -f "$KERNEL_BUILD/.config" && test -f "$KERNEL_BUILD/Module.symvers"
grep -q '^CONFIG_MODVERSIONS=y$' "$KERNEL_BUILD/.config"
grep -Eq '^CONFIG_CFI(_CLANG)?=y$' "$KERNEL_BUILD/.config"
if [ -n "${HMA_KERNEL_SOURCE:-}" ]; then
    grep -q '^[[:space:]]*check_exports(mod);' "$HMA_KERNEL_SOURCE/scripts/mod/modpost.c"
    grep -q '^[[:space:]]*s->module = exp->module;' "$HMA_KERNEL_SOURCE/scripts/mod/modpost.c"
    make -C "$HMA_KERNEL_SOURCE" O="$KERNEL_BUILD" M="$SOURCE_DIR" ARCH=arm64 \
        CROSS_COMPILE=aarch64-linux-gnu- CC=clang LLVM=1 LLVM_IAS=1 KCFLAGS=-D__ANDROID_COMMON_KERNEL__ -j2 modules
else
    make -C "$KERNEL_BUILD" M="$SOURCE_DIR" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
        CC=clang LLVM=1 LLVM_IAS=1 -j2 modules
fi
sha256sum "$SOURCE_DIR/hma_uid_guard.c" "$SOURCE_DIR/hma_fuse_alias.h" \
    "$SOURCE_DIR/hma_fuse_alias_names.h" "$SOURCE_DIR/Makefile" \
    "$SOURCE_DIR/hma_uid_guard.ko" "$KERNEL_BUILD/.config" "$KERNEL_BUILD/Module.symvers"
