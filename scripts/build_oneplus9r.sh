#!/usr/bin/env bash
set -euo pipefail
: "${KERNEL_ROOT:?}"
: "${VENDOR_ROOT:?}"
: "${TOOLCHAIN_ROOT:?}"
: "${DIST_ROOT:?}"
profile="${ONEPLUS9R_PROFILE:-pro}"
case "$profile" in
    cn605) ONEPLUS9R_IMAGE_ONLY=1 ;;
    pro) : "${LEGACY_ROOT:?}" "${ANYKERNEL_ROOT:?}" ;;
    *) echo "Unknown 9R profile: $profile" >&2; exit 2 ;;
esac
builder="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$TOOLCHAIN_ROOT/bin:$PATH"
export BRAND_SHOW_FLAG=oneplus
command -v arm-linux-gnueabi-as
command -v ld.lld llvm-ar llvm-nm llvm-objcopy llvm-objdump
ld.lld --version
arm-linux-gnueabi-as --version | head -n 1
compat_driver="$(clang --target=arm-linux-gnueabi --prefix="$TOOLCHAIN_ROOT/bin/arm-linux-gnueabi-" \
    -no-integrated-as -### -c -x assembler /dev/null -o /dev/null 2>&1)"
grep -F 'arm-linux-gnueabi-as' <<< "$compat_driver"
cd "$KERNEL_ROOT"
feature_environment="$(python3 "$builder/scripts/oneplus9r.py" environment --kernel "$KERNEL_ROOT")"
eval "$feature_environment"
printf 'ONEPLUS9R_OFFICIAL_ENV=PASS UFSPLUS=%s ADFR_KERNEL=%s PROCESS_RECLAIM=%s\n' \
    "$OPLUS_FEATURE_UFSPLUS" "$OPLUS_FEATURE_ADFR_KERNEL" "$OPLUS_FEATURE_PROCESS_RECLAIM"
fragments=(arch/arm64/configs/vendor/debugfs.config)
if [ "$profile" = cn605 ]; then
    python3 "$builder/scripts/oneplus9r.py" baseline-prepare --kernel "$KERNEL_ROOT" --vendor "$VENDOR_ROOT"
    config_check=baseline-config
else
    grep -Fx 'KSU_VERSION := 35345' KernelSU/kernel/Kbuild
    grep -Fx '4.3.0' KernelSU/kernel/VERSION
    fragments+=("$builder/config/oneplus9r-pro.config")
    config_check=config
fi
python3 "$builder/scripts/oneplus9r.py" vendor --kernel "$KERNEL_ROOT"
args=(ARCH=arm64 SUBARCH=arm64 O=out LLVM=1 CC=clang CLANG_TRIPLE=aarch64-linux-gnu-
      LOCALVERSION=+ CROSS_COMPILE=aarch64-linux-gnu- CROSS_COMPILE_ARM32=arm-linux-gnueabi-
      CROSS_COMPILE_COMPAT=arm-linux-gnueabi-)
make "${args[@]}" vendor/kona-perf_defconfig
KCONFIG_CONFIG=out/.config bash scripts/kconfig/merge_config.sh -m out/.config "${fragments[@]}"
make "${args[@]}" olddefconfig
python3 "$builder/scripts/oneplus9r.py" "$config_check" --kernel "$KERNEL_ROOT"
printf 'ONEPLUS9R_BUILD_VARIANT=user DEBUG_FS=n PAGE_OWNER=n\n'
release="$(make "${args[@]}" -s kernelrelease)"
test "$release" = '4.19.157-perf+'
printf 'ONEPLUS9R_KERNEL_RELEASE=%s\n' "$release"
git diff --exit-code HEAD -- drivers/platform/msm/gsi/gsi.c
gsi_before="${RUNNER_TEMP:?}/oneplus9r-gsi-before.text"
gsi_after="$RUNNER_TEMP/oneplus9r-gsi-after.text"
make "${args[@]}" KBUILD_SYMTYPES=1 drivers/platform/msm/gsi/gsi.o
llvm-objcopy -O binary --only-section=.text out/drivers/platform/msm/gsi/gsi.o "$gsi_before"
test -s "$gsi_before"
python3 "$builder/scripts/oneplus9r.py" gsi --kernel "$KERNEL_ROOT"
make "${args[@]}" KBUILD_SYMTYPES=1 drivers/platform/msm/gsi/gsi.o
llvm-objcopy -O binary --only-section=.text out/drivers/platform/msm/gsi/gsi.o "$gsi_after"
cmp "$gsi_before" "$gsi_after"
sha256sum "$gsi_before" "$gsi_after"
printf 'ONEPLUS9R_GSI_RUNTIME_TEXT=UNCHANGED\n'
llvm-nm out/drivers/platform/msm/gsi/gsi.o | grep -E ' [Aa] __crc_gsi_write_channel_scratch$'
printf 'ONEPLUS9R_GSI_EXPORT_CRC=PASS\n'
if [ "$profile" = pro ]; then
    make "${args[@]}" -j"$(nproc)" fs/notify/fdinfo.o fs/susfs.o fs/exec.o fs/open.o fs/stat.o \
        fs/read_write.o kernel/sys.o kernel/reboot.o drivers/input/input.o
    llvm-objdump -r out/fs/exec.o | grep -E 'R_AARCH64_CALL26[[:space:]]+ksu_setup_preinit_file([[:space:]]|$)'
    printf 'ONEPLUS9R_PREINIT_EXEC_REFERENCE=PASS\n'
fi
make "${args[@]}" -j"$(nproc)" techpack/display/ drivers/input/touchscreen/oplus_touchscreen/ \
    drivers/soc/oplus/system/uboot_log/
make "${args[@]}" -j"$(nproc)" Image
test -s out/vmlinux
if [ "$profile" = cn605 ]; then
    python3 "$builder/scripts/oneplus9r.py" baseline-audit --kernel "$KERNEL_ROOT"
    test -s out/Module.symvers
else
    grep -Eq ' [tT] ksu_handle_sys_reboot$' out/System.map
    grep -Eq ' [tT] susfs_init$' out/System.map
    grep -Eq ' [tT] ksu_setup_preinit_file$' out/System.map
fi
mkdir -p "$DIST_ROOT"
if [ "${ONEPLUS9R_IMAGE_ONLY:-0}" = 1 ]; then
    cp out/arch/arm64/boot/Image "$DIST_ROOT/Image"
    (cd "$DIST_ROOT" && sha256sum Image > SHA256SUMS)
else
    python3 "$builder/scripts/oneplus9r.py" package --kernel "$KERNEL_ROOT" --legacy "$LEGACY_ROOT" \
        --ak3 "$ANYKERNEL_ROOT" --dist "$DIST_ROOT"
fi
cp out/.config "$DIST_ROOT/resolved.config"
cp out/System.map "$DIST_ROOT/System.map"
if [ -s out/Module.symvers ]; then cp out/Module.symvers "$DIST_ROOT/Module.symvers"; fi
{
  printf 'Device: OnePlus 9R LE2100; ColorOS 14 user source configuration\nKernel: '
  git rev-parse HEAD
  printf 'Official ROM source: LE2100_14.0.0.605(CN01)\n'
  printf 'Vendor source: '
  git -C "$VENDOR_ROOT" rev-parse HEAD
  printf 'Kernel release: %s\n' "$release"
  if [ "$profile" = cn605 ]; then
    printf 'CN605 user source baseline, no Pro or SUSFS. Compiler compatibility edits retained.\n'
    printf 'Module signature policy: CONFIG_MODULE_SIG=y, CONFIG_MODULE_SIG_FORCE=y\n'
    printf 'Build certificate (not verified against device modules):\n'
    openssl x509 -inform DER -in out/certs/signing_key.x509 -noout -fingerprint -sha256
  else
    printf 'BakaSU Pro 4.3.0 / 35345: '
    git -C KernelSU rev-parse HEAD
    printf 'SUSFS: v2.4.0\n'
    printf 'Module signature policy: CONFIG_MODULE_SIG=y, CONFIG_MODULE_SIG_FORCE=n (user requested)\n'
  fi
  if [ "${ONEPLUS9R_IMAGE_ONLY:-0}" = 1 ]; then
    printf 'Output: raw Image only; no AnyKernel3 package\n'
  else
    printf 'AnyKernel3: '
    git -C "$ANYKERNEL_ROOT" rev-parse HEAD
  fi
  printf 'Toolchain: '
  git -C "$TOOLCHAIN_ROOT" rev-parse HEAD
  printf 'Device flash/boot acceptance: not performed\nVendor module CRC compatibility: not verified\n'
  clang --version
} > "$DIST_ROOT/build-info.txt"
if [ "$profile" = pro ]; then
    git -C KernelSU diff --exit-code HEAD -- kernel
else
    (cd "$DIST_ROOT" && sha256sum Image resolved.config System.map Module.symvers build-info.txt > SHA256SUMS)
fi
