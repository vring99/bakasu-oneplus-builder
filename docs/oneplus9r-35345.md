# OnePlus 9R / BakaSU Pro 35345

## Fixed inputs

- Kernel: OnePlusOSS/android_kernel_oneplus_sm8250,
  oneplus/sm8250_u_14.0.0_op9r, 98d452cade9cddef5472fe96e878eebd5a3f61f7,
  the official LE2100_14.0.0.605(CN01) synchronization commit.
- Matching drivers/device trees: OnePlusOSS/android_kernel_modules_and_devicetree_oneplus_sm8250,
  same branch, 9f7e39681a3a0d2696624321aa458cb088f00b5c, matching CN605.
- Native Pro: vring99/BakaSU, ccca6f1e2a58cd1a92f520b1ffcad8de4b21ff21,
  4.3.0 / 35345; the validated legacy AVTAB compatibility baseline.
- Shared native 4.19 hook generator: vring99/bakasu-gki-builder,
  306bff362ba2fcca6baf070c77587edb186320d3. Only the generic seven native
  call-site transformations are reused; no K40 board or display configuration.
- SUSFS 2.4 reference: JackA1ltman/NonGKI_Kernel_Build_2nd,
  64fdd124a5c28c2e0d0ff31ffaf870b2074811c4.
- Proton Clang: 9fb011b183fe7e69b04b873ef6533b4b077e3c5e.
- AnyKernel3: 41f04bdb4ee30a44e429c2c1131d5e8bb32b15f1.

## Live device evidence

On 2026-12-07 the user explicitly authorized read-only queries on remote device
ID nabu. It currently identifies as OnePlus 9R LE2100 / kona, Android 14,
LE2100_14.0.0.605(CN01), not the earlier Xiaomi Pad 5 that used that alias.
The actual release is 4.19.157-perf+, built with Clang 10.0.7. This dedicated
target retains that release-string format; source identities stay in receipts.

The device has a single boot partition at /dev/block/sde11, 100663296 bytes,
boot header v2, 4096-byte pages and a raw ARM64 kernel payload. No boot_a/boot_b
was observed and ro.boot.slot_suffix is empty. The installer therefore uses
IS_SLOT_DEVICE=0 and writes only boot, with payload hashes and complete written
boot-image readback. It does not replace DTB/DTBO/vendor_boot/vbmeta payloads.
Existing clean ramdisks are retained; a recognized Magisk ramdisk must contain
its own restorable backup before conversion to built-in Pro.

Live MODVERSIONS, MODULE_SIG_FORCE, CNSS2, Oplus touch/charger, DRM and KGSL
are enabled. WLAN and about thirty audio modules are loaded from vendor.
The device disconnected before optional full config/module-file export.
The three read-only commands succeeded, were not truncated, and their round
was explicitly ended. No flashing, reboot, module replacement or policy change
was performed or newly authorized.

## Integration and validation boundaries

The original vendor/kona-perf_defconfig remains the base. The explicit
Pro/SUSFS fragment is merged. At the user's subsequent explicit request,
MODULE_SIG_FORCE is disabled while MODULE_SIG and MODVERSIONS remain enabled.
Unknown signing keys no longer cause forced rejection, but malformed signatures
and ABI mismatches are not bypassed. AVB, SELinux and Pro manager signature
identity are unchanged. The official vendor
tree is restored at its expected relative paths, including display/camera/video.

The exact normalized SUSFS patch is hash-pinned. Its namespace and task_mmu
include context is rebased around existing Oplus code, without deleting that
code. The fdinfo port preserves the vendor ignored-mask output and replaces
the unavailable inotify_mark_user_mask helper with the same mask expression.
All seven native Pro calls and declaration ordering are checked. Native Pro
type-key/context tools run in CI; no builder-side SELinux overlay is introduced.

The dedicated workflow is .github/workflows/kernel-oneplus9r.yml. Existing
MTK/Snapdragon matrices, other targets and the primary dirty worktrees are not
modified. Kernel/C compilation is GitHub-only. Host source-shape checks and
CI success are not boot acceptance or vendor-module ABI/signature proof.
The resulting AK3 is a build candidate until real-device validation; original
vendor module CRCs must be checked before declaring
WLAN/audio compatible. No OSS publication or device flashing is part of this
compile-only request.

The official uboot log worker is corrected to the `kthread_run` callback ABI,
`int ubootback_thread_fn(void *data)`. Only its declaration changes; the worker
body and call are retained, and the directory is compiled before the full Image.
Strict prototype warnings remain enabled.

The generated, pinned `oplus_native_features.mk` values are validated and
exported to every recursive make, preserving official UFS, reclaim, display ADFR
and router-boost implementations rather than substituting stubs. The build uses
`LLVM=1`, as specified by the official `build.config.common`; module version
checking and relocation configuration are not disabled to bypass linker errors.

The private GSI helper's redundant packed return annotation is removed, without
changing its packed union definition, members, public prototypes, or function
body. CI compares the original and repaired object's nonempty `.text` bytes and
requires a real absolute `__crc_gsi_write_channel_scratch` before building Image.
This checks unchanged compiled instructions, not complete driver compatibility.
The historical parser failure is documented at https://stackoverflow.com/a/66250712.

The first complete candidate passed CI but failed sampled stock module CRC
comparison (143 mismatches). It is not approved for flashing. The official
`device/qcom/kernelscripts/buildkernel.sh` user profile merges
`arch/arm64/configs/vendor/debugfs.config`; this step is now restored and the
resolved config must keep DEBUG_FS and PAGE_OWNER disabled. The stock module
CRC check must be repeated on this changed profile. Neither CI nor this config
change alone proves that the remaining stock driver ABI and hardware match.

The former official source pair b339700f/aa8395c5 names LE2101_2401(EX01),
not the observed LE2100_605(CN01). It was therefore replaced with the exact
official CN605 kernel/vendor pair above; Pro and integration helper pins remain
unchanged. Public header trees are unchanged between these official revisions,
so this provenance correction alone must not be claimed to resolve the CRC
mismatches. Their configuration and feature environment still need comparison.

## Initial CI checkout failure

Run 47840932300 at builder 84412796f93edd7d756bb30522cec7082a5f9109
failed before integration or kernel compilation. The fixed official kernel
was fetched and checked out successfully. actions/checkout then ran its
credential-removal submodule traversal and failed with: No url found for
submodule path 'techpack/camera' in .gitmodules. The upstream tree has three
techpack gitlinks but no matching .gitmodules URLs.

Both official source checkouts now use anonymous HTTPS git fetch at the same
fixed commits and explicit HEAD verification. They do not recurse into those
unconfigured gitlinks or persist a GitHub token. The paired official vendor
source still supplies the complete techpack trees. No source pin, native Pro,
SUSFS behavior, warning policy, or full matrix changed. A replacement run must
use the repaired builder commit, not rerun the original workflow snapshot.

## Compat vDSO assembler repair

Replacement run 47841446024 passed source checkout, all seven 9R host tests,
native Pro/SUSFS integration and the native policy fixtures. Its first compiler
error was in arch/arm64/kernel/vdso32: proton-clang/bin/as rejected -EL. The
official Makefile supplied --prefix with only the toolchain directory, unlike
the main Makefile which also appends the cross-toolchain triplet. Clang selected
the unprefixed assembler instead of arm-linux-gnueabi-as.

The preparation step now appends $(notdir $(CROSS_COMPILE_COMPAT)) to that
single prefix assignment. The explicit ARM target, external assembler and all
compat-vDSO/configuration checks remain enabled. A real pinned-source regression
and an idempotence/rejection test cover this correction. CI also checks Clang's
-### assembler selection without executing a compilation before the actual
kernel build. No global warning suppression or Pro runtime changes were made.

## Vendor fdinfo declaration repair

Run 47842412336 passed compat-vDSO compilation and failed at fdinfo.c:169.
The newly ported SUSFS goto label preceded the vendor's u32 mask declaration,
which is not a C statement in the old kernel dialect. This was an integration
error in this builder, not a network failure or Pro runtime failure. The mask
declaration now precedes all statements in inotify_fdinfo; the original mask
assignment and ignored_mask output are retained. A focused regression and the
complete patched-real-source test enforce declaration ordering and idempotence.

## Strict vendor prototype repair

Run 47843350983 passed the early Pro/SUSFS objects and built the Pro archive.
Full compilation reported two -Werror=strict-prototypes errors in the official
vendor source: oplus_display_panel_exit() and tp_boot_mode_normal(). Only these
two no-argument definitions are normalized to (void), with real pinned-vendor
source tests. Strict warnings remain enabled. Display and touch directories are
compiled before the final Image target using the same output tree, so their
objects are reused rather than compiled twice.

The device subsequently reconnected. Its full config and three actual signed
vendor modules were copied read-only for later CRC/key compatibility analysis.
At the user's separate request, its current boot was backed up on-device to
Download/OnePlus9R-LE2100-boot-current-20261207-224152-29866.img (100663296 bytes).
Partition and file SHA-256 both equal
c770b449cbff9ad56a4695c9ae48af5aa3d89fd2a3d98b5a1b34982ebd55a6f9.
The independent sidecar check passed. No flash or reboot was performed.

## Offline preinit call-site repair

The kernel from run 47960856654 was reported to hang at boot, including a
later plain boot-image attempt. Offline Image analysis found six direct calls
to the legacy Pro exec entry, but none to ksu_setup_preinit_file. This is an
integration gap, not a confirmed explanation of the boot hang. Persistent
kernel logging initializes after Pro, so absent logs cannot exclude Pro faults.

Only the 9R generator now extends do_execveat_common. The original Root hook
still executes once. PID 1's plain /system/bin/init exec gets a separate
getname_kernel copy for the pinned native preinit helper; that helper checks
the selinux_setup argument and the staged runner. Ordinary execs, failed
filename lookups and other tasks retain their existing path.

The legacy __do_execve_file consumes its filename on both success and failure.
The native post-exec helper must therefore not be called with that consumed
filename. The 9R wrapper instead keeps the original filename untouched,
executes the runner using the copy, and on a recoverable error closes the
temporary fd (including fd 0) before executing original init once. Successful
exec relies on the helper's O_CLOEXEC flag; a fatal exec error is not retried.
The retry guard checks signal_pending, not fatal_signal_pending: this vendor
kernel marks post-commit exec failure with SIGSEGV, while the latter predicate
only checks SIGKILL. Pending signals prevent fallback with potentially invalid
old userspace argument pointers.
Error-path fd cleanup is independent of that retry guard, so a pending handled
signal cannot leave the staged runner fd open when execution fails.

The helper-modified filename is discarded immediately after setup. The wrapper
reconstructs a terminated /proc/self/fd path from the returned fd and obtains
a fresh filename for exec. This avoids depending on the pinned helper's missing
terminator for larger fd values without modifying the Pro source. Failure to
allocate that second copy closes the fd and retains the normal init path.
There is no recursive call to the wrapper, no second Root-hook invocation and
no change to the inner official exec implementation or its security checks.

The fixed Pro/source pins, SUSFS, signatures and release string are unchanged.
The shared K40 generator is not modified by this 9R-specific lifetime adapter.
Host regressions check the exact CN605 transformation, source drift rejection,
idempotence, guards and cleanup structure. Future cloud builds must also find
the real AArch64 call relocation in fs/exec.o and the helper in System.map.
These checks do not execute the new C path or establish device boot. At this
offline checkpoint no new compilation, CI dispatch, package, OSS replacement
or device operation has been performed.

The optional workflow_dispatch input image_only defaults to false. Setting it
to true skips the AK3 checkout and packaging, exporting raw Image, SHA256SUMS
and source/configuration evidence for a separate boot-image test. This does not
change the original packaging default or authorize any device operation.
