"""OnePlus 9R source-shape and package checks; no local C/kernel compilation."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import oneplus9r as target

SOURCE = os.environ.get("ONEPLUS9R_TEST_SOURCE")
LEGACY = os.environ.get("ONEPLUS9R_TEST_LEGACY")
REFERENCE = os.environ.get("ONEPLUS9R_TEST_REFERENCE")
VENDOR = os.environ.get("ONEPLUS9R_TEST_VENDOR")


class ContractTests(unittest.TestCase):
    def legacy_exec(self):
        return ("#ifdef CONFIG_KSU_SUSFS\n#include <linux/susfs_def.h>\n"
                "extern int ksu_handle_execveat(int *, struct filename **, void *, void *, int *);\n#endif\n\n"
                "static int do_execveat_common(int fd, struct filename *filename,\n"
                "\t\t\t      struct user_arg_ptr argv,\n"
                "\t\t\t      struct user_arg_ptr envp,\n"
                "\t\t\t      int flags)\n{\n#ifdef CONFIG_KSU_SUSFS\n"
                "\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n#endif\n"
                "\treturn __do_execve_file(fd, filename, argv, envp, flags, NULL);\n}\n")

    def test_preinit_uses_a_separate_filename_for_the_consuming_exec(self):
        fixed = target.exec_preinit(self.legacy_exec())
        self.assertIn("preinit_filename = getname_kernel(filename->name);", fixed)
        self.assertIn("ksu_setup_preinit_file(&preinit_filename, &argv)", fixed)
        self.assertIn("__do_execve_file(fd, preinit_filename, argv, envp, flags, NULL)", fixed)
        self.assertNotIn("ksu_setup_preinit_file(&filename,", fixed)
        self.assertEqual(fixed.count("ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);"), 1)
        self.assertEqual(target.exec_preinit(fixed), fixed)

    def test_preinit_is_restricted_to_pid1_plain_init_exec(self):
        fixed = target.exec_preinit(self.legacy_exec())
        for guard in ("current->pid == 1", "fd == AT_FDCWD", "flags == 0", "!IS_ERR(filename)",
                      '!strcmp(filename->name, "/system/bin/init")'):
            self.assertIn(guard, fixed)
        self.assertLess(fixed.index("!IS_ERR(filename)"), fixed.index("getname_kernel(filename->name)"))

    def test_preinit_fallback_closes_even_fd_zero_and_keeps_original_init(self):
        fixed = target.exec_preinit(self.legacy_exec())
        self.assertIn("if (preinit_fd >= 0)", fixed)
        self.assertIn("if (retval < 0)", fixed)
        self.assertIn("if (!signal_pending(current))", fixed)
        self.assertNotIn("fatal_signal_pending(current)", fixed)
        close = fixed.index("__close_fd(current->files, preinit_fd);")
        fallback = fixed.index("return __do_execve_file(fd, filename, argv, envp, flags, NULL);", close)
        release = fixed.index("putname(filename);", fallback)
        self.assertLess(close, fallback)
        self.assertLess(fallback, release)
        self.assertNotIn("ksu_preinit_handle_post_execveat(", fixed)
        self.assertEqual(fixed.count("putname(preinit_filename);"), 1)

    def test_preinit_error_cleanup_is_not_conditional_on_retry(self):
        fixed = target.exec_preinit(self.legacy_exec())
        execute = fixed.index("retval = __do_execve_file(fd, preinit_filename,")
        error = fixed.index("if (retval < 0)", execute)
        close = fixed.index("__close_fd(current->files, preinit_fd);", error)
        retry = fixed.index("if (!signal_pending(current))", error)
        self.assertLess(error, close)
        self.assertLess(close, retry)
        self.assertNotIn("retval < 0 && !signal_pending", fixed)

    def test_preinit_exec_rebuilds_a_terminated_path_from_the_returned_fd(self):
        fixed = target.exec_preinit(self.legacy_exec())
        setup = fixed.index("ksu_setup_preinit_file(&preinit_filename, &argv)")
        release = fixed.index("putname(preinit_filename);", setup)
        rebuild = fixed.index('snprintf(preinit_path, sizeof(preinit_path), "/proc/self/fd/%d", preinit_fd);')
        copy = fixed.index("preinit_filename = getname_kernel(preinit_path);", rebuild)
        execute = fixed.index("__do_execve_file(fd, preinit_filename, argv, envp, flags, NULL)", copy)
        self.assertLess(setup, release)
        self.assertLess(release, rebuild)
        self.assertLess(copy, execute)
        self.assertIn("if (IS_ERR(preinit_filename)) {\n\t\t\t\t\t__close_fd", fixed)

    def test_preinit_partial_duplicate_and_drifted_hooks_fail_closed(self):
        original = self.legacy_exec()
        fixed = target.exec_preinit(original)
        for source in (original + "extern int ksu_setup_preinit_file(void);\n", fixed + fixed,
                       fixed.replace("__close_fd(current->files, preinit_fd);", "/* missing cleanup */"),
                       original.replace("\treturn __do_execve_file(", "\treturn changed_exec(")):
            with self.subTest(source=source[:80]), self.assertRaises(ValueError):
                target.exec_preinit(source)

    def test_preinit_call_is_required_in_the_compiled_exec_object(self):
        build = (ROOT / "scripts/build_oneplus9r.sh").read_text()
        self.assertIn("llvm-objdump -r out/fs/exec.o", build)
        self.assertIn("R_AARCH64_CALL26[[:space:]]+ksu_setup_preinit_file", build)
        self.assertIn("ONEPLUS9R_PREINIT_EXEC_REFERENCE=PASS", build)
        self.assertLess(build.index("ONEPLUS9R_PREINIT_EXEC_REFERENCE=PASS"),
                        build.index('make "${args[@]}" -j"$(nproc)" Image'))

    def test_image_only_is_opt_in_and_skips_ak3_packaging(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/kernel-oneplus9r.yml").read_text())
        events = workflow.get("on", workflow.get(True))
        option = events["workflow_dispatch"]["inputs"]["image_only"]
        self.assertEqual(option["type"], "boolean")
        self.assertFalse(option["default"])
        steps = workflow["jobs"]["build-oneplus9r"]["steps"]
        checkout = next(step for step in steps if step["name"] == "Check out fixed upstream AnyKernel3")
        self.assertIn("!inputs.image_only", checkout["if"])
        build = (ROOT / "scripts/build_oneplus9r.sh").read_text()
        mode = build.index('if [ "${ONEPLUS9R_IMAGE_ONLY:-0}" = 1 ]; then')
        image = build.index('cp out/arch/arm64/boot/Image "$DIST_ROOT/Image"', mode)
        package = build.index('oneplus9r.py" package', mode)
        self.assertLess(image, build.index("\nelse\n", mode))
        self.assertLess(build.index("\nelse\n", mode), package)

    def valid_config(self):
        fragment = (ROOT / "config/oneplus9r-pro.config").read_text(encoding="utf-8")
        hardware = ("ARCH_KONA", "DRM_MSM", "TOUCHPANEL_OPLUS", "OPLUS_SM8250_CHARGER",
                    "QCOM_KGSL", "CNSS2", "SND_SOC", "MODULES", "MODVERSIONS")
        return fragment + "".join(f"CONFIG_{name}=y\n" for name in hardware)

    def test_workflow_is_one_device_with_fixed_official_sources(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/kernel-oneplus9r.yml").read_text())
        self.assertEqual(list(workflow["jobs"]), ["build-oneplus9r"])
        self.assertFalse(workflow["concurrency"]["cancel-in-progress"])
        steps = workflow["jobs"]["build-oneplus9r"]["steps"]
        refs = {step["with"]["repository"]: step["with"]["ref"] for step in steps
                if "repository" in step.get("with", {})}
        self.assertEqual(refs["vring99/bakasu-gki-builder"], target.LEGACY)
        commands = "\n".join(step.get("run", "") for step in steps)
        for name, revision in (("Check out fixed official OnePlus 9R Android 14 kernel", target.KERNEL),
                               ("Check out matching official vendor drivers and device trees", target.VENDOR)):
            step = next(step for step in steps if step["name"] == name)
            self.assertNotIn("uses", step)
            self.assertIn("fetch --no-tags --depth=1 origin " + revision, step["run"])
            self.assertIn("checkout --detach FETCH_HEAD", step["run"])
            self.assertNotIn("submodule foreach", step["run"])
        self.assertIn(target.PRO, commands)
        self.assertIn("--file fs/susfs.c --check", commands)
        self.assertNotIn("selinux_hide_susfs.c", commands)

    def test_official_source_pair_matches_the_recorded_cn605_rom(self):
        self.assertEqual(target.ROM, "LE2100_14.0.0.605(CN01)")
        self.assertEqual(target.KERNEL, "98d452cade9cddef5472fe96e878eebd5a3f61f7")
        self.assertEqual(target.VENDOR, "9f7e39681a3a0d2696624321aa458cb088f00b5c")

    def test_config_preserves_modversions_but_disables_forced_signatures(self):
        valid = self.valid_config()
        target.check_config(valid)
        for name in ("KSU_SUSFS", "MODVERSIONS", "MODULE_SIG", "TOUCHPANEL_OPLUS", "CNSS2"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                target.check_config(valid.replace(f"CONFIG_{name}=y", f"# CONFIG_{name} is not set"))
        with self.assertRaises(ValueError):
            target.check_config(valid.replace("# CONFIG_MODULE_SIG_FORCE is not set", "CONFIG_MODULE_SIG_FORCE=y"))

    def test_user_release_profile_is_merged_and_enforced(self):
        build = (ROOT / "scripts/build_oneplus9r.sh").read_text()
        self.assertIn('arch/arm64/configs/vendor/debugfs.config', build)
        valid = self.valid_config()
        target.check_config(valid)
        for name in ("DEBUG_FS", "PAGE_OWNER"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                target.check_config(valid + f"CONFIG_{name}=y\n")

    def test_installer_matches_observed_single_boot_layout(self):
        source = (ROOT / "packaging/oneplus9r/anykernel.sh").read_text()
        self.assertIn("IS_SLOT_DEVICE=0;", source)
        self.assertNotIn("SLOT_SELECT=active", source)
        self.assertIn('case "$BLOCK" in */boot)', source)
        self.assertLess(source.index("sha256sum -c payload.sha256"), source.index("flash_boot;"))
        self.assertGreater(source.index("Boot partition readback failed"), source.index("flash_boot;"))
        self.assertEqual(target.RELEASE, "4.19.157-perf+")

    def test_unknown_susfs_patch_fails_closed(self):
        with self.assertRaises(ValueError):
            target.adapt_patch(b"different reference")

    def test_compat_assembler_prefix_keeps_the_arm_triplet(self):
        original = "CC_COMPAT_CLANG_FLAGS += --prefix=$(COMPAT_GCC_TOOLCHAIN_DIR)\n"
        fixed = target.compat_assembler(original)
        self.assertIn("$(COMPAT_GCC_TOOLCHAIN_DIR)$(notdir $(CROSS_COMPILE_COMPAT))", fixed)
        self.assertEqual(target.compat_assembler(fixed), fixed)
        with self.assertRaises(ValueError):
            target.compat_assembler("unexpected Makefile")

    def test_fdinfo_declaration_precedes_the_susfs_goto_label(self):
        original = ("{\n\tstruct inotify_inode_mark *inode_mark;\n\tstruct inode *inode;\n"
                    "\tif (inode) {\norig_flow:\n#endif\n"
                    "\t\tu32 mask = mark->mask & IN_ALL_EVENTS;\n\t}\n}\n")
        result = target.vendor_fdinfo(original)
        self.assertLess(result.index("u32 mask;"), result.index("orig_flow:"))
        self.assertNotIn("u32 mask =", result)
        self.assertIn("mask = mark->mask & IN_ALL_EVENTS;", result)
        self.assertEqual(target.vendor_fdinfo(result), result)

    def test_strict_prototype_fix_does_not_disable_warnings(self):
        for signature, parameters in target.VENDOR_PROTOTYPES.values():
            original = signature + "()\n{\n\treturn;\n}\n"
            result = target.strict_prototype(original, signature, parameters)
            self.assertEqual(result, signature + "(" + parameters + ")\n{\n\treturn;\n}\n")
            self.assertEqual(target.strict_prototype(result, signature, parameters), result)
        build = (ROOT / "scripts/build_oneplus9r.sh").read_text()
        self.assertNotIn("-Wno-strict-prototypes", build)
        self.assertIn("techpack/display/ drivers/input/touchscreen/oplus_touchscreen/", build)

    def test_kernel_thread_callback_matches_kthread_abi(self):
        source = ("int ubootback_thread_fn()\r\n{\r\n\treturn 0;\r\n}\r\n"
                  'ubootback_thread = kthread_run(ubootback_thread_fn, NULL, "ubootback_thread");\r\n')
        fixed = target.strict_prototype(source, "int ubootback_thread_fn", "void *data")
        self.assertEqual(fixed, source.replace("ubootback_thread_fn()", "ubootback_thread_fn(void *data)"))
        self.assertEqual(target.strict_prototype(fixed, "int ubootback_thread_fn", "void *data"), fixed)
        build = (ROOT / "scripts/build_oneplus9r.sh").read_text()
        self.assertIn("drivers/soc/oplus/system/uboot_log/", build)

    def test_official_feature_variables_are_exported_to_recursive_make(self):
        text = ("# generated\nOPLUS_NATIVE_FEATURE_SET=OPLUS_FEATURE_UFSPLUS TARGET_PRODUCT\n"
                "OPLUS_FEATURE_UFSPLUS=yes\nTARGET_PRODUCT=kona\n")
        values = target.native_environment(text)
        self.assertEqual(values["OPLUS_FEATURE_UFSPLUS"], "yes")
        self.assertEqual(values["TARGET_PRODUCT"], "kona")
        for invalid in (text.replace("TARGET_PRODUCT=kona", "TARGET_PRODUCT=other"),
                        text.replace("OPLUS_FEATURE_UFSPLUS=yes\n", ""),
                        text + "include another.mk\n"):
            with self.subTest(text=invalid), self.assertRaises(ValueError):
                target.native_environment(invalid)
        build = (ROOT / "scripts/build_oneplus9r.sh").read_text()
        self.assertIn('oneplus9r.py" environment', build)
        self.assertIn("LLVM=1", build)

    def test_gsi_export_crc_is_checked_before_full_image(self):
        build = (ROOT / "scripts/build_oneplus9r.sh").read_text()
        self.assertIn("KBUILD_SYMTYPES=1", build)
        self.assertNotIn("scripts/genksyms/genksyms -w", build)
        self.assertIn("__crc_gsi_write_channel_scratch", build)
        self.assertIn('cmp "$gsi_before" "$gsi_after"', build)
        self.assertLess(build.index("__crc_gsi_write_channel_scratch"),
                        build.index('make "${args[@]}" -j"$(nproc)" Image'))

    def test_gsi_return_annotation_does_not_change_union_packing(self):
        original = ("union __packed gsi_channel_scratch { int value; };\n"
                    "static union __packed gsi_channel_scratch __gsi_update_mhi_channel_scratch(\n"
                    "unsigned long chan_hdl, struct __packed gsi_mhi_channel_scratch mscr)\n"
                    "{ union __packed gsi_channel_scratch scr; return scr; }\n")
        fixed = target.gsi_return_type(original)
        self.assertEqual(fixed, original.replace(
            "static union __packed gsi_channel_scratch __gsi_update_mhi_channel_scratch(",
            "static union gsi_channel_scratch __gsi_update_mhi_channel_scratch("))
        self.assertEqual(target.gsi_return_type(fixed), fixed)
        with self.assertRaises(ValueError):
            target.gsi_return_type("unexpected driver source")

    def test_package_has_real_version_checks_and_full_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            kernel = root / "kernel"
            boot = kernel / "out/arch/arm64/boot"
            boot.mkdir(parents=True)
            image = bytearray(128)
            image[0x38:0x3c] = b"ARM\x64"
            image.extend(b"\0Linux version " + target.RELEASE.encode() + b" (test@host) ccca6f1e\0")
            (boot / "Image").write_bytes(image)
            (kernel / "out/.config").write_text(self.valid_config())
            (kernel / "out/include/config").mkdir(parents=True)
            (kernel / "out/include/config/kernel.release").write_text(target.RELEASE + "\n")
            template = {"LICENSE": b"license", "tools/ak3-core.sh": b"core", "tools/magiskboot": b"mb",
                        "tools/busybox": b"bb", "META-INF/com/google/android/update-binary": b"entry"}

            def git(arguments, **kwargs):
                if "rev-parse" in arguments:
                    return target.AK3 if arguments[2] == str(root / "ak3") else target.LEGACY
                if "ls-tree" in arguments:
                    return "\n".join(template)
                return template[arguments[-1].removeprefix("HEAD:")]

            with patch.object(target.subprocess, "check_output", side_effect=git):
                result = target.package(kernel, root / "ak3", root / "legacy", root / "dist")
            with zipfile.ZipFile(result) as archive:
                self.assertIsNone(archive.testzip())
                metadata = json.loads(archive.read("package-info.json"))
                self.assertEqual(metadata["kernel_release"], target.RELEASE)
                self.assertEqual(metadata["vendor_module_compatibility"], "not_verified")
                self.assertFalse(metadata["device_boot_tested"])
                self.assertFalse(metadata["module_sig_force"])
                self.assertTrue(metadata["module_modversions"])
                self.assertEqual(metadata["build_variant"], "user")
                self.assertEqual(metadata["rom"], target.ROM)
                self.assertFalse({"dtb", "dtbo", "boot.img", "vendor_boot.img"} & set(archive.namelist()))
                for line in archive.read("payload.sha256").decode().splitlines():
                    digest, name = line.split("  ", 1)
                    self.assertEqual(hashlib.sha256(archive.read(name)).hexdigest(), digest)


@unittest.skipUnless(SOURCE and LEGACY and REFERENCE, "Pinned real source snapshots not supplied")
class RealSourceTests(unittest.TestCase):
    def test_pinned_source_commits_name_the_exact_cn605_rom(self):
        for directory in (SOURCE, VENDOR):
            if directory:
                subject = subprocess.check_output(["git", "-C", directory, "show", "-s", "--format=%s", "HEAD"]).decode()
                self.assertIn(target.ROM, subject)

    def test_official_user_build_disables_debugfs(self):
        profile = subprocess.check_output(["git", "-C", SOURCE, "show",
                                           "HEAD:arch/arm64/configs/vendor/debugfs.config"]).decode()
        self.assertEqual(target.config_values(profile), {"CONFIG_PAGE_OWNER": "n", "CONFIG_DEBUG_FS": "n"})
        if VENDOR:
            script = subprocess.check_output(["git", "-C", VENDOR, "show",
                                              "HEAD:device/qcom/kernelscripts/buildkernel.sh"]).decode()
            self.assertIn('if [ ${TARGET_BUILD_VARIANT} == "user" ]', script)
            self.assertIn('configs/vendor/debugfs.config', script)

    def test_pinned_gsi_private_return_annotation_matches_parser_failure(self):
        source = subprocess.check_output(["git", "-C", SOURCE, "show",
                                          "HEAD:drivers/platform/msm/gsi/gsi.c"]).decode()
        fixed = target.gsi_return_type(source)
        self.assertEqual(source.count("__packed"), fixed.count("__packed") + 1)
        self.assertIn("EXPORT_SYMBOL(gsi_write_channel_scratch);", fixed)
        self.assertIn("union __packed gsi_channel_scratch scr;", fixed)

    def test_pinned_official_feature_values_cover_failed_link_symbols(self):
        text = subprocess.check_output(["git", "-C", SOURCE, "show", "HEAD:oplus_native_features.mk"]).decode()
        values = target.native_environment(text)
        for name in ("UFSPLUS", "UFS_SHOW_LATENCY", "PADL_STATISTICS", "PROCESS_RECLAIM",
                     "MEMLEAK_DETECT", "ADFR_KERNEL", "WIFI_ROUTERBOOST"):
            self.assertEqual(values["OPLUS_FEATURE_" + name], "yes")
        config = subprocess.check_output(["git", "-C", SOURCE, "show", "HEAD:build.config.common"]).decode()
        self.assertIn("LLVM=1", config)

    @unittest.skipUnless(VENDOR, "Pinned official vendor source not supplied")
    def test_real_vendor_prototypes_match_the_compiler_errors(self):
        target.identity(Path(VENDOR), target.VENDOR)
        for path, (signature, parameters) in target.VENDOR_PROTOTYPES.items():
            if path.startswith("techpack/"):
                name = "kernel/msm-4.19/" + path
            elif path.startswith("drivers/soc/oplus/"):
                name = "vendor/oplus/kernel/" + path.removeprefix("drivers/soc/oplus/")
            else:
                name = "vendor/oplus/kernel/touchpanel/oplus_touchscreen/touchpanel_common_driver.c"
            source = subprocess.check_output(["git", "-C", VENDOR, "show", "HEAD:" + name]).decode()
            fixed = target.strict_prototype(source, signature, parameters)
            self.assertNotEqual(fixed, source)
            self.assertIn(signature + "(" + parameters + ")", fixed)
            if "uboot_log" in path:
                self.assertIn("kthread_run(ubootback_thread_fn, NULL,", fixed)

    def test_real_vdso_makefile_has_the_reproduced_prefix_bug(self):
        source = subprocess.check_output(
            ["git", "-C", SOURCE, "show", "HEAD:arch/arm64/kernel/vdso32/Makefile"]).decode()
        fixed = target.compat_assembler(source)
        self.assertNotEqual(source, fixed)
        self.assertIn("-no-integrated-as", fixed)
        self.assertIn("--target=$(notdir $(CROSS_COMPILE_COMPAT:%-=%))", fixed)

    def test_seven_native_calls_match_pristine_official_9r(self):
        target.identity(Path(SOURCE), target.KERNEL)
        module = target.helpers(Path(LEGACY))
        for name, call in module.HOOKS.items():
            source = subprocess.check_output(["git", "-C", SOURCE, "show", "HEAD:" + name]).decode("utf-8")
            result = module.native_hooks(name, source)
            self.assertEqual(result.count(call), 1, name)
            self.assertLess(result.index("extern int " + call.split("(")[0]), result.index(call), name)

    def test_preinit_applies_to_exact_cn605_without_changing_inner_exec(self):
        module = target.helpers(Path(LEGACY))
        source = subprocess.check_output(["git", "-C", SOURCE, "show", "HEAD:fs/exec.c"]).decode()
        legacy = module.native_hooks("fs/exec.c", source)
        fixed = target.exec_preinit(legacy)
        self.assertEqual(target.exec_preinit(fixed), fixed)
        inner = source[source.index("static int __do_execve_file("):source.index("static int do_execveat_common(")]
        self.assertIn(inner, fixed)
        self.assertIn("#include <linux/fdtable.h>", fixed)
        self.assertIn("#include <linux/sched/signal.h>", fixed)
        self.assertIn("if (retval < 0 && !bprm->mm)", source)
        self.assertIn("force_sigsegv(SIGSEGV, current);", source)
        for call in ("do_execveat_common(AT_FDCWD, filename, argv, envp, 0);",
                     "do_execveat_common(fd, filename, argv, envp, flags);"):
            self.assertEqual(fixed.count(call), source.count(call))

    def test_complete_real_source_integration_requires_preinit_and_is_idempotent(self):
        target.identity(Path(SOURCE), target.KERNEL)
        module = target.helpers(Path(LEGACY))
        reference = Path(REFERENCE)
        raw = (reference / "Patches/Patch/susfs_patch_to_4.19.patch").read_bytes().replace(b"\r\n", b"\n")
        names = {name.decode() for name in re.findall(rb"^--- a/(.+)$", target.adapt_patch(raw), re.M)}
        names.update(module.HOOKS)
        names.update(("fs/namei.c", "arch/arm64/kernel/vdso32/Makefile"))
        real_identity = target.identity
        with tempfile.TemporaryDirectory() as directory:
            kernel = Path(directory)
            subprocess.run(["git", "init", "-q", str(kernel)], check=True)
            for name in names:
                path = kernel / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(subprocess.check_output(["git", "-C", SOURCE, "show", "HEAD:" + name]))

            def fixture_identity(path, expected):
                if path == kernel:
                    self.assertEqual(expected, target.KERNEL)
                else:
                    real_identity(path, expected)

            with patch.object(target, "identity", side_effect=fixture_identity):
                target.integrate(kernel, reference, Path(LEGACY))
                first = {name: (kernel / name).read_bytes() for name in names}
                target.integrate(kernel, reference, Path(LEGACY))
                self.assertEqual(first, {name: (kernel / name).read_bytes() for name in names})
                exec_path = kernel / "fs/exec.c"
                fixed = exec_path.read_text()
                exec_path.write_text(fixed.replace("__close_fd(current->files, preinit_fd);", "/* broken */"))
                with self.assertRaisesRegex(ValueError, "preinit hook"):
                    target.verify(kernel, Path(LEGACY))

    def test_complete_susfs_patch_applies_to_pristine_official_files(self):
        reference = Path(REFERENCE)
        target.identity(reference, target.REFERENCE)
        raw = (reference / "Patches/Patch/susfs_patch_to_4.19.patch").read_bytes().replace(b"\r\n", b"\n")
        adapted = target.adapt_patch(raw)
        names = re.findall(rb"^--- a/(.+)$", adapted, re.M)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            for name in names:
                name = name.decode()
                data = subprocess.check_output(["git", "-C", SOURCE, "show", "HEAD:" + name])
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            command = ["git", "-C", str(root), "apply", "--recount", "--ignore-space-change", "--ignore-whitespace"]
            subprocess.run([*command, "--check", "-"], input=adapted, check=True, capture_output=True)
            subprocess.run([*command, "-"], input=adapted, check=True, capture_output=True)
            namespace = (root / "fs/namespace.c").read_text(encoding="utf-8")
            self.assertIn("#ifdef CONFIG_OPLUS_SECURE_GUARD", namespace)
            self.assertIn("susfs_alloc_unshare_ksu_vfsmnt", namespace)
            fdinfo = (root / "fs/notify/fdinfo.c").read_text(encoding="utf-8")
            fdinfo = target.vendor_fdinfo(fdinfo)
            self.assertIn("mask, mark->ignored_mask);", fdinfo)
            self.assertNotIn("inotify_mark_user_mask(", fdinfo)
            self.assertLess(fdinfo.index("u32 mask;"), fdinfo.index("orig_flow:"))
            self.assertNotIn("u32 mask =", fdinfo)


if __name__ == "__main__":
    unittest.main()
