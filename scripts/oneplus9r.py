"""Pinned official OnePlus 9R source integration and single-boot AK3 packaging."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shlex
import ssl
import stat
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
KERNEL = "98d452cade9cddef5472fe96e878eebd5a3f61f7"
VENDOR = "9f7e39681a3a0d2696624321aa458cb088f00b5c"
ROM = "LE2100_14.0.0.605(CN01)"
PRO = "ccca6f1e2a58cd1a92f520b1ffcad8de4b21ff21"
LEGACY = "306bff362ba2fcca6baf070c77587edb186320d3"
REFERENCE = "64fdd124a5c28c2e0d0ff31ffaf870b2074811c4"
PATCH_SHA = "0b0b1f5ce1b4a9ea2fb801e619a13ebc4097f1d42deed7205376b74040bc47fd"
AK3 = "41f04bdb4ee30a44e429c2c1131d5e8bb32b15f1"
RELEASE = "4.19.157-perf+"
CN605_CERT = "oneplus9r-cn605.x509.pem"
CN605_CERT_SHA256 = "b87123371503a25b13bbc510e611d6780be1e5a9295cf8f886fb3372fb25bcfd"
PACKAGE = "35345-OnePlus9R-4.19.157-bakasupro-SUSFS-AnyKernel3.zip"
VENDOR_PROTOTYPES = {
    "techpack/display/oplus/oplus_display_panel.c": ("void __exit oplus_display_panel_exit", "void"),
    "drivers/input/touchscreen/oplus_touchscreen/touchpanel_common_driver.c": ("bool tp_boot_mode_normal", "void"),
    "drivers/soc/oplus/system/uboot_log/uboot_log.c": ("int ubootback_thread_fn", "void *data"),
}


def identity(path, expected):
    actual = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True).strip()
    if actual != expected:
        raise ValueError(f"Unexpected source revision: {path}")


def once(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f"Source context drift: {old[:90]!r}")
    return source.replace(old, new, 1)


def helpers(path):
    identity(path, LEGACY)
    spec = importlib.util.spec_from_file_location("legacy_susfs", path / "scripts/prepare_k40_susfs.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def compat_assembler(source):
    old = "CC_COMPAT_CLANG_FLAGS += --prefix=$(COMPAT_GCC_TOOLCHAIN_DIR)\n"
    new = "CC_COMPAT_CLANG_FLAGS += --prefix=$(COMPAT_GCC_TOOLCHAIN_DIR)$(notdir $(CROSS_COMPILE_COMPAT))\n"
    if new in source and old not in source:
        return source
    return once(source, old, new)


def vendor_fdinfo(source):
    declaration = "\tu32 mask;\n"
    old = "\t\tu32 mask = mark->mask & IN_ALL_EVENTS;\n"
    if declaration in source and old not in source:
        return source
    anchor = "\tstruct inotify_inode_mark *inode_mark;\n\tstruct inode *inode;\n"
    source = once(source, anchor, anchor + declaration)
    return once(source, old, "\t\tmask = mark->mask & IN_ALL_EVENTS;\n")


def strict_prototype(source, signature, parameters="void"):
    old, new = signature + "()", signature + "(" + parameters + ")"
    if new in source and old not in source:
        return source
    return once(source, old, new)


def gsi_return_type(source):
    old = "static union __packed gsi_channel_scratch __gsi_update_mhi_channel_scratch("
    new = "static union gsi_channel_scratch __gsi_update_mhi_channel_scratch("
    if new in source and old not in source:
        return source
    return once(source, old, new)


def exec_preinit(source):
    declaration = "extern int ksu_handle_execveat(int *, struct filename **, void *, void *, int *);"
    declarations = declaration + "\nextern int ksu_setup_preinit_file(struct filename **, struct user_arg_ptr *);"
    old = ("{\n#ifdef CONFIG_KSU_SUSFS\n\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n"
           "#endif\n\treturn __do_execve_file(fd, filename, argv, envp, flags, NULL);\n}")
    new = """{
#ifdef CONFIG_KSU_SUSFS
	struct filename *preinit_filename;
	char preinit_path[32];
	int preinit_fd, retval;

	ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);
	if (current->pid == 1 && fd == AT_FDCWD && flags == 0 &&
	    filename && !IS_ERR(filename) &&
	    !strcmp(filename->name, "/system/bin/init")) {
		/* The legacy exec consumes its filename even when loading fails. */
		preinit_filename = getname_kernel(filename->name);
		if (!IS_ERR(preinit_filename)) {
			preinit_fd = ksu_setup_preinit_file(&preinit_filename, &argv);
			putname(preinit_filename);
			if (preinit_fd >= 0) {
				/* Do not reuse the legacy helper's potentially unterminated name. */
				snprintf(preinit_path, sizeof(preinit_path), "/proc/self/fd/%d", preinit_fd);
				preinit_filename = getname_kernel(preinit_path);
				if (IS_ERR(preinit_filename)) {
					__close_fd(current->files, preinit_fd);
				} else {
					retval = __do_execve_file(fd, preinit_filename, argv, envp, flags, NULL);
					if (retval < 0) {
						__close_fd(current->files, preinit_fd);
						if (!signal_pending(current))
							return __do_execve_file(fd, filename, argv, envp, flags, NULL);
					}
					putname(filename);
					return retval;
				}
			}
		}
	}
#endif
	return __do_execve_file(fd, filename, argv, envp, flags, NULL);
}"""
    if "ksu_setup_preinit_file(" in source:
        if source.count(declarations) != 1 or source.count(new) != 1:
            raise ValueError("Partial or drifted OnePlus 9R preinit hook")
        return source
    return once(once(source, declaration, declarations), old, new)


def prepare_vendor(kernel):
    identity(kernel, KERNEL)
    for name, (signature, parameters) in VENDOR_PROTOTYPES.items():
        path = kernel / name
        path.write_bytes(strict_prototype(path.read_bytes().decode("utf-8"), signature, parameters).encode())
    print("ONEPLUS9R_VENDOR_PROTOTYPES=PASS strict_checks=enabled")


def adapt_patch(raw):
    if hashlib.sha256(raw).hexdigest() != PATCH_SHA:
        raise ValueError("Unexpected pinned SUSFS patch")
    sections = re.split(r"(?=^diff --git )", raw.decode(), flags=re.M)
    indexes = {}
    for index, section in enumerate(sections):
        match = re.match(r"diff --git a/(\S+) b/\1\n", section)
        if match:
            indexes[match[1]] = index
    source = sections[indexes["fs/namespace.c"]]
    guard = ("#ifdef CONFIG_OPLUS_SECURE_GUARD\n#ifdef CONFIG_OPLUS_MOUNT_BLOCK\n"
             "#ifdef CONFIG_OPLUS_KEVENT_UPLOAD\n#include <linux/oplus_kevent.h>\n"
             "#endif /* CONFIG_OPLUS_KEVENT_UPLOAD */\n#endif /* CONFIG_OPLUS_MOUNT_BLOCK */\n"
             "#endif /* CONFIG_OPLUS_SECURE_GUARD*/\n\n")
    source = once(source, ' #include "internal.h"\n \n+#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT',
                  ' #include "internal.h"\n \n' +
                  "".join(" " + line + "\n" for line in guard.splitlines()) +
                  '+#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT')
    sections[indexes["fs/namespace.c"]] = source
    source = sections[indexes["fs/proc/task_mmu.c"]]
    source = once(source, " #include <linux/ctype.h>\n+", " #include <linux/ctype.h>\n #include <linux/sched/signal.h>\n+")
    sections[indexes["fs/proc/task_mmu.c"]] = source
    source = sections[indexes["fs/notify/fdinfo.c"]]
    # The vendor tree predates inotify_mark_user_mask(). Preserve its mask ABI.
    source = source.replace("inotify_mark_user_mask(mark)", "(mark->mask & IN_ALL_EVENTS)")
    old = (' \t\tseq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:0 ",\n'
           ' \t\t\t   inode_mark->wd, inode->i_ino, inode->i_sb->s_dev,\n'
           ' \t\t\t   (mark->mask & IN_ALL_EVENTS));\n')
    new = ('\t\t/*\n\t\t * IN_ALL_EVENTS represents all of the mask bits\n'
           '\t\t * that we expose to userspace.  There is at\n'
           '\t\t * least one bit (FS_EVENT_ON_CHILD) which is\n'
           '\t\t * used only internally to the kernel.\n\t\t */\n'
           '\t\tu32 mask = mark->mask & IN_ALL_EVENTS;\n'
           '\t\tseq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x ",\n'
           '\t\t\t   inode_mark->wd, inode->i_ino, inode->i_sb->s_dev,\n'
           '\t\t\t   mask, mark->ignored_mask);\n')
    source = once(source, old, "".join(" " + line + "\n" for line in new.splitlines()))
    sections[indexes["fs/notify/fdinfo.c"]] = source
    return "".join(sections).encode()


def verify(kernel, legacy):
    module = helpers(legacy)
    for name, call in module.HOOKS.items():
        source = (kernel / name).read_text(encoding="utf-8")
        function = call.split("(")[0]
        if source.count(call) != 1 or source.index("extern int " + function) > source.index(call):
            raise ValueError(f"Native Pro hook missing or declared too late: {name}")
    source = (kernel / "fs/exec.c").read_text(encoding="utf-8")
    if exec_preinit(source) != source:
        raise ValueError("OnePlus 9R preinit hook is missing")
    if '#define SUSFS_VERSION "v2.4.0"' not in (kernel / "include/linux/susfs.h").read_text(encoding="utf-8"):
        raise ValueError("Wrong SUSFS version")
    if "static int filename_lookup(" in (kernel / "fs/namei.c").read_text(encoding="utf-8"):
        raise ValueError("Native filename API remains private")
    fdinfo = (kernel / "fs/notify/fdinfo.c").read_text(encoding="utf-8")
    if "inotify_mark_user_mask(" in fdinfo:
        raise ValueError("Unsupported vendor inotify ABI")
    if vendor_fdinfo(fdinfo) != fdinfo:
        raise ValueError("Vendor fdinfo declaration still follows the SUSFS label")
    vdso = (kernel / "arch/arm64/kernel/vdso32/Makefile").read_text(encoding="utf-8")
    if compat_assembler(vdso) != vdso:
        raise ValueError("Compat vDSO still selects an unprefixed assembler")
    print("ONEPLUS9R_NATIVE_SUSFS=PASS Pro=35345 SUSFS=v2.4.0")


def integrate(kernel, reference, legacy, *, kernel_commit=KERNEL):
    identity(kernel, kernel_commit)
    identity(reference, REFERENCE)
    module = helpers(legacy)
    vdso = kernel / "arch/arm64/kernel/vdso32/Makefile"
    vdso.write_bytes(compat_assembler(vdso.read_text(encoding="utf-8")).encode())
    if (kernel / "include/linux/susfs.h").exists():
        fdinfo = kernel / "fs/notify/fdinfo.c"
        fdinfo.write_bytes(vendor_fdinfo(fdinfo.read_text(encoding="utf-8")).encode())
        path = kernel / "fs/exec.c"
        path.write_bytes(exec_preinit(path.read_text(encoding="utf-8")).encode())
        verify(kernel, legacy)
        return
    for name in module.HOOKS:
        prepared = module.native_hooks(name, (kernel / name).read_text(encoding="utf-8"))
        if name == "fs/exec.c":
            exec_preinit(prepared)
    raw = (reference / "Patches/Patch/susfs_patch_to_4.19.patch").read_bytes().replace(b"\r\n", b"\n")
    patch = adapt_patch(raw)
    command = ["git", "-C", str(kernel), "apply", "--recount", "--ignore-space-change", "--ignore-whitespace"]
    subprocess.run([*command, "--check", "-"], input=patch, check=True)
    subprocess.run([*command, "-"], input=patch, check=True)
    fdinfo = kernel / "fs/notify/fdinfo.c"
    fdinfo.write_bytes(vendor_fdinfo(fdinfo.read_text(encoding="utf-8")).encode())
    for name in module.HOOKS:
        path = kernel / name
        prepared = module.native_hooks(name, path.read_text(encoding="utf-8"))
        if name == "fs/exec.c":
            prepared = exec_preinit(prepared)
        path.write_bytes(prepared.encode())
    path = kernel / "fs/namei.c"
    path.write_bytes(once(path.read_text(encoding="utf-8"),
                         "static int filename_lookup(int dfd, struct filename *name, unsigned flags,",
                         "int filename_lookup(int dfd, struct filename *name, unsigned flags,").encode())
    verify(kernel, legacy)


def config_values(text):
    values = {}
    for line in text.splitlines():
        match = re.fullmatch(r"(CONFIG_\w+)=(.*)|# (CONFIG_\w+) is not set", line)
        if match:
            values[match[1] or match[3]] = match[2] if match[1] else "n"
    return values


def native_environment(text):
    values = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Z][A-Z0-9_]*)=([^\x00]*)", line)
        if not match or match[1] in values:
            raise ValueError("Unexpected official native feature assignment")
        values[match[1]] = match[2]
    names = values.get("OPLUS_NATIVE_FEATURE_SET", "").split()
    if not names or any(name not in values for name in names):
        raise ValueError("Incomplete official native feature set")
    if values.get("TARGET_PRODUCT") != "kona":
        raise ValueError("Official feature set is not the fixed kona target")
    return {name: values[name] for name in ["OPLUS_NATIVE_FEATURE_SET", *names]}


def check_config(text, *, baseline=False, cn605_pro=False, sig_control=False):
    values = config_values(text)
    if baseline and cn605_pro:
        raise ValueError("Conflicting 9R profiles")
    if sig_control and not cn605_pro:
        raise ValueError("Module signature control requires the CN605 Pro profile")
    if baseline:
        required = {"CONFIG_" + name: "y" for name in (
            "MODULE_SIG", "MODULE_SIG_FORCE", "MODULE_SIG_SHA512", "SECURITY",
            "SECURITY_SELINUX", "SECCOMP")}
        required.update({"CONFIG_LOCALVERSION": '"-perf+"', "CONFIG_LOCALVERSION_AUTO": "n"})
        for key in values:
            if key.startswith(("CONFIG_KSU", "CONFIG_SUSFS", "CONFIG_KPM", "CONFIG_SUKISU")):
                required[key] = "n"
    else:
        required = config_values((ROOT / "config/oneplus9r-pro.config").read_text(encoding="utf-8"))
        if cn605_pro:
            required.update({"CONFIG_LOCALVERSION": '"-perf+"', "CONFIG_MODULE_SIG_FORCE": "n" if sig_control else "y",
                             "CONFIG_MODULE_SIG_SHA512": "y"})
    required.update({"CONFIG_" + name: "y" for name in
                     ("ARCH_KONA", "DRM_MSM", "TOUCHPANEL_OPLUS", "OPLUS_SM8250_CHARGER",
                      "QCOM_KGSL", "CNSS2", "SND_SOC", "MODULES", "MODVERSIONS")})
    required.update({"CONFIG_DEBUG_FS": "n", "CONFIG_PAGE_OWNER": "n"})
    errors = [f"{key}: expected {value}, got {values.get(key, 'n')}"
              for key, value in required.items() if values.get(key, "n") != value]
    if errors:
        raise ValueError("9R resolved config mismatch:\n" + "\n".join(errors))


def check_baseline_symbols(text):
    if not re.search(r" [Tt] start_kernel$", text, re.M):
        raise ValueError("Missing start_kernel in baseline System.map")
    if re.search(r"(?<![a-z0-9])(?:ksu|susfs|sukisu)_", text, re.I):
        raise ValueError("Unexpected third-party symbols in baseline System.map")


def cn605_certificate(pem):
    # Require exactly the public module signer from the factory CN605 Image.
    der = ssl.PEM_cert_to_DER_cert(pem)
    if (hashlib.sha256(der).hexdigest() != CN605_CERT_SHA256 or
            ssl.DER_cert_to_PEM_cert(der) != pem):
        raise ValueError("Unexpected CN605 public module certificate")
    return der


def check_cn605_runtime(text, *, sig_control=False):
    values = config_values(text)
    if values.get("CONFIG_MODULE_SIG_FORCE") != ("n" if sig_control else "y"):
        raise ValueError("Unexpected CN605 CONFIG_MODULE_SIG_FORCE")
    for option in ("SYSTEM_TRUSTED_KEYRING", "FS_ENCRYPTION",
                   "FS_ENCRYPTION_INLINE_CRYPT", "BLK_INLINE_ENCRYPTION", "F2FS_FS",
                   "SCSI_UFS_CRYPTO", "SCSI_UFS_CRYPTO_QTI", "TOUCHPANEL_SYNAPTICS_TCM_ONCELL"):
        if values.get("CONFIG_" + option) != "y":
            raise ValueError(f"Missing CN605 runtime option: CONFIG_{option}")
    if values.get("CONFIG_SYSTEM_TRUSTED_KEYS") != f'"certs/{CN605_CERT}"':
        raise ValueError("CN605 factory module signer was not selected")


def check_cn605_cert_list(image, system_map, build_der, vendor_der):
    # certs/system_certificates.S emits the generated signer followed by
    # x509_certificate_list. Check the linked list in Image, including its size.
    if not build_der or hashlib.sha256(vendor_der).hexdigest() != CN605_CERT_SHA256:
        raise ValueError("Missing or wrong CN605 certificate output")
    locations = {}
    for line in system_map.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2] in ("_text", "system_certificate_list", "system_certificate_list_size"):
            if fields[2] in locations:
                raise ValueError("Duplicate certificate layout symbol")
            locations[fields[2]] = int(fields[0], 16)
    if len(locations) != 3:
        raise ValueError("Missing CN605 certificate layout symbols")
    start = locations["system_certificate_list"] - locations["_text"]
    size_off = locations["system_certificate_list_size"] - locations["_text"]
    expected = build_der + vendor_der
    if not (0 <= start < start + len(expected) <= size_off <= len(image) - 8 and
            image[size_off:size_off+8] == len(expected).to_bytes(8, "little") and
            image[start:start+len(expected)] == expected):
        raise ValueError("Linked CN605 certificate list does not match both signers")


def audit_cn605_image(out, *, pro=False):
    system_map = (out / "System.map").read_text(encoding="utf-8")
    if pro:
        for symbol in ("start_kernel", "ksu_handle_sys_reboot", "ksu_setup_preinit_file", "susfs_init"):
            if not re.search(r" [Tt] " + symbol + r"$", system_map, re.M):
                raise ValueError("Missing 9R Pro symbol: " + symbol)
    else:
        check_baseline_symbols(system_map)
    image = (out / "arch/arm64/boot/Image").read_bytes()
    if image[56:60] != b"ARM\x64" or b"Linux version 4.19.157-perf+ " not in image:
        raise ValueError("Unexpected baseline ARM64 Image or release")
    certs = out / "certs"
    check_cn605_cert_list(image, system_map, (certs / "signing_key.x509").read_bytes(),
                          (certs / "x509_certificate_list").read_bytes())
    print(f"CN605 factory module certificate in linked Image: {CN605_CERT_SHA256}")


def audit_baseline(out):
    audit_cn605_image(out)


def package(kernel, template, legacy, dist):
    identity(template, AK3)
    identity(legacy, LEGACY)
    image = (kernel / "out/arch/arm64/boot/Image").read_bytes()
    if len(image) < 64 or image[0x38:0x3c] != b"ARM\x64":
        raise ValueError("Invalid raw ARM64 Image")
    if b"Linux version " + RELEASE.encode() + b" " not in image or b"ccca6f1e" not in image:
        raise ValueError("Wrong binary kernel release or Pro source")
    if (kernel / "out/include/config/kernel.release").read_text(encoding="utf-8").strip() != RELEASE:
        raise ValueError("Wrong generated kernel release")
    check_config((kernel / "out/.config").read_text(encoding="utf-8"))
    names = subprocess.check_output(["git", "-C", str(template), "ls-tree", "-r", "--name-only", "HEAD",
                                     "LICENSE", "META-INF", "tools"], text=True).splitlines()
    files = {name: subprocess.check_output(["git", "-C", str(template), "show", "HEAD:" + name]) for name in names}
    installer = (ROOT / "packaging/oneplus9r/anykernel.sh").read_bytes().replace(b"\r\n", b"\n")
    files.update({"Image": image, "anykernel.sh": installer})
    files["package-info.json"] = (json.dumps({
        "device_source_target": "OnePlus9R LE2100", "rom": ROM, "version": 35345, "version_name": "4.3.0",
        "kernel": "4.19.157", "kernel_release": RELEASE, "kernel_commit": KERNEL,
        "vendor_commit": VENDOR, "pro_commit": PRO, "susfs": "v2.4.0", "anykernel_commit": AK3,
        "module_sig_force": False, "module_modversions": True, "build_variant": "user",
        "kernel_sha256": hashlib.sha256(image).hexdigest(), "boot_layout": "single boot, header v2",
        "device_boot_tested": False, "vendor_module_compatibility": "not_verified",
    }, indent=2) + "\n").encode()
    files["payload.sha256"] = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                                      for name, data in sorted(files.items())).encode()
    dist.mkdir(parents=True, exist_ok=True)
    target = dist / PACKAGE
    with zipfile.ZipFile(target, "x", zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(files.items()):
            entry = zipfile.ZipInfo(name, (2026, 12, 7, 0, 0, 0))
            entry.create_system = 3
            executable = name.endswith(".sh") or name.startswith("tools/") or name.endswith("update-binary")
            entry.external_attr = (stat.S_IFREG | (0o755 if executable else 0o644)) << 16
            archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    with zipfile.ZipFile(target) as archive:
        if archive.testzip() is not None:
            raise ValueError("AK3 CRC failure")
    (dist / "SHA256SUMS").write_text(f"{hashlib.sha256(target.read_bytes()).hexdigest()}  {target.name}\n")
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("integrate", "check", "vendor", "gsi", "environment", "config", "package"))
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--legacy", type=Path)
    parser.add_argument("--ak3", type=Path)
    parser.add_argument("--dist", type=Path)
    args = parser.parse_args()
    if args.command == "integrate":
        integrate(args.kernel, args.reference, args.legacy)
    elif args.command == "check":
        verify(args.kernel, args.legacy)
    elif args.command == "config":
        check_config((args.kernel / "out/.config").read_text(encoding="utf-8"))
    elif args.command == "vendor":
        prepare_vendor(args.kernel)
    elif args.command == "gsi":
        identity(args.kernel, KERNEL)
        path = args.kernel / "drivers/platform/msm/gsi/gsi.c"
        path.write_bytes(gsi_return_type(path.read_bytes().decode("utf-8")).encode())
    elif args.command == "environment":
        identity(args.kernel, KERNEL)
        values = native_environment((args.kernel / "oplus_native_features.mk").read_text(encoding="utf-8"))
        for name, value in values.items():
            print(f"export {name}={shlex.quote(value)}")
    else:
        print(package(args.kernel, args.ak3, args.legacy, args.dist))
