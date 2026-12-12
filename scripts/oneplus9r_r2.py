"""Pinned OnePlus 9R CN605 build shared by the clean and Pro jobs."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys

import oneplus9r as target

REFERENCE = "6b5dab134488e8dd2ad3a3124ec190615ada1951"
KERNEL = "b339700f85cb393563c802733bc39cca2617190c"
VENDOR = "aa8395c52848104591110306e9cb5cdb4ce55a7a"
FACTORY = "727b44489610074bf427aed35a8641a3f05241f582da9f26559a14147e46c887"
PROFILE = "devices/oneplus-9r.json"
STOCK = "configs/stock/oneplus-9r/coloros.config"
PEM = "compat/module-certificates/oneplus-9r/coloros-0.pem"
PROTOCOL = "compat/sm8250/oneplus-9r/"
IMPORTS = target.ROOT / "config/oneplus9r-cn605-module-imports.tsv"
PINS = {
    PROFILE: "6854e631fd1c7dfa838a88bfba472bb896f58754ab3c207cd66f8d144c4f99d0",
    STOCK: "b1f3d71e3f38ed7b2bcd35ef7ecc474f949fba7593efd2f4109bb6be5d7cc5d9",
    PEM: "4d5c9852ea4b595f3a98540fb87d8303071db62cdd9d930ccba8eb085335857c",
    "patches/vendor-oneplus-9r.patch": "60f90a7eab966d57be55a273f23826274b9534a5e24f11233c0fa7b2bfb51af1",
    "patches/compat-sm8250.patch": "6417d260321e3b6ed64c91c669a4c133cec6c23e5d25c1d51df60ab72c4a1222",
    "scripts/project.py": "9aa89547155c32d4e1a92e0cc2f7b12687b6cf1a4439ec8bf14e04ac08ff6a17",
    "scripts/prepare_protocol.py": "11f2fdad2cb3b600b66bc140302bb3607e19390bb7775b5972a8026bd1ce9091",
    PROTOCOL + "netlink_msg.proto": "0f92b39829b2c21ecfd724e707293ddcf0b8a3d1e6d306360c78db15759710cb",
    PROTOCOL + "protocol-reflection.json": "2b4462b38223232e5d0d0d2ba80aa2f850b0ea9989bc43490412c73bb3643365",
}
ARGS = ("ARCH=arm64", "SUBARCH=arm64", "CC=clang", "LD=aarch64-linux-gnu-ld", "AR=llvm-ar",
        "NM=llvm-nm", "OBJCOPY=aarch64-linux-gnu-objcopy", "OBJDUMP=llvm-objdump", "STRIP=llvm-strip",
        "CLANG_TRIPLE=aarch64-linux-gnu-", "CROSS_COMPILE=aarch64-linux-gnu-",
        "CROSS_COMPILE_ARM32=arm-linux-gnueabi-", "KCFLAGS=-gdwarf-4", "BRAND_SHOW_FLAG=oneplus",
        "LOCALVERSION=")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify_reference(ref):
    for name, expected in PINS.items():
        if digest((ref / name).read_bytes()) != expected:
            raise ValueError(f"r2 source drift: {name}")
    data = json.loads((ref / PROFILE).read_bytes())
    rom = data["firmware"]["coloros"]
    if (data["id"], data["platform"], data["kernel"]["commit"], data["vendor"]["commit"],
        rom["build_id"], rom["layout"], rom["stock_boot_sha256"], rom["config_sha256"]) != (
            "oneplus-9r", "sm8250", KERNEL, VENDOR, target.ROM, "a-only", FACTORY, PINS[STOCK]):
        raise ValueError("Wrong r2 firmware or source pair")
    pem = (target.ROOT / "config" / target.CN605_CERT).read_text(encoding="ascii")
    if target.cn605_certificate(pem) != ssl.PEM_cert_to_DER_cert((ref / PEM).read_text(encoding="ascii")):
        raise ValueError("Reference and local factory module signer differ")
    proto = json.loads((ref / PROTOCOL / "protocol-reflection.json").read_bytes())
    if proto["stock_boot_sha256"] != FACTORY or len(proto["messages"]) != 27:
        raise ValueError("Wrong CN605 protocol metadata")
    return pem


def stock_config(ref):
    text = (ref / STOCK).read_text(encoding="utf-8")
    text = target.once(text, 'CONFIG_LOCALVERSION="-perf"\n', 'CONFIG_LOCALVERSION="-perf+"\n')
    return target.once(text, 'CONFIG_SYSTEM_TRUSTED_KEYS=""\n',
                       f'CONFIG_SYSTEM_TRUSTED_KEYS="certs/{target.CN605_CERT}"\n')


SIG_CONTROL_BRANCH = "codex/oneplus9r-cn605-pro-sig-control"
PRO04_CONFIG_SHA256 = "bcb86fe63eaa5528ff4e080bf1a914b913b455925c8b6ebaeb83ae0145032b0b"
FORCE_ON = "CONFIG_MODULE_SIG_FORCE=y\n"
FORCE_OFF = "# CONFIG_MODULE_SIG_FORCE is not set\n"


def signature_control(text):
    return target.once(text, FORCE_ON, FORCE_OFF)


def runtime_check(text, *, pro=False, sig_control=False):
    target.check_config(text, baseline=not pro, cn605_pro=pro, sig_control=sig_control)
    target.check_cn605_runtime(text, sig_control=sig_control)
    if sig_control:
        restored = target.once(text, FORCE_OFF, FORCE_ON)
        if digest(restored.encode()) != PRO04_CONFIG_SHA256:
            raise ValueError("Additional config changes relative to 9R Pro run 49011333171")
    values = target.config_values(text)
    for name in ("LD_IS_LLD", "RELR", "TOOLS_SUPPORT_RELR", "COMPAT_VDSO", "GENERIC_COMPAT_VDSO",
                 "MSM_IDLE_STATS", "BALANCE_ANON_FILE_RECLAIM"):
        if values.get("CONFIG_" + name, "n") != "n":
            raise ValueError(f"Unexpected r2 runtime setting: {name}")
    if values.get("CONFIG_CLANG_VERSION") != "140000":
        raise ValueError("Expected Ubuntu Clang 14.0.0")


def check_imports(symvers):
    # Resolve the 41-module inventory against independently extracted factory CRCs.
    data = IMPORTS.read_bytes().replace(b"\r\n", b"\n")
    if digest(data) != "be07fc463768070c553206514b0ef43ce777a984a560f2e26b3f4010110b58e8":
        raise ValueError("Wrong CN605 import inventory")
    required = {key: crc for crc, key in (row.split() for row in data.decode("ascii").splitlines())}
    actual = {}
    for line in symvers.splitlines():
        crc, name, *_ = line.split()
        if name in actual:
            raise ValueError(f"Duplicate exported symbol: {name}")
        actual[name] = crc
    errors = [name for name, crc in required.items() if actual.get(name) != crc]
    if len(required) != 976 or errors:
        raise ValueError(f"CN605 imported symbol CRC mismatch: {errors[:25]}")
    return len(required)


def apply_compatibility(kernel, vendor, ref):
    # Use the real genksyms result for GSI. Do not install r2's fallback zero CRC.
    compat = (ref / "patches/compat-sm8250.patch").read_bytes()
    begin = compat.index(b"@@ -23,6 +24,9 @@")
    end = compat.index(b"@@ -261,9 +265,6 @@", begin)
    compat = compat[:begin] + compat[end:].replace(b"@@ -261,9 +265,6 @@", b"@@ -261,9 +262,6 @@", 1)
    patches = [(vendor, (ref / "patches/vendor-oneplus-9r.patch").read_bytes()), (kernel, compat)]
    for options in (["--check"], []):
        for directory, patch in patches:
            subprocess.run(["git", "apply", *options, "-"], cwd=directory, input=patch, check=True)


def pro_config(base):
    # Import only Pro options. The old signing policy and release suffix do not apply to CN605.
    fragment = (target.ROOT / "config/oneplus9r-pro.config").read_text(encoding="utf-8")
    selected = [line for line in fragment.splitlines()
                if line.removeprefix("# ").startswith(("CONFIG_KSU", "CONFIG_KPM"))]
    if any(k.startswith(("CONFIG_KSU", "CONFIG_KPM")) for k in target.config_values(base)):
        raise ValueError("Expected an unmodified CN605 stock configuration")
    config = base.rstrip("\n") + "\n" + "\n".join(selected) + "\n"
    target.check_config(config, cn605_pro=True)
    target.check_cn605_runtime(config)
    return config


def install_inputs(kernel, vendor, ref, *, pro=False, sig_control=False):
    if sig_control and not pro:
        raise ValueError("Signature control is scoped to 9R Pro")
    pem = verify_reference(ref)
    forbidden = ("include/linux/susfs.h", "fs/susfs.c", "out", ".scmversion", "certs/" + target.CN605_CERT)
    for name in forbidden + (() if pro else ("KernelSU", "drivers/kernelsu")):
        if (kernel / name).exists() or (kernel / name).is_symlink():
            raise ValueError(f"Fresh kernel tree required: {name}")
    config = stock_config(ref)
    if pro:
        from oneplus9r_cn605_pro import integrate
        integrate(kernel, KERNEL)
        config = pro_config(config)
        if sig_control:
            config = signature_control(config)
    apply_compatibility(kernel, vendor, ref)
    (kernel / "certs" / target.CN605_CERT).write_bytes(pem.encode("ascii"))
    (kernel / ".scmversion").write_bytes(b"")
    (kernel / "out").mkdir()
    (kernel / "out/.config").write_bytes(config.encode())
    features = (kernel / "oplus_native_features.mk").read_bytes()
    if digest(features) != "f19bfd5c01aad71726f6f58e43e3fb39de1d010949b88bae0fd7939bfb41a277":
        raise ValueError("Unexpected vendor make environment")
    return target.native_environment(features.decode())


def build():
    profile = os.environ.get("ONEPLUS9R_PROFILE")
    if os.environ.get("GITHUB_ACTIONS") != "true" or profile not in ("cn605", "cn605-pro", "cn605-pro-sig-control"):
        raise SystemExit("This target builds only on the isolated CN605 Actions runner")
    sig_control = profile == "cn605-pro-sig-control"
    pro = profile in ("cn605-pro", "cn605-pro-sig-control")
    pro_branch = SIG_CONTROL_BRANCH if sig_control else "codex/oneplus9r-cn605-pro"
    if pro and os.environ.get("GITHUB_REF") != "refs/heads/" + pro_branch:
        raise SystemExit("CN605 Pro requires the dedicated 9R Pro branch")
    kernel, vendor, ref, dist = (Path(os.environ[k]).resolve() for k in
                                 ("KERNEL_ROOT", "VENDOR_ROOT", "R2_ROOT", "DIST_ROOT"))
    for path, commit in ((kernel, KERNEL), (vendor, VENDOR), (ref, REFERENCE)):
        target.identity(path, commit)
    features = install_inputs(kernel, vendor, ref, pro=pro, sig_control=sig_control)
    env = dict(os.environ, **features)
    env.pop("LLVM", None)
    env["PATH"] = "/usr/lib/llvm-14/bin:" + env["PATH"]
    compiler, linker = [subprocess.check_output([tool, "--version"], env=env, text=True).splitlines()[0]
                        for tool in ("clang", "aarch64-linux-gnu-ld")]
    if "clang version 14.0.0" not in compiler or not linker.startswith("GNU ld ") or "2.38" not in linker:
        raise ValueError(f"Unexpected toolchain: {compiler}, {linker}")
    print(compiler, linker, flush=True)
    # Only the pinned protocol generator is used. Neither upstream build.py nor its SU patches run.
    subprocess.run([sys.executable, "-I", "-B", "-c",
                    "import sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); "
                    "from prepare_protocol import prepare; from project import device; "
                    "print(prepare(Path(sys.argv[2]),device('oneplus-9r')))",
                    str(ref / "scripts"), str(vendor)], check=True, env=env)
    workspace = kernel.parents[1]
    for tree in ("vendor", "device"):
        (workspace / tree).symlink_to(vendor / tree, target_is_directory=True)
    shutil.copytree(vendor / "kernel/msm-4.19/techpack", kernel / "techpack", symlinks=True, dirs_exist_ok=True)
    for path in ("drivers/input/touchscreen/oplus_touchscreen", "techpack/display", "net/oplus_modules/data_module"):
        if not (kernel / path).is_dir():
            raise ValueError(f"Missing source overlay: {path}")
    out = kernel / "out"

    def make(*args):
        subprocess.run(["make", "-C", str(kernel), "O=" + str(out), *ARGS, *args], check=True, env=env)

    make("olddefconfig")
    runtime_check((out / ".config").read_text(), pro=pro, sig_control=sig_control)
    gsi = kernel / "drivers/platform/msm/gsi/gsi.c"
    obj = out / "drivers/platform/msm/gsi/gsi.o"

    def gsi_text(name):
        make("KBUILD_SYMTYPES=1", "drivers/platform/msm/gsi/gsi.o")
        path = Path(env["RUNNER_TEMP"]) / ("cn605-" + name + ".text")
        subprocess.run(["llvm-objcopy", "-O", "binary", "--only-section=.text", str(obj), str(path)],
                       env=env, check=True)
        return path.read_bytes()

    before = gsi_text("before")
    gsi.write_bytes(target.gsi_return_type(gsi.read_bytes().decode()).encode())
    if not before or before != gsi_text("after"):
        raise ValueError("GSI compatibility edit changed executable instructions")
    nm = subprocess.check_output(["llvm-nm", str(obj)], env=env, text=True)
    if not re.search(r" [Aa] __crc_gsi_write_channel_scratch$", nm, re.M):
        raise ValueError("Missing real GSI symbol version")
    make("-j" + str(os.cpu_count() or 2), "KBUILD_SYMTYPES=1", "net/oplus_modules/data_module/")
    if pro:
        from oneplus9r_cn605_pro import build_objects, verify_objects
        build_objects(make, out, "-j" + str(os.cpu_count() or 2))
        verify_objects(out, env)
    make("-j" + str(os.cpu_count() or 2), "Image")
    release = (out / "include/config/kernel.release").read_text().strip()
    if release != target.RELEASE:
        raise ValueError(f"Unexpected kernelrelease {release}")
    runtime_check((out / ".config").read_text(), pro=pro, sig_control=sig_control)
    target.audit_cn605_image(out, pro=pro)
    count = check_imports((out / "Module.symvers").read_text())
    dist.mkdir(parents=True, exist_ok=False)
    for src, dst in (("arch/arm64/boot/Image", "Image"), (".config", "resolved.config"),
                     ("System.map", "System.map"), ("Module.symvers", "Module.symvers")):
        shutil.copyfile(out / src, dist / dst)
    record = dict(device="LE2100", firmware=target.ROM, kernel=KERNEL, vendor=VENDOR, reference=REFERENCE,
                  release=release, compiler=compiler, linker=linker, make_args=ARGS, stock_boot_sha256=FACTORY,
                  stock_config_sha256=PINS[STOCK], verified_import_crcs=count, module_sig_force=not sig_control,
                  linked_factory_certificate_sha256=target.CN605_CERT_SHA256, gsi_text_sha256=digest(before),
                  protocol_messages=27, integration="clean control", device_tested=False, boot_packaged=False,
                  module_loading_tested=False)
    if pro:
        subprocess.run(["git", "-C", str(kernel / "KernelSU"), "diff", "--exit-code", "--quiet",
                        "HEAD", "--", "kernel"], check=True)
        record.update(integration="BakaSU Pro 4.3.0 / 35345 + SUSFS 2.4.0",
                      pro_commit=target.PRO, legacy_commit=target.LEGACY, susfs_reference=target.REFERENCE,
                      susfs_patch_sha256=target.PATCH_SHA, preinit_call_verified=True,
                      control_run=49007348398)
    if sig_control:
        record.update(compared_with_pro_run=49011333171, pro04_config_sha256=PRO04_CONFIG_SHA256,
                      only_changed_option="CONFIG_MODULE_SIG_FORCE", module_sig=True)
    (dist / "build.json").write_text(json.dumps(record, indent=2) + "\n")
    sums = "".join(f"{digest(p.read_bytes())}  {p.name}\n" for p in sorted(dist.iterdir()))
    (dist / "SHA256SUMS").write_text(sums)
    print(json.dumps(record))


if __name__ == "__main__":
    build()
