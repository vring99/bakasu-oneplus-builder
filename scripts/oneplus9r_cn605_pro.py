"""Integrate the existing pinned 35345 pair on the boot-tested 9R source layout."""
import os
from pathlib import Path
import re
import subprocess
import sys

import oneplus9r as target


def check_source(pro):
    target.identity(pro, target.PRO)
    kbuild = (pro / "kernel/Kbuild").read_text(encoding="utf-8")
    if ("KSU_VERSION := 35345" not in kbuild.splitlines() or
            (pro / "kernel/VERSION").read_text().strip() != "4.3.0"):
        raise ValueError("Expected the 35345 Pro 4.3.0 checkout")


def check_compatibility(kernel, legacy, pro):
    for tool in (
        [legacy / "scripts/check_bakasu_susfs_type_keys.py", "--native",
         pro / "scripts/susfs_type_keys.py", "--file", kernel / "fs/susfs.c"],
        [pro / "scripts/susfs_context_buffer.py", "--file", kernel / "security/selinux/ss/services.c"],
    ):
        for args in ([], ["--check"]):
            subprocess.run([sys.executable, "-B", *tool, *args], check=True, cwd=kernel)


def integrate(kernel, commit):
    legacy = Path(os.environ["LEGACY_ROOT"]).resolve()
    reference = Path(os.environ["SUSFS_ROOT"]).resolve()
    pro = kernel / "KernelSU"
    check_source(pro)
    if (kernel / "drivers/kernelsu").resolve(strict=True) != (pro / "kernel").resolve(strict=True):
        raise ValueError("9R Pro driver link does not target the pinned source")
    # Apply before the r2 GNU ld compatibility patch, which shares fs/namespace.c context.
    target.integrate(kernel, reference, legacy, kernel_commit=commit)
    check_compatibility(kernel, legacy, pro)
    target.verify(kernel, legacy)


def build_objects(make, out, jobs):
    # A direct drivers/kernelsu/ build skips the 4.19 init and SELinux prerequisites.
    make(jobs, "init/version.o", "security/selinux/avc.o")
    for name in ("include/generated/compile.h", "security/selinux/flask.h", "security/selinux/av_permissions.h"):
        path = out / name
        if not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Missing generated 4.19 prerequisite: {name}")
    make(jobs, "fs/exec.o", "fs/susfs.o", "drivers/kernelsu/")


def verify_objects(out, env):
    obj = out / "fs/exec.o"
    relocations = subprocess.check_output(["llvm-objdump", "-r", str(obj)], text=True, env=env)
    if not re.search(r"R_AARCH64_CALL26\s+ksu_setup_preinit_file(?:\s|$)", relocations):
        raise ValueError("Missing linked Pro preinit call in fs/exec.o")
    runner = out / "drivers/kernelsu/preinit/runner.elf"
    if not runner.is_file() or runner.read_bytes()[:4] != b"\x7fELF":
        raise ValueError("Pro preinit runner missing from the 9R build")
    print("OnePlus 9R Pro preinit runner and call verified", flush=True)
