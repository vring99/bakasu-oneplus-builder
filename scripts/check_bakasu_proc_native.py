"""Verify that the fixed Pro source has already integrated both native hooks."""

from pathlib import Path
import runpy
import sys


root = Path(sys.argv[1])
transform = runpy.run_path(str(root / "KernelSU/kernel/tools/prepare_proc_native.py"))["transform"]
source = (root / "common/security/security.c").read_bytes().decode("utf-8")
original = transform(source, cleanup=True)
if original == source or transform(original) != source:
    sys.exit("BakaSU native proc integration incomplete")
print("BakaSU native proc integration verified")
