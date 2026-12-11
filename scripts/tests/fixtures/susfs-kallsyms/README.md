# Upstream SUSFS Partial-Hunk Regression

- Kernel source: android.googlesource.com/kernel/common
- Kernel revision: 0d89215310919593150f0ef047f9fd9902e02bc7 (6.1.25).
- File: scripts/kallsyms.c, unchanged upstream source.
- SUSFS source: gitlab.com/simonpunk/susfs4ksu.
- SUSFS revision: 84b95fd9aa1e653a8a876ccfb7ef47cff4e47586.
- Patch: only scripts/kallsyms.c from
  kernel_patches/50_add_susfs_in_gki-android14-6.1.patch.
- Observed job: 149765127270, run 48720399724.

The original source has no lto_clang option. Upstream hunks 1 and 4 therefore
reject, leaving the symbol filter but omitting its declaration and CLI option.
The test reproduces that exact partial patch, compiles the failing host tool,
repairs it and checks disabled/enabled filtering. These are host-tool tests,
not a local Android kernel build or a device boot test.
