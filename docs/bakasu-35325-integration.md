# BakaSU Pro 35325 source integration

The GKI and OnePlus builders select private BakaSU commit
`ddc06daf026867e537a3c8d532f1223d5b3cc920` for release `35325` / `4.3.0`.
This is also the source of the released Tencent PAD ARM64 manager.

The two GKI builders and both OnePlus builders preserve the native source.
The GKI 5.10, 5.15, 6.1, 6.6, 6.12 and 6.18 entry points, the custom GKI
entry point, and the OnePlus MTK/Snapdragon entry points accept `35325`.
Existing defaults, matrices, packaging flags and historical release pins are
preserved. The custom entry point does not fetch the legacy 35275 manager
when 35315 or 35325 is selected.

The source-check workflow now verifies the exact 35325 checkout, kernel
version, manager version, daemon version and kernel/driver integration link.
The local source regression also compares the kernel certificate constants
with the public release certificate. No signing secret is exported.

GKI and LKM use the AVC implementation and feature protocol from the same
BakaSU commit. AU 1.2.0 / stable 1.1.3 compatibility remains in the separate
AU packages; this integration does not install AU or change its settings.
The existing native SUSFS repairs continue to apply to 35325 through the
version >=35285 gate, with the existing 6.18 exclusions preserved.

Validation on 2026-12-02: GKI integration suite 21 passed / 1 conditional
skip; OnePlus integration suite 19 passed / 3 fixture-related skips;
shared BakaSU export, signature, release-version and GKI init/SID C fixtures
10 passed. These are source and host-fixture checks, not a GKI image build
or device boot validation. No full kernel matrix was dispatched.
