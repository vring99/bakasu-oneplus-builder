# Legacy argv-parser regression

`kallsyms-5.15.137.c` is the unchanged `scripts/kallsyms.c` from Android common
commit `60fb7be187dac1a1d29b07a9cf08e7e3a967fa75`. The file at the failed
5.15.206 commit `a6d66d70c2922a60acb018fce92de8b3a60741ef` is byte-identical.

`susfs-kallsyms-5.15.patch` is only the kallsyms section from the official
`gki-android13-5.15` SUSFS patch at
`5ce1171a03e2a165515e119222ad8f22f6d3046b`.

Both retain their upstream licensing. The test replays the real patch, then
requires the repair helper to preserve the complete argv parser byte-for-byte.
Linux CI compiles that result and checks both symbol-filter modes.
