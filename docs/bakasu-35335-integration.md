# BakaSU Pro 35335 build integration

- Source: `vring99/BakaSU@1699d9e145d32ad3f6ea3a7339137ea3c4a190c7`.
- Release: 4.3.0 / 35335. The workflow reads the fixed kernel version from
  Kbuild. Existing version pins, defaults, matrix rows and package names are
  unchanged.
- The private source check verifies the two proc translation units are included
  by Kbuild and runs the scoped-LSM and proc-policy C fixtures from the pinned tree.

The original 6.1 run rejected the upstream SUSFS exact-key implementation
present at `8bd87bb255a16577271e22ac14fa78828fdd07e0`. The builder accepts its
positive duplicate guard only when the pinned validator also accepts all
remaining assertions. This extra check is in memory only: the upstream C
bytes, native context-buffer repair, and Pro source pin stay unchanged.
