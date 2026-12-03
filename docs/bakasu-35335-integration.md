# BakaSU Pro 35335 build integration

- Source: `vring99/BakaSU@1699d9e145d32ad3f6ea3a7339137ea3c4a190c7`.
- Release: 4.3.0 / 35335. The workflow reads the fixed kernel version from
  Kbuild. Existing version pins, defaults, matrix rows and package names are
  unchanged.
- The private source check verifies the two proc translation units are included
  by Kbuild and runs the scoped-LSM and proc-policy C fixtures from the pinned tree.
