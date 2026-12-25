# FUSE Unicode compatibility

The native FUSE repair, lower-filesystem policy, process selection and ELF readers
are adapted from https://github.com/a13e300/FuseFixer and the existing filesystem-aware implementation
in E:/project-java/FuseFixer, based on upstream revision 3574975.

HMA integrates the repair through its own Zygisk entry. Name normalization follows
observed lower-directory behavior. Node creation, child lookup, rename, package
ownership, application access, BPF backing and FUSE path equality share that policy.

The integration includes an HMA-FUSE log of actual hook installation. Existing
limits around kernel dentry display names still require device verification.

The repair is linked into the existing native Zygisk entry and packaged alongside
the existing UID-policy KO and Java backend. Only MediaProvider retains the
Runtime.nativeLoad observer and native callbacks. Ordinary applications continue
through the existing UID-policy setup and release the module library.

Unknown, inaccessible and malformed UTF-8 paths retain their original bytes.
Normalization never invents a missing file or changes a component into a path
separator, an empty component, '.' or '..'. It does not replace kernel Unicode
tables or the hashes of existing directory entries.

Dobby is pinned to the LSPosed/Dobby source archive at commit
c1da0315d7a2069bde2ab432e45d4ab6df91237a, SHA-256
01f43f6fae12dab056aa6b9675ebd0b42b39cd1d1572c4922b7f9e400bb31c11.
Its Apache 2.0 license is included in the module at licenses/Dobby.txt.
The imported XZ decompressor retains its public-domain notices.
