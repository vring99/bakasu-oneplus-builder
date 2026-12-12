"""Complete partial GNU-option hunks and preserve fully patched argv parsers."""

from pathlib import Path
import re
import sys


FLAG = "ksu_susfs_symbol_hide"
OPTION = "ksu-susfs-symbol-hide"


def transform(source):
    if FLAG not in source:
        return source
    if "ksu_susfs_prefixes[]" not in source or not re.search(
            r"if\s*\(\s*ksu_susfs_symbol_hide\s*\)", source):
        raise ValueError("Incomplete or unrecognized SUSFS kallsyms filter")
    declaration = re.findall(r"(?m)^static int ksu_susfs_symbol_hide\s*;", source)
    if len(declaration) > 1:
        raise ValueError("Duplicate SUSFS kallsyms declaration")
    if not declaration:
        anchor = "static void usage(void)\n"
        if source.count(anchor) != 1:
            raise ValueError("Unknown kallsyms usage declaration")
        source = source.replace(anchor, f"static int {FLAG};\n\n" + anchor, 1)
    option = re.findall(
        r'\{"ksu-susfs-symbol-hide",\s*no_argument,\s*&ksu_susfs_symbol_hide,\s*1\}',
        source)
    option.extend(re.findall(
        r'else if \(strcmp\(argv\[i\], "--ksu-susfs-symbol-hide"\) == 0\)\s*'
        r'ksu_susfs_symbol_hide = 1;', source))
    if len(option) > 1:
        raise ValueError("Duplicate SUSFS kallsyms option")
    if not option:
        if source.count('"' + OPTION + '"'):
            raise ValueError("Unknown SUSFS kallsyms option signature")
        anchor = re.search(
            r'(?m)^([ \t]*)\{"base-relative",\s*no_argument,\s*&base_relative,\s*1\},\n',
            source)
        if anchor is None:
            raise ValueError("Unknown kallsyms long-options table")
        row = anchor[1] + '{"ksu-susfs-symbol-hide", no_argument, &ksu_susfs_symbol_hide, 1},\n'
        source = source[:anchor.end()] + row + source[anchor.end():]
    if "[--ksu-susfs-symbol-hide]" not in source:
        if source.count("[--base-relative]") != 1:
            raise ValueError("Unknown kallsyms help text")
        source = source.replace("[--base-relative]", "[--base-relative] [--ksu-susfs-symbol-hide]", 1)
    return source


def repair(root):
    path = root / "scripts/kallsyms.c"
    if not path.is_file():
        raise ValueError("Missing kernel scripts/kallsyms.c")
    original = path.read_bytes()
    result = transform(original.decode("utf8")).encode("utf8")
    if result != original:
        path.write_bytes(result)
    return result != original


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2:
            raise ValueError("Usage: susfs_kallsyms.py KERNEL_SOURCE_DIR")
        print("SUSFS kallsyms integration completed:", int(repair(Path(sys.argv[1]))))
    except (OSError, ValueError) as error:
        sys.exit(f"::error::{error}")
