"""Run the pinned SUSFS type-key repair, also validating upstream's exact-key form."""
import argparse
import hashlib
from pathlib import Path
import re
import runpy


UPSTREAM_DUPLICATE = re.compile(
    r"(?m)^(?P<indent>[ \t]+)if\s*\(\s*(?P<entry>\w+)->type_value\s*==\s*type_value\s*\)\s*\{\s*"
    r"(?P<body>SUSFS_LOGE\s*\(\"secctx '%s', type_value '%u', was added before already\\n\",\s*"
    r"secctx,\s*type_value\s*\);\s*err\s*=\s*-EINVAL\s*;\s*goto\s+unlock\s*;)\s*\}"
)


def repair(native, path, check=False):
    try:
        return native["repair_file"](path, check)
    except native["UnsupportedSource"] as error:
        if str(error) != "Unrecognized SUSFS exact duplicate comparison":
            raise
        original = path.read_bytes()
        source = original.decode("utf8")
        start, end, insert = native["_function"](source, "susfs_add_sus_type", "int")
        matches = list(UPSTREAM_DUPLICATE.finditer(insert))
        if len(matches) != 1:
            raise
        match = matches[0]
        indent, entry, body = (match[k] for k in ("indent", "entry", "body"))
        replacement = f"{indent}if ({entry}->type_value != type_value)\n{indent}\tcontinue;\n{indent}{body}"
        normalized = (source[:start] + insert[:match.start()] + replacement
                      + insert[match.end():] + source[end:])
        # The alternate form is validated in memory only; the native checker
        # must accept all other insertion, publication, and lookup assertions.
        validated, status = native["repair_source"](normalized)
        if status != "already_fixed" or validated != normalized:
            raise
        digest = hashlib.sha256(original).hexdigest()
        return {"status": "already_fixed_upstream", "file": str(path),
                "sha256_before": digest, "sha256_after": digest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--file", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    native = runpy.run_path(str(args.native))
    try:
        result = repair(native, args.file, args.check)
    except (OSError, UnicodeError, native["UnsupportedSource"]) as error:
        parser.exit(1, f"SUSFS_TYPE_KEYS_ERROR: {error}\n")
    print("SUSFS_TYPE_KEYS=" + result["status"])
    print("SUSFS_TYPE_KEYS_SHA256=" + result["sha256_after"])


if __name__ == "__main__":
    main()
