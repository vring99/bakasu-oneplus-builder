#!/usr/bin/env python3
"""Apply upstream's narrow exclusion of unavailable Android test-harness prebuilts."""

import argparse
from pathlib import Path
import xml.etree.ElementTree as ET


TARGETS = {"oneplus_15", "oneplus_15t", "oneplus_pad_4", "oneplus_pad_3_pro"}
UPSTREAM = "refs/heads/ks-kernel.lnx.5.0.r3-rel"
PROJECTS = {
    "kernel_platform/prebuilts/asuite": {
        "path": "kernel_platform/prebuilts/asuite",
        "revisions": {"4d7c778e792fbb56ced787158817ba1f17c68f3e"},
    },
    "kernel_platform/tools/tradefederation/prebuilts": {
        "path": "kernel_platform/prebuilts/tradefed",
        "revisions": {"1af373e4210e3eacf056c56182140d3ef0a22379",
                      "a83f36883e31fd4114c0aa42e39a98ae6636d092"},
    },
}


def prepare(path, target):
    if target not in TARGETS:
        return 0
    path = Path(path)
    tree = ET.parse(path)
    root = tree.getroot()
    if root.tag != "manifest":
        raise ValueError("Expected a repo manifest")
    removed = []
    for node in root.findall("project"):
        known = PROJECTS.get(node.get("name"))
        if not known or node.get("upstream") != UPSTREAM:
            continue
        if (node.get("remote") != "clo-la" or node.get("path") != known["path"] or
                node.get("revision") not in known["revisions"] or len(node)):
            raise ValueError("Unexpected SM8850 test-tool project; review instead of dropping it")
        removed.append(node)
    if len({n.get("name") for n in removed}) != len(removed):
        raise ValueError("Duplicate test-tool project")
    for node in removed:
        root.remove(node)
    if removed:
        tree.write(path, encoding="utf-8", xml_declaration=True)
    print(f"SM8850 upstream test-tool exclusions: {len(removed)}; kernel/vendor revisions unchanged")
    return len(removed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--target", required=True)
    args = parser.parse_args()
    prepare(args.manifest, args.target)
