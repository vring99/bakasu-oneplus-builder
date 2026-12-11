"""Verify the actual private source selected by the 35355 builders."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github/workflows"
BUILDERS = ("build.yml", "build-make.yml") if (WF / "build.yml").exists() else (
    "Build Kernel OnePlus.yml", "build-kernel-original-make.yml")
PIN = "e0013c7274449a86d09b3f31bffd220fe11e00ec"


@unittest.skipUnless(os.environ.get("BAKASU_PRO_TEST_SOURCE"), "private source not supplied")
class ReleaseSourceTests(unittest.TestCase):
    def source(self, path):
        return subprocess.check_output([
            "git", "-C", os.environ["BAKASU_PRO_TEST_SOURCE"], "show", PIN + ":" + path])

    def test_selected_source_has_one_release_version(self):
        for name in BUILDERS:
            workflow = yaml.safe_load((WF / name).read_text(encoding="utf-8"))
            steps = next(iter(workflow["jobs"].values()))["steps"]
            selector = next(s["run"] for s in steps if s.get("id") == "bakasu_version")
            self.assertIn("35355) commit=" + PIN + " ;;", selector, name)
        self.assertRegex(self.source("kernel/Kbuild").decode(), r"(?m)^KSU_VERSION := 35355$")
        self.assertEqual(self.source("kernel/VERSION").strip(), b"4.3.0")
        self.assertRegex(self.source("manager/build.gradle.kts").decode(),
                         r'(?m)^extra\["managerVersionCode"\] = 35355$')
        self.assertIn(b"const MAINTENANCE_VERSION_CODE: u32 = 35355;",
                      self.source("userspace/ksud/build.rs"))

    def test_kernel_certificate_matches_release_public_certificate(self):
        header = self.source("kernel/manager/manager_sign.h").decode()
        size = int(re.search(r"#define EXPECTED_SIZE_BAKASU\s+(\S+)", header)[1], 0)
        digest = re.search(r'#define EXPECTED_HASH_BAKASU\s+"([0-9a-f]{64})"', header)[1]
        certificate = self.source("docs/private-manager-cert.der")
        self.assertEqual(len(certificate), size)
        self.assertEqual(hashlib.sha256(certificate).hexdigest(), digest)


if __name__ == "__main__":
    unittest.main()
