"""Verify the actual private source selected by the 35365 builders."""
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
PIN = "3d2a9ac4a49c48cdeba78d50083d23cbf3e74759"


class CheckoutBranchTests(unittest.TestCase):
    def test_new_pin_uses_its_published_branch_without_changing_legacy_pins(self):
        source = (ROOT / "scripts/checkout_bakasu.sh").read_text(encoding="utf-8")
        self.assertIn("source_branch=codex/build-35233", source)
        self.assertIn(PIN + ") source_branch=codex/native-patch-auth ;;", source)
        self.assertIn('git clone --branch "$source_branch" --single-branch', source)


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
            self.assertIn("35365) commit=" + PIN + " ;;", selector, name)
        self.assertRegex(self.source("kernel/Kbuild").decode(), r"(?m)^KSU_VERSION := 35365$")
        self.assertEqual(self.source("kernel/VERSION").strip(), b"4.3.0")
        self.assertRegex(self.source("manager/build.gradle.kts").decode(),
                         r'(?m)^extra\["managerVersionCode"\] = 35365$')
        self.assertIn(b"const MAINTENANCE_VERSION_CODE: u32 = 35365;",
                      self.source("userspace/ksud/build.rs"))

    def test_kernel_certificate_matches_release_public_certificate(self):
        header = self.source("kernel/manager/manager_sign.h").decode()
        size = int(re.search(r"#define EXPECTED_SIZE_BAKASU\s+(\S+)", header)[1], 0)
        digest = re.search(r'#define EXPECTED_HASH_BAKASU\s+"([0-9a-f]{64})"', header)[1]
        certificate = self.source("docs/private-manager-cert.der")
        self.assertEqual(len(certificate), size)
        self.assertEqual(hashlib.sha256(certificate).hexdigest(), digest)
        self.assertEqual(size, 980)
        self.assertEqual(digest, 'cb2298a6fa55b2026548e0fcf409548df95ee676680fa9ac463ed6a23ca3205b')
        legacy = self.source("docs/legacy-manager-cert.der")
        self.assertEqual(len(legacy), 826)
        self.assertEqual(hashlib.sha256(legacy).hexdigest(), '4467a1d3c7ca99f505643f8a60ef5d98ebb08cc6bf043c82be4f668ffc737e0b')

    def test_both_get_info_paths_report_current_manager_identity(self):
        self.assertIn(b'KSU_GET_INFO_FLAG_CURRENT_MANAGER_CERT, (1U << 29)',
                      self.source('uapi/supercall.h'))
        dispatch = self.source('kernel/supercall/dispatch.c')
        self.assertEqual(dispatch.count(b'cmd.flags |= KSU_GET_INFO_FLAG_CURRENT_MANAGER_CERT;'), 2)


    def test_selected_source_preserves_native_uid_priority_aggregates(self):
        query = self.source("kernel/feature/proc_app_query.c").decode()
        self.assertRegex(query, r"if \(which == PRIO_USER\)\s+return false;")
        fixture = self.source("scripts/tests/fixtures/proc_app_query.c").decode()
        for expression in ("PRIO_USER, 10000, 0) == 40",
                           "PRIO_USER, 10000, 0) == -EPERM",
                           "PRIO_USER, 9999, 0) == -ESRCH"):
            self.assertIn(expression, fixture)


if __name__ == "__main__":
    unittest.main()
