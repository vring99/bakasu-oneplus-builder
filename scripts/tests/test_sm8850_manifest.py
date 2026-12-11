"""Keep upstream's manifest repair scoped to two known test-tool entries."""

from pathlib import Path
import runpy
import tempfile
import unittest
import xml.etree.ElementTree as ET

import yaml


ROOT = Path(__file__).resolve().parents[2]
MODULE = runpy.run_path(str(ROOT / "scripts/prepare_sm8850_manifest.py"))
PREPARE = MODULE["prepare"]
SOURCE = """<?xml version="1.0"?>
<manifest>
  <remote fetch="https://git.codelinaro.org/clo/la" name="clo-la"/>
  <remote fetch="https://github.com/OnePlusOSS" name="origin"/>
  <project remote="origin" name="android_kernel_common_oneplus_sm8850" path="kernel_platform/common" revision="oneplus/sm8850_b_16.0_oneplus_15t"><linkfile dest="kernel_platform/.source_date_epoch_dir" src="."/></project>
  <project remote="origin" name="android_kernel_oneplus_sm8850" path="kernel_platform/soc-repo" revision="oneplus/sm8850_b_16.0_oneplus_15t"/>
  <project remote="clo-la" name="kernel_platform/prebuilts/asuite" path="kernel_platform/prebuilts/asuite" revision="4d7c778e792fbb56ced787158817ba1f17c68f3e" upstream="refs/heads/ks-kernel.lnx.5.0.r3-rel"/>
  <project remote="clo-la" name="kernel_platform/tools/tradefederation/prebuilts" path="kernel_platform/prebuilts/tradefed" revision="1af373e4210e3eacf056c56182140d3ef0a22379" upstream="refs/heads/ks-kernel.lnx.5.0.r3-rel"/>
  <project remote="clo-la" name="kernel/prebuilts/build-tools" path="kernel_platform/prebuilts/kernel-build-tools" revision="4ba19a61c7a0d63603e0d1c84eb2b610bff706a4" upstream="refs/heads/ks-kernel.lnx.5.0.r3-rel"/>
</manifest>
"""


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "manifest.xml"
        self.path.write_text(SOURCE, encoding="utf8")

    def test_all_four_targets_remove_only_the_two_known_entries(self):
        for target in MODULE["TARGETS"]:
            with self.subTest(target=target):
                self.path.write_text(SOURCE, encoding="utf8")
                original = ET.parse(self.path).getroot()
                retained = [ET.tostring(n) for n in original if n.get("name") not in MODULE["PROJECTS"]]
                self.assertEqual(PREPARE(self.path, target), 2)
                actual = ET.parse(self.path).getroot()
                self.assertEqual([ET.tostring(n) for n in actual], retained)

    def test_idempotent_without_a_second_write(self):
        PREPARE(self.path, "oneplus_15")
        before = self.path.read_bytes()
        self.assertEqual(PREPARE(self.path, "oneplus_15"), 0)
        self.assertEqual(before, self.path.read_bytes())

    def test_other_targets_remain_byte_identical(self):
        before = self.path.read_bytes()
        self.assertEqual(PREPARE(self.path, "oneplus_ace_6t_Canary"), 0)
        self.assertEqual(before, self.path.read_bytes())

    def test_changed_revision_rejected_without_partial_write(self):
        changed = SOURCE.replace("1af373e4210e3eacf056c56182140d3ef0a22379", "f" * 40)
        self.path.write_text(changed, encoding="utf8")
        before = self.path.read_bytes()
        with self.assertRaises(ValueError):
            PREPARE(self.path, "oneplus_15t")
        self.assertEqual(before, self.path.read_bytes())

    def test_both_builders_repair_after_init_and_before_sync(self):
        for name in ("Build Kernel OnePlus.yml", "build-kernel-original-make.yml"):
            with self.subTest(builder=name):
                workflow = yaml.safe_load((ROOT / ".github/workflows" / name).read_text(encoding="utf8"))
                steps = next(iter(workflow["jobs"].values()))["steps"]
                step = next(s for s in steps if s["name"] == "Initialize Repo and Sync")
                command = step["run"]
                self.assertLess(command.index("repo init "), command.index("prepare_sm8850_manifest.py"))
                self.assertLess(command.index("prepare_sm8850_manifest.py"), command.index("repo sync "))


if __name__ == "__main__":
    unittest.main()
