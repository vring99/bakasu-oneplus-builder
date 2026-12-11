"""The supplemental build must only cover the existing 6.12 devices."""
from pathlib import Path
import unittest

import yaml


WORKFLOWS = Path(__file__).resolve().parents[2] / ".github/workflows"
TARGETS = {
    "oneplus_ace_6t_Canary",
    "oneplus_15",
    "oneplus_15t",
    "oneplus_pad_4",
    "oneplus_pad_3_pro_Canary",
    "oneplus_ace6_ultra_vring",
}


def read(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


class Kernel612WorkflowTests(unittest.TestCase):
    def test_only_requested_devices_and_version(self):
        workflow = read("Build Kernel OnePlus-6.12.yml")
        inputs = workflow.get("on", workflow.get(True))["workflow_dispatch"]["inputs"]
        self.assertEqual(inputs["BAKASU_VERSION"]["default"], "35275")
        self.assertEqual(inputs["BAKASU_VERSION"]["options"], ["35275"])
        self.assertFalse(inputs["UNI"]["default"])
        self.assertEqual(len(workflow["jobs"]), 1)
        job = next(iter(workflow["jobs"].values()))
        targets = job["strategy"]["matrix"]["include"]
        self.assertEqual({item["file"] for item in targets}, TARGETS)
        self.assertEqual(len(targets), len(TARGETS))
        self.assertFalse(job["strategy"]["fail-fast"])

    def test_same_builder_and_options_as_full_builds(self):
        job = next(iter(read("Build Kernel OnePlus-6.12.yml")["jobs"].values()))
        for filename in ("Build Kernel OnePlus Snapdragon.yml", "Build Kernel OnePlus MTK.yml"):
            parent = next(iter(read(filename)["jobs"].values()))
            self.assertEqual(job["uses"], parent["uses"])
            self.assertEqual(job["secrets"], parent["secrets"])
            self.assertEqual(
                {k: v for k, v in job["with"].items() if k != "BAKASU_VERSION"},
                {k: v for k, v in parent["with"].items() if k != "BAKASU_VERSION"},
            )
            self.assertIn("inputs.BAKASU_VERSION", job["with"]["BAKASU_VERSION"])
            self.assertIn("inputs.BAKASU_VERSION", parent["with"]["BAKASU_VERSION"])
            for item in parent["strategy"]["matrix"]["include"]:
                if item["file"] in TARGETS:
                    self.assertIn(item, job["strategy"]["matrix"]["include"])

    def test_full_snapdragon_keeps_51_unique_targets(self):
        job = next(iter(read("Build Kernel OnePlus Snapdragon.yml")["jobs"].values()))
        rows = job["strategy"]["matrix"]["include"]
        files = {row["file"] for row in rows}
        self.assertEqual(len(rows), 51)
        self.assertEqual(len(files), 51)
        for name in ("oneplus_15", "oneplus_15t", "oneplus_pad_4"):
            self.assertIn(name, files)
            self.assertNotIn(name + "_Canary", files)
            self.assertIn({"file": name, "sched": False, "ipv6": True}, rows)
        self.assertIn("oneplus_ace_6t_Canary", files)
        self.assertIn("oneplus_pad_3_pro_Canary", files)


if __name__ == "__main__":
    unittest.main()
