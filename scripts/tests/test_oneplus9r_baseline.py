"""Host-only checks for the CN605 control. Never invoke a compiler here."""
import os
from pathlib import Path
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import oneplus9r as target


class Baseline(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("CN605_TEST_SOURCE"), "Official CN605 checkout unavailable")
    def test_official_user_config(self):
        source = Path(os.environ["CN605_TEST_SOURCE"])
        target.identity(source, target.KERNEL)
        vendor = source / "arch/arm64/configs/vendor"
        target.check_config((vendor / "kona-perf_defconfig").read_text() + "\n" +
                            (vendor / "debugfs.config").read_text(), baseline=True)

    def test_isolated_workflow(self):
        path = ROOT / ".github/workflows/kernel-oneplus9r-cn605.yml"
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
        event = workflow.get("on", workflow.get(True))
        self.assertEqual(event["push"]["branches"], ["codex/oneplus9r-cn605-baseline"])
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertEqual(list(workflow["jobs"]), ["baseline"])
        job = workflow["jobs"]["baseline"]
        self.assertNotIn("strategy", job)
        self.assertEqual(job["env"]["ONEPLUS9R_PROFILE"], "cn605")
        for pin in (target.KERNEL, target.VENDOR, "9fb011b183fe7e69b04b873ef6533b4b077e3c5e"):
            self.assertIn(pin, str(job))
        for name in ("secrets.", "legacy-builder", "susfs-reference", "AnyKernel3",
                     "checkout_bakasu", "oneplus9r-pro.config", "workflow_call", "integrate"):
            self.assertNotIn(name, str(workflow))

    def test_clean_config_and_failures(self):
        good = 'CONFIG_LOCALVERSION="-perf"\n' + "".join(
            f"CONFIG_{name}=y\n" for name in (
                "ARCH_KONA", "DRM_MSM", "TOUCHPANEL_OPLUS", "OPLUS_SM8250_CHARGER",
                "QCOM_KGSL", "CNSS2", "SND_SOC", "MODULES", "MODVERSIONS",
                "MODULE_SIG", "MODULE_SIG_FORCE", "MODULE_SIG_SHA512", "SECURITY",
                "SECURITY_SELINUX", "SECCOMP"))
        target.check_config(good, baseline=True)
        for name in ("MODULE_SIG_FORCE", "MODULE_SIG", "MODVERSIONS", "SECURITY_SELINUX", "CNSS2"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                target.check_config(good.replace(f"CONFIG_{name}=y", ""), baseline=True)
        for name in ("KSU", "KSU_SUSFS", "SUSFS", "KPM", "DEBUG_FS", "PAGE_OWNER"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                target.check_config(good + f"CONFIG_{name}=y\n", baseline=True)

    def test_clean_symbol_table(self):
        target.check_baseline_symbols("ffffff8008080000 T _text\nffffff800808c000 T start_kernel\n")
        for symbol in ("ksu_setup_preinit_file", "__ksu_init", "susfs_init", "sukisu_init"):
            with self.subTest(symbol=symbol), self.assertRaises(ValueError):
                target.check_baseline_symbols("00 T start_kernel\n01 t " + symbol + "\n")
        with self.assertRaises(ValueError):
            target.check_baseline_symbols("")
