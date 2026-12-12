"""Host checks for the 9R-only Pro workflow and the original CN605 trust settings."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import oneplus9r as target
import oneplus9r_r2 as r2
import oneplus9r_cn605_pro as pro


class CN605Pro(unittest.TestCase):
    def test_generated_headers_precede_pro_objects(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            first = call("-j4", "init/version.o", "security/selinux/avc.o")
            for name in ("include/generated/compile.h", "security/selinux/flask.h", "security/selinux/av_permissions.h"):
                make = Mock()
                with self.assertRaisesRegex(ValueError, "prerequisite"):
                    pro.build_objects(make, out, "-j4")
                self.assertEqual(make.call_args_list, [first])
                (out / name).parent.mkdir(parents=True, exist_ok=True)
                (out / name).write_text("fixture")
            make = Mock()
            pro.build_objects(make, out, "-j4")
            self.assertEqual(make.call_args_list, [first, call("-j4", "fs/exec.o", "fs/susfs.o", "drivers/kernelsu/")])

    def test_only_dedicated_pro_branch(self):
        text = (ROOT / ".github/workflows/kernel-oneplus9r-cn605-pro.yml").read_text()
        flow = yaml.safe_load(text)
        events = flow.get("on", flow.get(True))
        self.assertEqual(list(events), ["push"])
        self.assertEqual(events["push"]["branches"], ["codex/oneplus9r-cn605-pro"])
        self.assertEqual(flow["permissions"], {"contents": "read"})
        self.assertEqual(list(flow["jobs"]), ["pro"])
        job = flow["jobs"]["pro"]
        self.assertNotIn("strategy", job)
        self.assertEqual(job["env"]["ONEPLUS9R_PROFILE"], "cn605-pro")
        self.assertNotIn("BAKASU_DEPLOY_KEY", job["env"])
        authorized = [step for step in job["steps"] if "secrets." in str(step)]
        self.assertEqual(len(authorized), 1)
        self.assertIn("checkout_bakasu.sh", authorized[0]["run"])
        self.assertIn(target.PRO, authorized[0]["run"])
        for pin in (r2.KERNEL, r2.VENDOR, r2.REFERENCE, target.LEGACY, target.REFERENCE):
            self.assertIn(pin, text)
        self.assertIn("python3 -u builder/scripts/oneplus9r_r2.py", text)
        for word in ("AnyKernel", "proton-clang", "workflow_dispatch", "build_oneplus9r.sh"):
            self.assertNotIn(word, text)

    @unittest.skipUnless(os.environ.get("CN605_TEST_REFERENCE"), "r2 stock config unavailable")
    def test_keep_control_config_and_signer(self):
        base = r2.stock_config(Path(os.environ["CN605_TEST_REFERENCE"]))
        text = r2.pro_config(base)
        values = target.config_values(text)
        original = target.config_values(base)
        self.assertEqual(original, {k: values[k] for k in original})
        self.assertTrue(all(k.startswith(("CONFIG_KSU", "CONFIG_KPM")) for k in values.keys() - original.keys()))
        for k in ("CONFIG_KSU", "CONFIG_KSU_SUSFS", "CONFIG_MODULE_SIG_FORCE", "CONFIG_MODVERSIONS"):
            self.assertEqual(values[k], "y")
            with self.assertRaises(ValueError):
                target.check_config(text.replace(k + "=y", k + "=n"), cn605_pro=True)
        target.check_cn605_runtime(text)
        with self.assertRaises(ValueError):
            target.check_config(text, baseline=True)
        with self.assertRaises(ValueError):
            r2.pro_config(text)
        with self.assertRaises(ValueError):
            r2.pro_config(base.replace("CONFIG_MODULE_SIG_FORCE=y", "CONFIG_MODULE_SIG_FORCE=n"))

    def test_branch_guard(self):
        for ref in ("refs/heads/main", "refs/heads/codex/oneplus9r-cn605-baseline"):
            with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "ONEPLUS9R_PROFILE": "cn605-pro",
                                         "GITHUB_REF": ref}):
                with self.assertRaises(SystemExit):
                    r2.build()

    def test_unknown_mix_rejected(self):
        with self.assertRaises(ValueError):
            target.check_config("", baseline=True, cn605_pro=True)
