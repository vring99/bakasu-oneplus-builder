"""Host-only checks for the CN605 control. Never invoke a compiler here."""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import oneplus9r as target
import oneplus9r_r2 as r2


class Baseline(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("CN605_TEST_REFERENCE"), "Pinned r2 checkout unavailable")
    def test_official_user_config(self):
        ref = Path(os.environ["CN605_TEST_REFERENCE"])
        r2.verify_reference(ref)
        text = r2.stock_config(ref)
        target.check_config(text, baseline=True)
        target.check_cn605_runtime(text)
        original = target.config_values((ref / r2.STOCK).read_text())
        current = target.config_values(text)
        self.assertEqual({k for k in current if current[k] != original[k]},
                         {"CONFIG_SYSTEM_TRUSTED_KEYS", "CONFIG_LOCALVERSION"})
        if os.environ.get("CN605_TEST_SOURCE"):
            target.identity(Path(os.environ["CN605_TEST_SOURCE"]), r2.KERNEL)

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
        for pin in (r2.KERNEL, r2.VENDOR, r2.REFERENCE, "clang-14", "protobuf-c-compiler"):
            self.assertIn(pin, str(job))
        self.assertIn("LD=aarch64-linux-gnu-ld", r2.ARGS)
        self.assertIn("OBJCOPY=aarch64-linux-gnu-objcopy", r2.ARGS)
        self.assertNotIn("LLVM=1", r2.ARGS)
        self.assertNotIn("proton-clang", str(job))
        for name in ("secrets.", "legacy-builder", "susfs-reference", "AnyKernel3",
                     "checkout_bakasu", "oneplus9r-pro.config", "workflow_call", "integrate"):
            self.assertNotIn(name, str(workflow))

    def test_clean_config_and_failures(self):
        good = 'CONFIG_LOCALVERSION="-perf+"\n' + "".join(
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

    def test_factory_signer_only(self):
        pem = (ROOT / "config" / target.CN605_CERT).read_text(encoding="ascii")
        der = target.cn605_certificate(pem)
        self.assertEqual(len(der), 1346)
        for bad in (pem + pem, pem + "extra\n", pem.replace("MII", "NII", 1)):
            with self.assertRaises(ValueError):
                target.cn605_certificate(bad)

    def test_module_signer_and_runtime_requirements(self):
        required = ["SYSTEM_TRUSTED_KEYRING", "MODULE_SIG_FORCE", "FS_ENCRYPTION",
                    "FS_ENCRYPTION_INLINE_CRYPT", "BLK_INLINE_ENCRYPTION", "F2FS_FS",
                    "SCSI_UFS_CRYPTO", "SCSI_UFS_CRYPTO_QTI", "TOUCHPANEL_SYNAPTICS_TCM_ONCELL"]
        lines = [f"CONFIG_{opt}=y" for opt in required]
        lines.append('CONFIG_SYSTEM_TRUSTED_KEYS="certs/oneplus9r-cn605.x509.pem"')
        text = "\n".join(lines)
        target.check_cn605_runtime(text)
        for line in lines:
            with self.subTest(line=line), self.assertRaises(ValueError):
                target.check_cn605_runtime(text.replace(line, ""))
        with self.assertRaises(ValueError):
            target.check_cn605_runtime(text + '\nCONFIG_SYSTEM_TRUSTED_KEYS=""')

    def test_linked_signer_order_and_bounds(self):
        vendor = target.cn605_certificate((ROOT / "config" / target.CN605_CERT).read_text(encoding="ascii"))
        build = b"build-cert"
        size = len(build) + len(vendor)
        system_map = (f"1000 T _text\n1080 D system_certificate_list\n"
                      f"{0x1080 + size:x} D system_certificate_list_size\n")
        image = bytes(128) + build + vendor + size.to_bytes(8, "little")
        target.check_cn605_cert_list(image, system_map, build, vendor)
        for wrong in (image[:-1], image[:-8] + bytes(8), bytes(128) + vendor + build + image[-8:],
                      bytes(128) + build + bytes(len(vendor)) + image[-8:]):
            with self.assertRaises(ValueError):
                target.check_cn605_cert_list(wrong, system_map, build, vendor)
        for bad in ("", system_map + system_map, system_map.replace("1080 D", "0fff D")):
            with self.assertRaises(ValueError):
                target.check_cn605_cert_list(image, bad, build, vendor)
        with self.assertRaises(ValueError):
            target.check_cn605_cert_list(image, system_map, build, build)

    def test_required_factory_crcs(self):
        rows = r2.IMPORTS.read_text().splitlines()
        fixture = "\n".join(row + "\tvmlinux\tEXPORT_SYMBOL" for row in rows)
        self.assertEqual(r2.check_imports(fixture), 976)
        damaged = ("0xffffffff" if rows[0][:10] != "0xffffffff" else "0x00000000") + fixture[10:]
        for bad in ("", fixture.split("\n", 1)[1], fixture + "\n" + rows[0], damaged):
            with self.assertRaises(ValueError):
                r2.check_imports(bad)

    def test_prevent_unintentional_local_build(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "false", "ONEPLUS9R_PROFILE": "cn605"}):
            with self.assertRaises(SystemExit):
                r2.build()
