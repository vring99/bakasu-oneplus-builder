"""Replay the real 6.1.25 partial patch and preserve the upstream CLI behavior."""

import os
from pathlib import Path
import runpy
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "scripts/tests/fixtures/susfs-kallsyms"
TRANSFORM = runpy.run_path(str(ROOT / "scripts/susfs_kallsyms.py"))["transform"]
BASH = os.environ.get("BAKASU_TEST_BASH", "bash")
CC = os.environ.get("CC") or shutil.which("cc")


def partial_patch(root):
    scripts = root / "scripts"
    scripts.mkdir()
    source = scripts / "kallsyms.c"
    shutil.copyfile(FIXTURE / "kallsyms-6.1.25.c", source)
    patch = (FIXTURE / "susfs-kallsyms.patch").as_posix()
    result = subprocess.run([BASH, "-c", 'patch -p1 < "$1"', "fixture", patch],
                            cwd=root, capture_output=True, text=True)
    if result.returncode != 1 or "2 out of 4 hunks FAILED" not in result.stdout:
        raise AssertionError("Real partial-patch reproduction changed: " + result.stdout + result.stderr)
    return source


def legacy_patch(root):
    scripts = root / "scripts"
    scripts.mkdir()
    source = scripts / "kallsyms.c"
    shutil.copyfile(FIXTURE / "kallsyms-5.15.137.c", source)
    patch = (FIXTURE / "susfs-kallsyms-5.15.patch").as_posix()
    result = subprocess.run([BASH, "-c", 'patch -p1 < "$1"', "fixture", patch],
                            cwd=root, capture_output=True, text=True)
    if result.returncode:
        raise AssertionError("Real 5.15 patch reproduction changed: " + result.stdout + result.stderr)
    return source


class KallsymsTests(unittest.TestCase):
    def test_complete_argv_style_filter_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            source = legacy_patch(Path(directory)).read_text()
            self.assertNotIn("getopt_long", source)
            self.assertIn('strcmp(argv[i], "--ksu-susfs-symbol-hide") == 0', source)
            self.assertEqual(TRANSFORM(source), source)

    def test_duplicate_argv_option_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            source = legacy_patch(Path(directory)).read_text()
            row = re.search(r'else if \(strcmp\(argv\[i\], "--ksu-susfs-symbol-hide"\) == 0\)\s*'
                            r'ksu_susfs_symbol_hide = 1;', source)[0]
            with self.assertRaises(ValueError):
                TRANSFORM(source.replace(row, row + "\n\t\t\t" + row))

    @unittest.skipUnless(CC, "host C compiler not supplied")
    def test_complete_argv_filter_compiles_and_preserves_both_modes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = legacy_patch(root)
            source.write_text(TRANSFORM(source.read_text()))
            executable = root / "kallsyms"
            subprocess.run([CC, "-O2", str(source), "-o", str(executable)],
                           check=True, capture_output=True)
            symbols = ("0000000000001000 T _text\n"
                       "0000000000001000 T _stext\n"
                       "0000000000001010 T ordinary_symbol\n"
                       "0000000000001020 T ksu_handle_execveat\n"
                       "0000000000001030 T _etext\n")
            counts = []
            for enabled in (False, True):
                arguments = [str(executable), "--all-symbols"]
                if enabled:
                    arguments.append("--ksu-susfs-symbol-hide")
                result = subprocess.run(arguments, input=symbols, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                count = result.stdout.split("kallsyms_num_syms:\n", 1)[1].splitlines()[0]
                counts.append(int(re.search(r"\.long\s+(\d+)", count)[1]))
            self.assertGreater(counts[1], 0)
            self.assertEqual(counts[0] - counts[1], 1)

    def test_real_partial_patch_gets_declaration_option_and_help(self):
        with tempfile.TemporaryDirectory() as directory:
            path = partial_patch(Path(directory))
            before = path.read_text()
            self.assertNotIn("static int ksu_susfs_symbol_hide;", before)
            self.assertNotIn('{"ksu-susfs-symbol-hide",', before)
            after = TRANSFORM(before)
            self.assertIn("static int ksu_susfs_symbol_hide;", after)
            self.assertIn('{"ksu-susfs-symbol-hide", no_argument, &ksu_susfs_symbol_hide, 1}', after)
            self.assertIn("[--ksu-susfs-symbol-hide]", after)
            self.assertEqual(TRANSFORM(after), after)

    def test_unpatched_source_is_unchanged(self):
        before = (FIXTURE / "kallsyms-6.1.25.c").read_text()
        self.assertEqual(TRANSFORM(before), before)

    def test_unknown_option_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            source = partial_patch(Path(directory)).read_text()
            with self.assertRaises(ValueError):
                TRANSFORM(source.replace('"base-relative"', '"unexpected-option"'))

    @unittest.skipUnless(CC, "host C compiler not supplied")
    def test_real_error_then_compiled_filter_off_and_on(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = partial_patch(root)
            executable = root / "kallsyms"
            command = [CC, "-O2", str(source), "-o", str(executable)]
            before = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(before.returncode, 0)
            self.assertIn("ksu_susfs_symbol_hide", before.stderr)
            source.write_text(TRANSFORM(source.read_text()))
            subprocess.run(command, check=True, capture_output=True)
            symbols = root / "in.map"
            symbols.write_text("0000000000001000 T _text\n"
                               "0000000000001000 T _stext\n"
                               "0000000000001010 T ordinary_symbol\n"
                               "0000000000001020 T ksu_handle_execveat\n"
                               "0000000000001030 T _etext\n")
            counts = []
            for enabled in (False, True):
                args = [str(executable), "--all-symbols"]
                if enabled:
                    args.append("--ksu-susfs-symbol-hide")
                result = subprocess.run([*args, str(symbols)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                count = result.stdout.split("kallsyms_num_syms:\n", 1)[1].splitlines()[0]
                counts.append(int(re.search(r"\.long\s+(\d+)", count)[1]))
            self.assertGreater(counts[1], 0)
            self.assertEqual(counts[0] - counts[1], 1)


if __name__ == "__main__":
    unittest.main()
