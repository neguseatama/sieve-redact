"""Sieve Redact v0.13.0 — the installed wheel masks a notes folder
(RD-T29, gated).

The probe builds the wheel from the repository, installs it into a clean
virtual environment with no network and no other packages, and checks
that the installed `sieve-redact` command masks a whole notes folder
from that separate install: the same value gets the same symbol in
every file, the folder receipt carries numbers and hashes only (no
paths, no body), and a single-file run keeps its classic output.

The wheel is built in an isolated build environment, so pip honors the
build-system requirement on its own.

The probe runs only when the environment variable `REDACT_DIST_TESTS`
is `1`; the regular discovery run skips it, and the CI packaging job
sets the variable. Standard Library Only (Zero-Dependencies).
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
import venv
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

GATED = os.environ.get("REDACT_DIST_TESTS") == "1"

NAME = "鈴木一郎"
A_TXT = f"{NAME}です。連絡は 090-1234-5678 まで。\n"
B_TXT = f"{NAME}さんへ。090-1234-5678 と 03-1234-5678。\n"
C_MD = f"{NAME}の電話は 03-1234-5678。\n"


def _console_script(venv_dir):
    """The `sieve-redact` console script inside a fresh venv."""
    if os.name == "nt":
        return venv_dir / "Scripts" / "sieve-redact.exe"
    return venv_dir / "bin" / "sieve-redact"


def _run(script, *args):
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [str(script)] + [str(a) for a in args],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        env=env, timeout=300)


class TestRdT29InstalledWheel(unittest.TestCase):
    """RD-T29: the wheel installs clean and masks a notes folder from
    it in a separate folder."""

    @unittest.skipUnless(GATED, "runs only with REDACT_DIST_TESTS=1")
    def test_rd_t29_wheel_installs_and_masks_a_folder(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            dist = work / "dist"
            env = dict(os.environ)
            env["PYTHONIOENCODING"] = "utf-8"

            build = subprocess.run(
                [sys.executable, "-m", "pip", "wheel", "--no-deps",
                 "-w", str(dist), str(REPO_ROOT)],
                capture_output=True, text=True, encoding="utf-8",
                errors="replace", env=env, timeout=600)
            self.assertEqual(build.returncode, 0, build.stderr[-2000:])
            wheels = list(dist.glob("sieve_redact-*.whl"))
            self.assertEqual(len(wheels), 1, wheels)

            venv_dir = work / "clean-venv"
            venv.create(str(venv_dir), with_pip=True)
            venv_python = (venv_dir / "Scripts" / "python.exe"
                           if os.name == "nt"
                           else venv_dir / "bin" / "python")
            install = subprocess.run(
                [str(venv_python), "-m", "pip", "install", "--no-index",
                 "--no-deps", str(wheels[0])],
                capture_output=True, text=True, encoding="utf-8",
                errors="replace", env=env, timeout=600)
            self.assertEqual(install.returncode, 0, install.stderr[-2000:])

            script = _console_script(venv_dir)
            self.assertTrue(script.exists(), script)

            notes = work / "notes"
            (notes / "sub").mkdir(parents=True)
            (notes / "a.txt").write_bytes(A_TXT.encode("utf-8"))
            (notes / "b.txt").write_bytes(B_TXT.encode("utf-8"))
            (notes / "sub" / "c.md").write_bytes(C_MD.encode("utf-8"))
            (notes / "sub" / f"{NAME}の予定.md").write_bytes(
                "予定表。\n".encode("utf-8"))
            (notes / "img.png").write_bytes(b"\x89PNG-not-really")
            (notes / ".obsidian").mkdir()
            (notes / ".obsidian" / "x.md").write_bytes(b"hidden\n")

            out = work / "clean"
            receipt = work / "receipt.json"
            run = _run(script, notes, "-o", out,
                       "--rule", f"{NAME}:same-value",
                       "--builtin", "phone-jp:same-value",
                       "--receipt", receipt)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertEqual(
                (out / "a.txt").read_bytes(),
                "[REDACTED]1です。連絡は [REDACTED]2 まで。\n".encode("utf-8"))
            self.assertEqual(
                (out / "b.txt").read_bytes(),
                "[REDACTED]1さんへ。[REDACTED]2 と [REDACTED]3。\n"
                .encode("utf-8"))
            self.assertEqual(
                (out / "sub" / "c.md").read_bytes(),
                "[REDACTED]1の電話は [REDACTED]3。\n".encode("utf-8"))
            self.assertEqual(
                (out / "sub" / f"{NAME}の予定.md").read_bytes(),
                "予定表。\n".encode("utf-8"))
            self.assertFalse((out / "img.png").exists())
            self.assertFalse((out / ".obsidian").exists())
            data = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(data["totals"], {
                "files": 4, "redactions": 7, "skipped_files": 1,
                "skipped_hidden_dirs": 1, "name_matches": 1})
            self.assertEqual(
                [s["symbol"] for s in data["symbols"]],
                ["[REDACTED]1", "[REDACTED]2", "[REDACTED]3"])
            blob = receipt.read_text(encoding="utf-8") + run.stdout
            for banned in (NAME, "090", "1234", "a.txt", "予定"):
                self.assertNotIn(banned, blob)

            # the classic single-file path works from the same install
            src = work / "in.txt"
            src.write_bytes(b"TEL 090-1234-5678 secret note\n")
            single_out = work / "single.txt"
            single = _run(script, src, "-o", single_out,
                          "--builtin", "phone-jp:delete")
            self.assertEqual(single.returncode, 0,
                             single.stdout + single.stderr)
            self.assertEqual(single_out.read_bytes(),
                             b"TEL  secret note\n")


if __name__ == "__main__":
    unittest.main()
