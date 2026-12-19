"""Sieve Redact v0.14.0 — the installed wheel masks a Word document
(RD-T39, gated).

The probe builds the wheel from the repository, installs it into a
clean virtual environment with no network and no other packages, and
checks that the installed `sieve-redact` command masks a .docx from
that separate install: the run-split name gets one symbol in the body,
the footnote and the kept comment, the comment and the document
properties are removed by default, and a folder with a .docx and a
.txt keeps one shared symbol counter.

The wheel is built in an isolated build environment, so pip honors the
build-system requirement on its own.

The probe runs only when the environment variable `REDACT_DIST_TESTS`
is `1`; the regular discovery run skips it, and the CI packaging job
sets the variable. Standard Library Only (Zero-Dependencies).
"""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import venv
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

GATED = os.environ.get("REDACT_DIST_TESTS") == "1"

NAME = "鈴木一郎"
PHONE = "090-1234-5678"

DECL = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
CP_NS = ("http://schemas.openxmlformats.org/package/2006/metadata/"
         "core-properties")
DC_NS = "http://purl.org/dc/elements/1.1/"
EP_NS = ("http://schemas.openxmlformats.org/officeDocument/2006/"
         "extended-properties")
REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
OFF_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

DOCUMENT = (
    DECL
    + f'<w:document xmlns:w="{W_NS}"><w:body>'
    + f'<w:p><w:r><w:t>{NAME[:2]}</w:t></w:r><w:r>'
      f'<w:t>{NAME[2:]}</w:t></w:r><w:r><w:t>です。</w:t></w:r></w:p>'
    + f'<w:tbl><w:tr><w:tc><w:p><w:r><w:t>{PHONE}</w:t></w:r></w:p>'
      '</w:tc></w:tr></w:tbl>'
    + '</w:body></w:document>')
FOOTNOTES = (
    DECL + f'<w:footnotes xmlns:w="{W_NS}">'
    + f'<w:footnote w:id="1"><w:p><w:r><w:t>{NAME}</w:t></w:r></w:p>'
      '</w:footnote></w:footnotes>')
COMMENTS = (
    DECL + f'<w:comments xmlns:w="{W_NS}">'
    + f'<w:comment w:id="1" w:author="鈴木花子">'
      f'<w:p><w:r><w:t>{NAME}さんの分も確認。</w:t></w:r></w:p>'
      '</w:comment></w:comments>')
CORE = (
    DECL + f'<cp:coreProperties xmlns:cp="{CP_NS}" xmlns:dc="{DC_NS}">'
    f'<dc:title>契約書</dc:title><dc:creator>{NAME}</dc:creator>'
    f'<cp:lastModifiedBy>{NAME}</cp:lastModifiedBy></cp:coreProperties>')
APP = (
    DECL + f'<Properties xmlns="{EP_NS}">'
    '<Application>Microsoft Office Word</Application>'
    '<Company>鈴木株式会社</Company></Properties>')


def build_docx_bytes():
    parts = {
        "[Content_Types].xml": (
            DECL + f'<Types xmlns="{CT_NS}">'
            '<Default Extension="rels" ContentType="application/vnd.'
            'openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType='
            '"application/vnd.openxmlformats-officedocument.'
            'wordprocessingml.document.main+xml"/>'
            '<Override PartName="/word/footnotes.xml" ContentType='
            '"application/vnd.openxmlformats-officedocument.'
            'wordprocessingml.footnotes+xml"/>'
            '<Override PartName="/word/comments.xml" ContentType='
            '"application/vnd.openxmlformats-officedocument.'
            'wordprocessingml.comments+xml"/>'
            '<Override PartName="/docProps/core.xml" ContentType='
            '"application/vnd.openxmlformats-package.core-properties+xml"/>'
            '<Override PartName="/docProps/app.xml" ContentType='
            '"application/vnd.openxmlformats-officedocument.'
            'extended-properties+xml"/></Types>'),
        "_rels/.rels": (
            DECL + f'<Relationships xmlns="{REL_NS}">'
            f'<Relationship Id="rId1" Type="{OFF_REL}/officeDocument" '
            'Target="word/document.xml"/>'
            '<Relationship Id="rId2" '
            'Type="http://schemas.openxmlformats.org/package/2006/'
            'relationships/metadata/core-properties" '
            'Target="docProps/core.xml"/>'
            f'<Relationship Id="rId3" Type="{OFF_REL}/extended-properties" '
            'Target="docProps/app.xml"/></Relationships>'),
        "word/document.xml": DOCUMENT,
        "word/_rels/document.xml.rels": (
            DECL + f'<Relationships xmlns="{REL_NS}">'
            f'<Relationship Id="rIdF" Type="{OFF_REL}/footnotes" '
            'Target="footnotes.xml"/>'
            f'<Relationship Id="rIdC" Type="{OFF_REL}/comments" '
            'Target="comments.xml"/></Relationships>'),
        "word/footnotes.xml": FOOTNOTES,
        "word/comments.xml": COMMENTS,
        "docProps/core.xml": CORE,
        "docProps/app.xml": APP,
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in parts.items():
            zf.writestr(name, data.encode("utf-8"))
    return buf.getvalue()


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


class TestRdT39InstalledWheelDocx(unittest.TestCase):
    """RD-T39: the wheel installs clean and masks a .docx from it in a
    separate folder."""

    @unittest.skipUnless(GATED, "runs only with REDACT_DIST_TESTS=1")
    def test_rd_t39_wheel_installs_and_masks_a_docx(self):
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

            src = work / "in.docx"
            src.write_bytes(build_docx_bytes())
            out = work / "out.docx"
            receipt = work / "receipt.json"
            run = _run(script, src, "-o", out, "--receipt", receipt,
                       "--rule", f"{NAME}:same-value",
                       "--builtin", "phone-jp:same-value",
                       "--keep-comments")
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            zf = zipfile.ZipFile(out)
            try:
                doc = zf.read("word/document.xml").decode("utf-8")
                foot = zf.read("word/footnotes.xml").decode("utf-8")
                com = zf.read("word/comments.xml").decode("utf-8")
                core = zf.read("docProps/core.xml").decode("utf-8")
                app = zf.read("docProps/app.xml").decode("utf-8")
            finally:
                zf.close()
            self.assertIn(f"[REDACTED]1", doc)
            self.assertNotIn(NAME, doc)
            self.assertIn("[REDACTED]1", foot)
            self.assertIn("[REDACTED]1", com)
            self.assertNotIn("dc:creator", core)
            self.assertNotIn(NAME, core)
            self.assertNotIn("Company", app)
            data = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(data["docx"]["processed_parts"],
                             {"body": 1, "footnotes": 1, "endnotes": 0,
                              "header": 0, "footer": 0, "comments": 1})
            self.assertEqual(data["docx"]["emptied_properties"], 4)
            blob = receipt.read_text(encoding="utf-8") + run.stdout
            for banned in (NAME, PHONE, "契約書", "鈴木株式会社"):
                self.assertNotIn(banned, blob)

            # a folder with a .docx and a .txt keeps one symbol counter
            notes = work / "notes"
            notes.mkdir()
            (notes / "a.txt").write_bytes(
                f"{NAME}のテキスト\n".encode("utf-8"))
            (notes / "b.docx").write_bytes(build_docx_bytes())
            folder_out = work / "clean"
            folder_rec = work / "folder-receipt.json"
            run = _run(script, notes, "-o", folder_out,
                       "--receipt", folder_rec,
                       "--rule", f"{NAME}:same-value")
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertEqual((folder_out / "a.txt").read_bytes(),
                             "[REDACTED]1のテキスト\n".encode("utf-8"))
            data = json.loads(folder_rec.read_text(encoding="utf-8"))
            self.assertEqual(data["totals"]["files"], 2)
            self.assertEqual([s["symbol"] for s in data["symbols"]],
                             ["[REDACTED]1"])
            self.assertIn("docx", data["files"][1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
