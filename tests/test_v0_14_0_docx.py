#!/usr/bin/env python3
"""Sieve Redact v0.14.0 — Word document (.docx) masking acceptance tests
(RD-T30..T38).

Spec summary (pinned by these tests):
  - Input files with the ``.docx`` extension take the Word-document
    path (single file and, through ``--ext``, folders). The output is a
    .docx again: the zip keeps the input's part order and per-part
    compression, every part is rewritten with a fixed zip timestamp,
    and two runs on the same input are byte-identical. Parts that were
    not rewritten stay byte-identical in content.
  - Text is matched across run boundaries: each paragraph's ``w:t``
    characters are concatenated for matching and the replacement is
    written into the first run of the match (the rest of the match is
    removed from the following runs). Target places: the body (tables,
    headings, text boxes included), footnotes, endnotes, headers and
    footers, and — with ``--keep-comments`` — comments.
  - Document properties (creator, last modified by, company, title)
    are removed from the output by default; ``--keep-properties``
    keeps them. Comments are removed by default (the comment part, its
    relationships, its content-type override and the comment anchors
    in the body); ``--keep-comments`` keeps the part and masks matched
    words inside it. Tracked changes are accepted: insertions stay,
    deletions disappear, and the change records are dropped.
  - The machine receipt gains a ``docx`` item: the processed part
    counts per type, the removed comment count, the removed revision
    count, the emptied property count, the unprocessed part count and
    the fixed integrity definition sentence. No body, no words, no
    paths. The integrity check re-reads the output zip.
  - Encrypted, broken and oversized packages are refused with the
    format-gate exit code (2) before any part is decompressed: entry
    count, total uncompressed size and per-entry compression ratio are
    read from the central directory against module constants.
  - The classic text and folder paths stay byte-identical: a fixed run
    measured on the 0.13.0 tree (output bytes, machine receipt, exit
    codes) is reproduced here.
"""

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "sieve_redact.py"
sys.path.insert(0, str(REPO))

import sieve_redact as sr  # noqa: E402

NAME = "鈴木一郎"
PHONE = "090-1234-5678"

# the sha256 of the fixed matched values, recomputed here
NAME_SHA = hashlib.sha256(NAME.encode("utf-8")).hexdigest()
PHONE_SHA = hashlib.sha256(PHONE.encode("utf-8")).hexdigest()

# ---------------------------------------------------------------------------
# the stdlib docx fixture builder (a minimal OPC package)
# ---------------------------------------------------------------------------

DECL = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
CP_NS = ("http://schemas.openxmlformats.org/package/2006/metadata/"
         "core-properties")
DC_NS = "http://purl.org/dc/elements/1.1/"
EP_NS = ("http://schemas.openxmlformats.org/officeDocument/2006/"
         "extended-properties")
REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
CT_NS = ("http://schemas.openxmlformats.org/package/2006/content-types")
OFF_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"


def run(text, space=False):
    attr = ' xml:space="preserve"' if space else ""
    return f'<w:r><w:t{attr}>{text}</w:t></w:r>'


def para(*inner):
    return "<w:p>" + "".join(inner) + "</w:p>"


def build_docx(document_body, *, extra_parts=None, comments_xml=None,
               footnotes_xml=None, core_xml=None, app_xml=None,
               endnotes_xml=None, header_xml=None, footer_xml=None,
               extra_ns=""):
    """Assemble an OPC package. ``document_body`` is the inner XML of
    ``w:body``. The content types, the package rels and the document
    rels are built from the provided parts so that every relationship
    and override is present."""
    parts = {}
    overrides = ["/word/document.xml"]
    doc_rels_entries = []
    pkg_rels_entries = [
        f'<Relationship Id="rId1" Type="{OFF_REL}/officeDocument" '
        'Target="word/document.xml"/>']
    parts["word/document.xml"] = (
        DECL
        + f'<w:document xmlns:w="{W_NS}" xmlns:mc="http://schemas.'
          'openxmlformats.org/markup-compatibility/2006" '
          f'xmlns:r="{OFF_REL}" '
          'xmlns:m="http://schemas.openxmlformats.org/officeDocument/'
          '2006/math"'
          ' xmlns:v="urn:schemas-microsoft-com:vml" '
          'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/'
          'wordprocessingDrawing"'
          ' xmlns:wps="http://schemas.microsoft.com/office/word/2010/'
          'wordprocessingShape"'
          ' xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"'
          ' xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/'
          'picture"'
          ' xmlns:w14="http://schemas.microsoft.com/office/word/2010/'
          'wordml"'
          f' mc:Ignorable="w14"{extra_ns}><w:body>'
        + document_body + "</w:body></w:document>")
    if footnotes_xml is not None:
        parts["word/footnotes.xml"] = DECL + footnotes_xml
        overrides.append("/word/footnotes.xml")
        doc_rels_entries.append(
            f'<Relationship Id="rIdF" Type="{OFF_REL}/footnotes" '
            'Target="footnotes.xml"/>')
    if endnotes_xml is not None:
        parts["word/endnotes.xml"] = DECL + endnotes_xml
        overrides.append("/word/endnotes.xml")
        doc_rels_entries.append(
            f'<Relationship Id="rIdE" Type="{OFF_REL}/endnotes" '
            'Target="endnotes.xml"/>')
    if comments_xml is not None:
        parts["word/comments.xml"] = DECL + comments_xml
        overrides.append("/word/comments.xml")
        doc_rels_entries.append(
            f'<Relationship Id="rIdC" Type="{OFF_REL}/comments" '
            'Target="comments.xml"/>')
    if header_xml is not None:
        parts["word/header1.xml"] = DECL + header_xml
        overrides.append("/word/header1.xml")
        doc_rels_entries.append(
            f'<Relationship Id="rIdH" Type="{OFF_REL}/header" '
            'Target="header1.xml"/>')
    if footer_xml is not None:
        parts["word/footer1.xml"] = DECL + footer_xml
        overrides.append("/word/footer1.xml")
        doc_rels_entries.append(
            f'<Relationship Id="rIdFT" Type="{OFF_REL}/footer" '
            'Target="footer1.xml"/>')
    if core_xml is not None:
        parts["docProps/core.xml"] = DECL + core_xml
        overrides.append("/docProps/core.xml")
        pkg_rels_entries.append(
            '<Relationship Id="rId2" '
            'Type="http://schemas.openxmlformats.org/package/2006/'
            'relationships/metadata/core-properties" '
            'Target="docProps/core.xml"/>')
    if app_xml is not None:
        parts["docProps/app.xml"] = DECL + app_xml
        overrides.append("/docProps/app.xml")
        pkg_rels_entries.append(
            f'<Relationship Id="rId3" Type="{OFF_REL}/extended-properties" '
            'Target="docProps/app.xml"/>')
    if extra_parts:
        parts.update(extra_parts)
    parts["[Content_Types].xml"] = (
        DECL + f'<Types xmlns="{CT_NS}">'
        + '<Default Extension="rels" ContentType="application/vnd.'
          'openxmlformats-package.relationships+xml"/>'
        + '<Default Extension="xml" ContentType="application/xml"/>'
        + '<Override PartName="/word/document.xml" ContentType='
          '"application/vnd.openxmlformats-officedocument.'
          'wordprocessingml.document.main+xml"/>'
        + "".join(
            f'<Override PartName="{p}" ContentType="application/vnd.'
            'openxmlformats-officedocument.wordprocessingml.'
            f'{suffix}+xml"/>'
            for p, suffix in (
                ("/word/footnotes.xml", "footnotes"),
                ("/word/endnotes.xml", "endnotes"),
                ("/word/comments.xml", "comments"),
                ("/word/header1.xml", "header"),
                ("/word/footer1.xml", "footer")))
        + (f'<Override PartName="/docProps/core.xml" ContentType='
           '"application/vnd.openxmlformats-package.core-properties+xml"/>'
           if core_xml is not None else "")
        + (f'<Override PartName="/docProps/app.xml" ContentType='
           '"application/vnd.openxmlformats-officedocument.'
           'extended-properties+xml"/>'
           if app_xml is not None else "")
        + "</Types>")
    parts["_rels/.rels"] = (
        DECL + f'<Relationships xmlns="{REL_NS}">'
        + "".join(pkg_rels_entries) + "</Relationships>")
    parts["word/_rels/document.xml.rels"] = (
        DECL + f'<Relationships xmlns="{REL_NS}">'
        + "".join(doc_rels_entries)
        + "</Relationships>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name in ["[Content_Types].xml", "_rels/.rels"] + [
                n for n in parts
                if n not in ("[Content_Types].xml", "_rels/.rels")]:
            zf.writestr(name, parts[name].encode("utf-8"))
    return buf.getvalue()


def parse_part(data):
    """Root element of one part's XML (stdlib only, for assertions)."""
    import xml.etree.ElementTree as ET
    return ET.fromstring(data)


def w(tag):
    return f"{{{W_NS}}}{tag}"


def para_texts(root):
    """The concatenated w:t text of every paragraph, document order."""
    out = []
    for p in root.iter(w("p")):
        out.append("".join(t.text or "" for t in p.iter(w("t"))))
    return out


# ---------------------------------------------------------------------------
# fixture parts shared by several tests
# ---------------------------------------------------------------------------

FOOTNOTES_XML = (
    '<w:footnotes xmlns:w="' + W_NS + '">'
    + '<w:footnote w:type="separator" w:id="-1"><w:p><w:r>'
      '<w:separator/></w:r></w:p></w:footnote>'
    + '<w:footnote w:type="continuationSeparator" w:id="0"><w:p><w:r>'
      '<w:continuationSeparator/></w:r></w:p></w:footnote>'
    + f'<w:footnote w:id="1"><w:p><w:r><w:rPr>'
      '<w:rStyle w:val="FootnoteReference"/></w:rPr><w:footnoteRef/></w:r>'
      f'<w:r><w:t xml:space="preserve"> 出典: </w:t></w:r>'
      f'<w:r><w:t>{NAME}</w:t></w:r></w:p></w:footnote>'
    + '</w:footnotes>')

COMMENTS_XML = (
    '<w:comments xmlns:w="' + W_NS + '">'
    + f'<w:comment w:id="1" w:author="鈴木花子" '
      'w:date="2026-01-01T00:00:00Z" w:initials="鈴">'
    + para(run(f"{NAME}さんの分も確認お願いします。"))
    + "</w:comment></w:comments>")

CORE_XML = (
    '<cp:coreProperties xmlns:cp="' + CP_NS + '" xmlns:dc="' + DC_NS + '">'
    f'<dc:title>契約書</dc:title>'
    f'<dc:creator>{NAME}</dc:creator>'
    f'<cp:lastModifiedBy>{NAME}</cp:lastModifiedBy>'
    '</cp:coreProperties>')

APP_XML = (
    f'<Properties xmlns="{EP_NS}">'
    '<Application>Microsoft Office Word</Application>'
    '<Company>鈴木株式会社</Company></Properties>')

DESIGN_BODY = (
    # paragraph 1: the name split across runs + comment anchors
    para('<w:commentRangeStart w:id="1"/>'
         + run("鈴木") + run("一郎") + run("です。")
         + '<w:commentRangeEnd w:id="1"/>'
         + '<w:r><w:rPr><w:rStyle w:val="CommentReference"/></w:rPr>'
           '<w:commentReference w:id="1"/></w:r>')
    # paragraph 2 and 3: a two-cell table with the phone number
    + '<w:tbl><w:tr>'
    + '<w:tc>' + para(run("電話:")) + '</w:tc>'
    + '<w:tc>' + para(run(PHONE)) + '</w:tc>'
    + '</w:tr></w:tbl>'
    # the footnote reference run
    + para('<w:r><w:rPr><w:rStyle w:val="FootnoteReference"/></w:rPr>'
           '<w:footnoteReference w:id="1"/></w:r>'))

DESIGN_PARTS = dict(
    document_body=DESIGN_BODY,
    comments_xml=COMMENTS_XML,
    footnotes_xml=FOOTNOTES_XML,
    core_xml=CORE_XML,
    app_xml=APP_XML,
    extra_parts={"word/styles.xml": DECL + f'<w:styles xmlns:w="{W_NS}"/>'},
)


class DocxBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.dir = Path(tmp.name)
        self.addCleanup(tmp.cleanup)

    def run_cli(self, args):
        return subprocess.run(
            [sys.executable, str(SCRIPT)] + [str(a) for a in args],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=300)

    def ok_run(self, args):
        proc = self.run_cli(args)
        self.assertEqual(
            proc.returncode, 0,
            "rc=%d\nstdout:\n%s\nstderr:\n%s"
            % (proc.returncode, proc.stdout, proc.stderr))
        return proc

    def write_docx(self, data, name="in.docx"):
        p = self.dir / name
        p.write_bytes(data)
        return p


# ---------------------------------------------------------------------------
# RD-T30: the design values (runs split, table, footnote, comment,
# properties)
# ---------------------------------------------------------------------------

class RD_T30_DesignValues(DocxBase):
    def setUp(self):
        super().setUp()
        self.src = self.write_docx(build_docx(**DESIGN_PARTS))
        self.out = self.dir / "out.docx"
        self.rec = self.dir / "r.json"

    def run_design(self, extra=()):
        return self.ok_run(
            [self.src, "-o", self.out, "--receipt", self.rec,
             "--rule", f"{NAME}:same-value",
             "--builtin", "phone-jp:same-value"] + list(extra))

    def test_every_place_is_masked_with_the_design_symbols(self):
        self.run_design()
        zf = zipfile.ZipFile(self.out)
        try:
            doc = parse_part(zf.read("word/document.xml"))
            texts = para_texts(doc)
            self.assertEqual(texts[0], f"[REDACTED]1です。")
            self.assertEqual(texts[1], "電話:")
            self.assertEqual(texts[2], "[REDACTED]2")
            # the replacement sits in the first run of the match; the
            # second run of the split name is emptied
            p1 = list(doc.iter(w("p")))[0]
            run_texts = [t.text or "" for t in p1.iter(w("t"))]
            self.assertEqual(run_texts, ["[REDACTED]1", "", "です。"])
            foot = parse_part(zf.read("word/footnotes.xml"))
            note = para_texts(foot)[2]
            self.assertEqual(note, " 出典: [REDACTED]1")
            # the comment part, its override and its relationship are
            # gone; the anchors are gone from the body
            self.assertNotIn("word/comments.xml", zf.namelist())
            ct = zf.read("[Content_Types].xml").decode("utf-8")
            self.assertNotIn("/word/comments.xml", ct)
            rels = zf.read("word/_rels/document.xml.rels").decode("utf-8")
            self.assertNotIn("comments.xml", rels)
            self.assertNotIn("commentRangeStart", zf.read(
                "word/document.xml").decode("utf-8"))
            self.assertNotIn("commentReference", zf.read(
                "word/document.xml").decode("utf-8"))
            # the properties are removed from the output
            core = zf.read("docProps/core.xml").decode("utf-8")
            self.assertNotIn("dc:title", core)
            self.assertNotIn("dc:creator", core)
            self.assertNotIn("lastModifiedBy", core)
            self.assertNotIn(NAME.encode("utf-8").decode("utf-8"), core)
            app = zf.read("docProps/app.xml").decode("utf-8")
            self.assertNotIn("Company", app)
            self.assertNotIn("鈴木株式会社", app)
        finally:
            zf.close()

    def test_the_docx_receipt_item_carries_the_counts(self):
        self.run_design()
        rec = json.loads(self.rec.read_text(encoding="utf-8"))
        self.assertEqual(rec["docx"], {
            "processed_parts": {"body": 1, "footnotes": 1, "endnotes": 0,
                                "header": 0, "footer": 0, "comments": 0},
            "removed_comments": 1,
            "removed_revisions": 0,
            "emptied_properties": 4,
            "unprocessed_parts": 2,
            "integrity_definition": sr.DOCX_INTEGRITY_DEFINITION,
        })
        self.assertTrue(rec["byte_integrity_verified"])
        self.assertEqual(rec["total_redactions"], 3)
        entries = rec["redactions"]
        self.assertEqual(
            [set(e) for e in entries],
            [{"rule_index", "matcher", "mode", "part", "paragraph",
              "start", "end", "length", "content_sha256",
              "replacement_length"}] * 3)
        self.assertEqual(
            [(e["part"], e["paragraph"]) for e in entries],
            [("body", 1), ("body", 3), ("footnotes", 3)])
        self.assertEqual([e["start"] for e in entries], [0, 0, 9])
        self.assertEqual([e["length"] for e in entries], [12, 13, 12])
        self.assertEqual([e["content_sha256"] for e in entries],
                         [NAME_SHA, PHONE_SHA, NAME_SHA])
        self.assertEqual([e["replacement_length"] for e in entries],
                         [11, 11, 11])

    def test_the_receipt_carries_no_body_and_no_paths(self):
        proc = self.run_design()
        blob = self.rec.read_text(encoding="utf-8") + proc.stdout
        for banned in (NAME, "090", "確認", "契約書", "鈴木株式会社",
                       "word/document.xml", "in.docx", "styles.xml"):
            self.assertNotIn(banned, blob)


# ---------------------------------------------------------------------------
# RD-T31: deterministic zip rebuild with a fixed timestamp
# ---------------------------------------------------------------------------

class RD_T31_DeterministicZip(DocxBase):
    def setUp(self):
        super().setUp()
        self.data = build_docx(**DESIGN_PARTS)
        self.src = self.write_docx(self.data)

    def test_two_runs_are_byte_identical(self):
        out1, out2 = self.dir / "o1.docx", self.dir / "o2.docx"
        self.ok_run([self.src, "-o", out1,
                     "--rule", f"{NAME}:same-value"])
        self.ok_run([self.src, "-o", out2,
                     "--rule", f"{NAME}:same-value"])
        self.assertEqual(out1.read_bytes(), out2.read_bytes())

    def test_the_zip_keeps_order_compression_and_a_fixed_date(self):
        out = self.dir / "o.docx"
        # rules that match nothing and both keep flags: the only
        # rewritten parts are the scanned text parts themselves
        self.ok_run([self.src, "-o", out, "--rule", "存在しない値:delete",
                     "--keep-comments", "--keep-properties"])
        in_zf = zipfile.ZipFile(io.BytesIO(self.data))
        out_zf = zipfile.ZipFile(out)
        try:
            in_names = [zi.filename for zi in in_zf.infolist()]
            out_names = out_zf.namelist()
            self.assertEqual(out_names, in_names)
            rewritten = {"word/document.xml", "word/footnotes.xml"}
            for zi in out_zf.infolist():
                self.assertEqual(zi.date_time, (1980, 1, 1, 0, 0, 0))
                self.assertEqual(zi.compress_type,
                                 in_zf.getinfo(zi.filename).compress_type)
            # the untouched parts keep their content byte-identical
            for name in out_names:
                if name in rewritten:
                    continue
                self.assertEqual(out_zf.read(name), in_zf.read(name))
        finally:
            in_zf.close()
            out_zf.close()


# ---------------------------------------------------------------------------
# RD-T32: the docx integrity check and the --strict refusal
# ---------------------------------------------------------------------------

class RD_T32_Integrity(DocxBase):
    def setUp(self):
        super().setUp()
        self.src = self.write_docx(build_docx(**DESIGN_PARTS))
        self.out = self.dir / "out.docx"

    def test_integrity_failure_refuses_the_output_with_strict(self):
        orig = sr._docx_verify
        sr._docx_verify = lambda *a, **k: False
        try:
            with self.assertRaises(SystemExit) as cm:
                sr.main([str(self.src), "-o", str(self.out),
                         "--rule", f"{NAME}:delete", "--strict"])
        finally:
            sr._docx_verify = orig
        self.assertEqual(cm.exception.code, 3)
        self.assertFalse(self.out.exists())

    def test_integrity_failure_without_strict_reports_failed(self):
        rec = self.dir / "r.json"
        orig = sr._docx_verify
        sr._docx_verify = lambda *a, **k: False
        try:
            with self.assertRaises(SystemExit) as cm:
                sr.main([str(self.src), "-o", str(self.out),
                         "--rule", f"{NAME}:delete",
                         "--receipt", str(rec)])
        finally:
            sr._docx_verify = orig
        self.assertEqual(cm.exception.code, 0)
        self.assertTrue(self.out.exists())
        data = json.loads(rec.read_text(encoding="utf-8"))
        self.assertFalse(data["byte_integrity_verified"])


# ---------------------------------------------------------------------------
# RD-T33: --keep-comments and --keep-properties
# ---------------------------------------------------------------------------

class RD_T33_KeepFlags(DocxBase):
    def setUp(self):
        super().setUp()
        self.src = self.write_docx(build_docx(**DESIGN_PARTS))

    def test_keep_comments_keeps_and_masks_the_comment(self):
        out = self.dir / "out.docx"
        rec = self.dir / "r.json"
        self.ok_run([self.src, "-o", out, "--receipt", rec,
                     "--rule", f"{NAME}:same-value", "--keep-comments"])
        zf = zipfile.ZipFile(out)
        try:
            self.assertIn("word/comments.xml", zf.namelist())
            com = parse_part(zf.read("word/comments.xml"))
            self.assertEqual(para_texts(com),
                             [f"[REDACTED]1さんの分も確認お願いします。"])
            # the author attribute of the kept comment stays (matching
            # covers paragraph text, not attributes)
            self.assertEqual(list(com.iter(w("comment")))[0].get(
                w("author")), "鈴木花子")
        finally:
            zf.close()
        data = json.loads(rec.read_text(encoding="utf-8"))
        self.assertEqual(data["docx"]["removed_comments"], 0)
        self.assertEqual(data["docx"]["processed_parts"]["comments"], 1)
        # body name + footnote name + the comment's own name
        self.assertEqual(data["total_redactions"], 3)

    def test_keep_properties_keeps_the_document_properties(self):
        out = self.dir / "out.docx"
        rec = self.dir / "r.json"
        self.ok_run([self.src, "-o", out, "--receipt", rec,
                     "--rule", f"{NAME}:same-value",
                     "--keep-properties"])
        zf = zipfile.ZipFile(out)
        try:
            core = zf.read("docProps/core.xml").decode("utf-8")
            self.assertIn(NAME, core)
            app = zf.read("docProps/app.xml").decode("utf-8")
            self.assertIn("鈴木株式会社", app)
        finally:
            zf.close()
        data = json.loads(rec.read_text(encoding="utf-8"))
        self.assertEqual(data["docx"]["emptied_properties"], 0)


# ---------------------------------------------------------------------------
# RD-T34: tracked changes are accepted
# ---------------------------------------------------------------------------

REVISIONS_BODY = (
    # paragraph 1: an insertion the acceptance keeps and masks
    para('<w:ins w:id="1" w:author="A" w:date="2026-01-01T00:00:00Z">'
         + run(NAME) + "</w:ins>" + run("の記録"))
    # paragraph 2: a deletion the acceptance removes
    + para('<w:del w:id="2" w:author="A" w:date="2026-01-01T00:00:00Z">'
           '<w:r><w:delText>消える</w:delText></w:r></w:del>'
           + run("残る"))
    # paragraphs 3 and 4: a deleted paragraph mark merges them
    + '<w:p><w:pPr><w:rPr><w:del w:id="3" w:author="A" '
      'w:date="2026-01-01T00:00:00Z"/></w:rPr></w:pPr>'
      + run("前半") + "</w:p>"
    + para(run("後半"))
    # paragraph 5: a run property change record is dropped
    + para('<w:r><w:rPr><w:b/><w:rPrChange w:id="4" w:author="A" '
           'w:date="2026-01-01T00:00:00Z"><w:rFonts/></w:rPrChange>'
           '</w:rPr><w:t>書式変更</w:t></w:r>')
    # a table whose second row is marked deleted
    + '<w:tbl><w:tr><w:tc>' + para(run("残る行")) + '</w:tc></w:tr>'
      '<w:tr><w:trPr><w:del w:id="5" w:author="A" '
      'w:date="2026-01-01T00:00:00Z"/></w:trPr><w:tc>'
      + para(run("消える行")) + '</w:tc></w:tr></w:tbl>')

REVISIONS_PARTS = dict(document_body=REVISIONS_BODY)


class RD_T34_Revisions(DocxBase):
    def setUp(self):
        super().setUp()
        self.src = self.write_docx(build_docx(**REVISIONS_PARTS))
        self.out = self.dir / "out.docx"
        self.rec = self.dir / "r.json"

    def test_accept_leaves_the_post_acceptance_body(self):
        self.ok_run([self.src, "-o", self.out, "--receipt", self.rec,
                     "--rule", f"{NAME}:same-value"])
        zf = zipfile.ZipFile(self.out)
        try:
            data = zf.read("word/document.xml").decode("utf-8")
        finally:
            zf.close()
        # no tracked-change marker survives
        for marker in ("<w:ins ", "<w:del ", "<w:delText", "rPrChange",
                       "消える", "消える行"):
            self.assertNotIn(marker, data)
        doc = parse_part(data.encode("utf-8"))
        texts = para_texts(doc)
        self.assertEqual(texts[0], "[REDACTED]1の記録")
        self.assertEqual(texts[1], "残る")
        # the deleted paragraph mark merged the two paragraphs
        self.assertEqual(texts[2], "前半後半")
        self.assertEqual(texts[3], "書式変更")
        self.assertEqual(texts[4], "残る行")
        self.assertEqual(len(texts), 5)
        rec = json.loads(self.rec.read_text(encoding="utf-8"))
        self.assertEqual(rec["docx"]["removed_revisions"], 5)
        self.assertTrue(rec["byte_integrity_verified"])


# ---------------------------------------------------------------------------
# RD-T35: text boxes, headers and footers
# ---------------------------------------------------------------------------

TEXTBOX_BODY = (
    para(run("本文"))
    + '<w:p><w:r><mc:AlternateContent xmlns:mc="http://schemas.'
      'openxmlformats.org/markup-compatibility/2006">'
      '<mc:Choice Requires="wps"><w:drawing><wp:anchor><a:graphic '
      'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
      '<a:graphicData uri="http://schemas.microsoft.com/office/word/'
      '2010/wordprocessingShape"><wps:wsp><wps:txbx><w:txbxContent>'
      + para(run("箱の中の" + NAME))
      + '</w:txbxContent></wps:txbx></wps:wsp></a:graphicData>'
      '</a:graphic></wp:anchor></w:drawing></mc:Choice>'
      '<mc:Fallback><w:pict><v:shape><v:textbox><w:txbxContent>'
      + para(run("箱の中の" + NAME))
      + '</w:txbxContent></v:textbox></v:shape></w:pict></mc:Fallback>'
      '</mc:AlternateContent></w:r></w:p>')

HEADER_XML = f'<w:hdr xmlns:w="{W_NS}">' + para(run(NAME + "の書類")) + "</w:hdr>"
FOOTER_XML = f'<w:ftr xmlns:w="{W_NS}">' + para(run(PHONE)) + "</w:ftr>"


class RD_T35_TextboxHeaderFooter(DocxBase):
    def setUp(self):
        super().setUp()
        self.src = self.write_docx(build_docx(
            TEXTBOX_BODY, header_xml=HEADER_XML, footer_xml=FOOTER_XML))
        self.out = self.dir / "out.docx"
        self.rec = self.dir / "r.json"

    def test_textbox_header_and_footer_are_masked(self):
        self.ok_run([self.src, "-o", self.out, "--receipt", self.rec,
                     "--rule", f"{NAME}:same-value",
                     "--builtin", "phone-jp:same-value"])
        zf = zipfile.ZipFile(self.out)
        try:
            doc = zf.read("word/document.xml").decode("utf-8")
            # both the DrawingML choice and the VML fallback carry the
            # masked text; no raw name survives anywhere
            self.assertEqual(doc.count("[REDACTED]1"), 2)
            self.assertNotIn(NAME, doc)
            # the host paragraph itself carries no box text (the box
            # paragraphs are processed on their own)
            root = parse_part(zf.read("word/document.xml"))
            texts = para_texts(root)
            self.assertEqual(texts[0], "本文")
            hdr = parse_part(zf.read("word/header1.xml"))
            self.assertEqual(para_texts(hdr)[0], "[REDACTED]1の書類")
            ftr = parse_part(zf.read("word/footer1.xml"))
            self.assertEqual(para_texts(ftr)[0], "[REDACTED]2")
        finally:
            zf.close()
        rec = json.loads(self.rec.read_text(encoding="utf-8"))
        self.assertEqual(rec["docx"]["processed_parts"],
                         {"body": 1, "footnotes": 0, "endnotes": 0,
                          "header": 1, "footer": 1, "comments": 0})


# ---------------------------------------------------------------------------
# RD-T36: the format gate (encrypted, broken, duplicates, limits)
# ---------------------------------------------------------------------------

class RD_T36_FormatGate(DocxBase):
    def setUp(self):
        super().setUp()
        self.good = build_docx(**DESIGN_PARTS)

    def run_rc2_inprocess(self, data, name="in.docx", out="out.docx"):
        src = self.dir / name
        src.write_bytes(data)
        dst = self.dir / out
        with self.assertRaises(SystemExit) as cm:
            sr.main([str(src), "-o", str(dst),
                     "--rule", f"{NAME}:delete"])
        self.assertEqual(cm.exception.code, 2, cm.exception)
        self.assertFalse(dst.exists())

    def run_rc2(self, data, name="in.docx", out="out.docx"):
        src = self.dir / name
        src.write_bytes(data)
        dst = self.dir / out
        proc = self.run_cli([src, "-o", dst,
                             "--rule", f"{NAME}:delete"])
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertFalse(dst.exists())
        return proc

    def test_not_a_zip(self):
        proc = self.run_rc2(b"this is not a zip archive at all........")
        self.assertIn("docx を読めません", proc.stderr)

    def test_truncated_zip(self):
        proc = self.run_rc2(self.good[: len(self.good) // 2])
        self.assertIn("docx を読めません", proc.stderr)

    def test_zip_without_document_xml(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("[Content_Types].xml", DECL + "<Types/>")
        self.run_rc2(buf.getvalue())

    def test_encrypted_package(self):
        data = build_docx(**DESIGN_PARTS)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            src_zip = zipfile.ZipFile(io.BytesIO(data))
            for zi in src_zip.infolist():
                zf.writestr(zi, src_zip.read(zi.filename))
            zf.writestr("EncryptionInfo", b"agile-encryption-info")
            zf.writestr("EncryptedPackage", b"\x00" * 64)
        self.run_rc2(buf.getvalue())

    def test_duplicate_part_names(self):
        data = build_docx(**DESIGN_PARTS)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            src_zip = zipfile.ZipFile(io.BytesIO(data))
            for zi in src_zip.infolist():
                zf.writestr(zi, src_zip.read(zi.filename))
            zf.writestr("word/document.xml", DECL + "<w:document/>")
        self.run_rc2(buf.getvalue())

    def test_entry_count_limit(self):
        orig = sr.MAX_DOCX_ENTRIES
        sr.MAX_DOCX_ENTRIES = 2
        try:
            self.run_rc2_inprocess(self.good)
        finally:
            sr.MAX_DOCX_ENTRIES = orig

    def test_total_size_limit(self):
        orig = sr.MAX_DOCX_TOTAL_UNCOMPRESSED
        sr.MAX_DOCX_TOTAL_UNCOMPRESSED = 64
        try:
            self.run_rc2_inprocess(self.good)
        finally:
            sr.MAX_DOCX_TOTAL_UNCOMPRESSED = orig

    def test_compression_ratio_limit(self):
        in_zf = zipfile.ZipFile(io.BytesIO(self.good))
        ratios = [zi.file_size / zi.compress_size
                  for zi in in_zf.infolist() if zi.compress_size]
        in_zf.close()
        orig = sr.MAX_DOCX_COMPRESSION_RATIO
        # a limit just under the densest part of the fixture fires the
        # gate on the same input
        sr.MAX_DOCX_COMPRESSION_RATIO = max(ratios) * 0.9
        try:
            self.run_rc2_inprocess(self.good)
        finally:
            sr.MAX_DOCX_COMPRESSION_RATIO = orig


# ---------------------------------------------------------------------------
# RD-T37: the receipt vocabulary, the folder path and the public README
# ---------------------------------------------------------------------------

class RD_T37_Contract(DocxBase):
    def test_the_receipt_vocabulary_matches_the_constants(self):
        self.assertEqual(
            set(sr.DOCX_RECEIPT_KEYS),
            {"processed_parts", "removed_comments", "removed_revisions",
             "emptied_properties", "unprocessed_parts",
             "integrity_definition"})
        self.assertEqual(
            set(sr.DOCX_PART_TYPES),
            {"body", "footnotes", "endnotes", "header", "footer",
             "comments"})

    def test_the_readmes_carry_the_vocabulary(self):
        for name in ("README.md", "README.ja.md"):
            text = (REPO / name).read_text(encoding="utf-8")
            for word in sr.DOCX_PART_TYPES + sr.DOCX_RECEIPT_KEYS:
                self.assertIn(word, text, f"{name}: {word}")
            self.assertIn("Copyright (c) 2026 Kai IWASAKI", text)

    def test_folder_with_docx_shares_the_symbol_counter(self):
        notes = self.dir / "notes"
        notes.mkdir()
        (notes / "a.txt").write_bytes(
            f"{NAME}のテキスト\n".encode("utf-8"))
        (notes / "b.docx").write_bytes(build_docx(
            para(run(NAME + "のワード")),
            core_xml=CORE_XML, app_xml=APP_XML,
            comments_xml=COMMENTS_XML))
        out = self.dir / "out"
        rec = self.dir / "r.json"
        proc = self.run_cli([notes, "-o", out, "--receipt", rec,
                             "--rule", f"{NAME}:same-value"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual((out / "a.txt").read_bytes(),
                         "[REDACTED]1のテキスト\n".encode("utf-8"))
        doc_out = out / "b.docx"
        zf = zipfile.ZipFile(doc_out)
        try:
            doc = parse_part(zf.read("word/document.xml"))
            self.assertEqual(para_texts(doc)[0], "[REDACTED]1のワード")
            self.assertNotIn("word/comments.xml", zf.namelist())
        finally:
            zf.close()
        rec = json.loads(rec.read_text(encoding="utf-8"))
        self.assertEqual(rec["totals"]["files"], 2)
        self.assertEqual(rec["totals"]["redactions"], 2)
        self.assertEqual([s["symbol"] for s in rec["symbols"]],
                         ["[REDACTED]1"])
        docx_record = rec["files"][1]
        self.assertIn("docx", docx_record)
        self.assertEqual(docx_record["docx"]["removed_comments"], 1)
        self.assertEqual(docx_record["docx"]["emptied_properties"], 4)
        self.assertTrue(docx_record["byte_integrity_verified"])

    def test_broken_docx_in_a_folder_writes_nothing_rc1(self):
        notes = self.dir / "notes"
        notes.mkdir()
        (notes / "a.txt").write_bytes("テキスト\n".encode("utf-8"))
        (notes / "b.docx").write_bytes(b"not a zip archive at all.......")
        out = self.dir / "out"
        proc = self.run_cli([notes, "-o", out,
                             "--rule", "テキスト:delete"])
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertFalse(out.exists())


# ---------------------------------------------------------------------------
# RD-T38: the 0.13.0 invariance (measured on the v0.13.0 tree)
# ---------------------------------------------------------------------------

FIXTURE_BYTES = b"TEL 090-1234-5678 secret note\n"
OUTPUT_0_13_0 = b"TEL  secret note\n"
RECEIPT_0_13_0 = {
    "byte_integrity_verified": True,
    "input_bytes": 30,
    "output_bytes": 17,
    "pattern_appearance_in_output": "none",
    "redactions": [
        {
            "content_sha256": (
                "522d69851a96e9603eba545c59de1c0b5808cfbb0978ede5e7f0c5ab4"
                "7bfa9aa"),
            "end": 17,
            "length": 13,
            "matcher": "builtin:phone-jp",
            "mode": "delete",
            "replacement_length": 0,
            "rule_index": 1,
            "start": 4,
        },
    ],
    "total_redactions": 1,
}

FOLDER_RECEIPT_0_13_0 = {
    "files": [
        {"index": 1,
         "path_sha256": "18b7cb099a9ea3f50ba899b5ba81e0d377a5f3b16f8f6"
                        "eeb8b3e58cd4692b993",
         "input_bytes": 55, "output_bytes": 52, "total_redactions": 2,
         "byte_integrity_verified": True,
         "pattern_appearance_in_output": "none",
         "redactions": [
             {"rule_index": 1, "matcher": "literal", "mode": "same-value",
              "start": 0, "end": 12, "length": 12,
              "content_sha256": "14dfff2430ff9111e8493c56c2de239c1d300d8"
                                "480770cb7ec7fbaf10769230f",
              "replacement_length": 11},
             {"rule_index": 2, "matcher": "builtin:phone-jp",
              "mode": "same-value", "start": 31, "end": 44, "length": 13,
              "content_sha256": "522d69851a96e9603eba545c59de1c0b5808cf"
                                "bb0978ede5e7f0c5ab47bfa9aa",
              "replacement_length": 11}]},
        {"index": 2,
         "path_sha256": "ffa0da5d885fba09d903c782713b6b098c8cf21f56a3a3"
                        "5d9aa920613220d2e1",
         "input_bytes": 58, "output_bytes": 54, "total_redactions": 3,
         "byte_integrity_verified": True,
         "pattern_appearance_in_output": "none",
         "redactions": [
             {"rule_index": 1, "matcher": "literal", "mode": "same-value",
              "start": 0, "end": 12, "length": 12,
              "content_sha256": "14dfff2430ff9111e8493c56c2de239c1d300d8"
                                "480770cb7ec7fbaf10769230f",
              "replacement_length": 11},
             {"rule_index": 2, "matcher": "builtin:phone-jp",
              "mode": "same-value", "start": 24, "end": 37, "length": 13,
              "content_sha256": "522d69851a96e9603eba545c59de1c0b5808cf"
                                "bb0978ede5e7f0c5ab47bfa9aa",
              "replacement_length": 11},
             {"rule_index": 2, "matcher": "builtin:phone-jp",
              "mode": "same-value", "start": 42, "end": 54, "length": 12,
              "content_sha256": "c199a0c08bebab875de1c60e6fafc7578bebff"
                                "19b3723a1a4f59cfb237e33c0d",
              "replacement_length": 11}]},
        {"index": 3,
         "path_sha256": "35246d616d9161b6a5e70393892e3d8aa0f5cf02651736"
                        "99c5da8c836f07960a",
         "input_bytes": 41, "output_bytes": 39, "total_redactions": 2,
         "byte_integrity_verified": True,
         "pattern_appearance_in_output": "none",
         "redactions": [
             {"rule_index": 1, "matcher": "literal", "mode": "same-value",
              "start": 0, "end": 12, "length": 12,
              "content_sha256": "14dfff2430ff9111e8493c56c2de239c1d300d8"
                                "480770cb7ec7fbaf10769230f",
              "replacement_length": 11},
             {"rule_index": 2, "matcher": "builtin:phone-jp",
              "mode": "same-value", "start": 25, "end": 37, "length": 12,
              "content_sha256": "c199a0c08bebab875de1c60e6fafc7578bebff"
                                "19b3723a1a4f59cfb237e33c0d",
              "replacement_length": 11}]},
        {"index": 4,
         "path_sha256": "41e2729b3e1671f1b8db30d0e4d0ff9f6ccef7f550913e"
                        "c49d1b8d1f06d34eb2",
         "input_bytes": 13, "output_bytes": 13, "total_redactions": 0,
         "byte_integrity_verified": True,
         "pattern_appearance_in_output": "none",
         "redactions": []}],
    "totals": {"files": 4, "redactions": 7, "skipped_files": 1,
               "skipped_hidden_dirs": 1, "name_matches": 1},
    "symbols": [
        {"symbol": "[REDACTED]1", "occurrences": 3, "files": 3},
        {"symbol": "[REDACTED]2", "occurrences": 2, "files": 2},
        {"symbol": "[REDACTED]3", "occurrences": 2, "files": 2}],
}


class RD_T38_Invariance(DocxBase):
    """Receipt, output, exit codes and wording stay at 0.13.0."""

    def test_receipt_output_and_exit_codes_match_0_13_0(self):
        inp = self.dir / "in.txt"
        inp.write_bytes(FIXTURE_BYTES)
        out = self.dir / "out.txt"
        rec = self.dir / "receipt.json"
        ok = self.run_cli([inp, "-o", out, "--receipt", rec,
                           "--builtin", "phone-jp:delete"])
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(out.read_bytes(), OUTPUT_0_13_0)
        self.assertEqual(
            json.loads(rec.read_text(encoding="utf-8")), RECEIPT_0_13_0)
        missing = self.run_cli([self.dir / "absent.txt",
                                "-o", str(self.dir / "o1.txt"),
                                "--builtin", "phone-jp:delete"])
        self.assertEqual(missing.returncode, 1)
        self.assertIn("入力ファイルを読めません", missing.stderr)
        refused = self.run_cli([inp, "-o", str(self.dir / "o2.txt"),
                                "--region", "0,0,1,1:delete"])
        self.assertEqual(refused.returncode, 2)
        self.assertIn("input is not a PNG file", refused.stderr)

    def test_folder_receipt_matches_0_13_0(self):
        notes = self.dir / "notes"
        (notes / "sub").mkdir(parents=True)
        (notes / "a.txt").write_bytes(
            f"{NAME}です。連絡は {PHONE} まで。\n".encode("utf-8"))
        (notes / "b.txt").write_bytes(
            f"{NAME}さんへ。{PHONE} と 03-1234-5678。\n".encode("utf-8"))
        (notes / "sub" / "c.md").write_bytes(
            f"{NAME}の電話は 03-1234-5678。\n".encode("utf-8"))
        (notes / "sub" / f"{NAME}の予定.md").write_bytes(
            "予定表。\n".encode("utf-8"))
        (notes / "img.png").write_bytes(b"\x89PNG-not-really")
        (notes / ".obsidian").mkdir()
        (notes / ".obsidian" / "x.md").write_bytes(b"hidden\n")
        out = self.dir / "out"
        rec = self.dir / "receipt.json"
        ok = self.run_cli([notes, "-o", out, "--receipt", rec,
                           "--rule", f"{NAME}:same-value",
                           "--builtin", "phone-jp:same-value"])
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(
            json.loads(rec.read_text(encoding="utf-8")),
            FOLDER_RECEIPT_0_13_0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
