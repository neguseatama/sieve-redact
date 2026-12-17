#!/usr/bin/env python3
"""Sieve Redact v0.13.0 — folder-wide batch masking acceptance tests.

Spec summary (pinned by these tests):
  - ``sieve_redact.py INPUT_DIR -o OUT_DIR`` masks every regular file
    under INPUT_DIR whose extension matches ``--ext`` (default
    ``.md,.txt``, case-insensitive, comma-separated). Folders whose
    names start with ``.`` are not processed; symlinks are not
    followed; the processing order is the relative path (``/``
    separators) in ascending code point order, listed through the real
    spellings (``os.listdir`` view).
  - The symbol counter (``label`` / ``alias`` / ``same-value``) is one
    counter across all files in that order, and the ``same-value``
    duplicate table is one table for the whole folder: the same value
    gets the same symbol in every file.
  - OUT_DIR must be a new folder (existing -> rc2, nothing written) and
    must not overlap the input folder (same, inside, parent -> rc2).
    All files are processed and verified in memory before anything is
    written: one unreadable or undecodable file writes nothing (rc1);
    ``--strict`` writes nothing when any byte-integrity check fails
    (rc3). ``--region`` cannot be combined with a folder input (rc2).
  - The folder receipt (JSON and stdout) carries numbers and counts
    only — no paths and no body text. New vocabulary: the ``--ext``
    option and the receipt keys ``files``, ``index``, ``path_sha256``,
    ``totals``, ``skipped_files``, ``skipped_hidden_dirs``,
    ``name_matches``, ``symbols``, ``symbol``, ``occurrences``.
  - Single-file usage is unchanged (the existing suites pin its output
    and receipt byte for byte).
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "sieve_redact.py"
sys.path.insert(0, str(REPO))

import sieve_redact as sr  # noqa: E402


def run_cli(args):
    return subprocess.run(
        [sys.executable, str(SCRIPT)] + [str(a) for a in args],
        capture_output=True, text=True, encoding="utf-8", errors="replace")


# the folder fixture shared by the acceptance tests (UTF-8, LF, every
# file ends with a newline)
NAME = "鈴木一郎"
A_TXT = f"{NAME}です。連絡は 090-1234-5678 まで。\n"
B_TXT = f"{NAME}さんへ。090-1234-5678 と 03-1234-5678。\n"
C_MD = f"{NAME}の電話は 03-1234-5678。\n"
PLAN_MD = "予定表。\n"
PLAN_NAME = f"{NAME}の予定.md"


def make_notes(root):
    """The chapter fixture: notes/ with two skipped entries."""
    (root / "a.txt").write_bytes(A_TXT.encode("utf-8"))
    (root / "b.txt").write_bytes(B_TXT.encode("utf-8"))
    (root / "sub").mkdir()
    (root / "sub" / "c.md").write_bytes(C_MD.encode("utf-8"))
    (root / "sub" / PLAN_NAME).write_bytes(PLAN_MD.encode("utf-8"))
    (root / "img.png").write_bytes(b"\x89PNG-not-really")
    (root / ".obsidian").mkdir()
    (root / ".obsidian" / "x.md").write_bytes(b"hidden\n")


class FolderBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.dir = Path(tmp.name)
        self.addCleanup(tmp.cleanup)

    def ok_run(self, args):
        proc = run_cli(args)
        self.assertEqual(
            proc.returncode, 0,
            "rc=%d\nstdout:\n%s\nstderr:\n%s"
            % (proc.returncode, proc.stdout, proc.stderr))
        return proc

    def write(self, rel, data):
        """rel uses / separators; data is str (UTF-8) or bytes."""
        p = self.dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            p.write_bytes(data)
        else:
            p.write_bytes(data.encode("utf-8"))
        return p


# ---------------------------------------------------------------------------
# the folder fixture with the same-value rules (chapter expectations)
# ---------------------------------------------------------------------------

class FolderSameValueCh5(FolderBase):
    def setUp(self):
        super().setUp()
        self.notes = self.dir / "notes"
        self.notes.mkdir()
        make_notes(self.notes)
        self.out = self.dir / "out"
        self.receipt = self.dir / "r.json"

    def run_folder(self, extra):
        return self.ok_run(
            [self.notes, "-o", self.out,
             "--receipt", self.receipt] + list(extra))

    def test_chapter5_same_value(self):
        proc = self.run_folder(
            ["--rule", f"{NAME}:same-value",
             "--builtin", "phone-jp:same-value"])
        self.assertEqual(
            (self.out / "a.txt").read_bytes(),
            "[REDACTED]1です。連絡は [REDACTED]2 まで。\n".encode("utf-8"))
        self.assertEqual(
            (self.out / "b.txt").read_bytes(),
            "[REDACTED]1さんへ。[REDACTED]2 と [REDACTED]3。\n".encode("utf-8"))
        self.assertEqual(
            (self.out / "sub" / "c.md").read_bytes(),
            "[REDACTED]1の電話は [REDACTED]3。\n".encode("utf-8"))
        self.assertEqual(
            (self.out / "sub" / PLAN_NAME).read_bytes(),
            PLAN_MD.encode("utf-8"))
        self.assertFalse((self.out / "img.png").exists())
        self.assertFalse((self.out / ".obsidian").exists())
        # the input folder is unchanged
        self.assertEqual((self.notes / "a.txt").read_bytes(),
                         A_TXT.encode("utf-8"))
        self.assertEqual((self.notes / "b.txt").read_bytes(),
                         B_TXT.encode("utf-8"))
        self.assertEqual((self.notes / "sub" / "c.md").read_bytes(),
                         C_MD.encode("utf-8"))
        rec = json.loads(self.receipt.read_text(encoding="utf-8"))
        self.assertEqual(rec["totals"], {
            "files": 4, "redactions": 7, "skipped_files": 1,
            "skipped_hidden_dirs": 1, "name_matches": 1})
        files = rec["files"]
        self.assertEqual([f["index"] for f in files], [1, 2, 3, 4])
        # the processing order: relative paths in ascending code point order
        for f, rel in zip(files, ["a.txt", "b.txt", "sub/c.md",
                                  f"sub/{PLAN_NAME}"]):
            self.assertEqual(
                f["path_sha256"],
                hashlib.sha256(rel.encode("utf-8")).hexdigest())
        self.assertEqual([f["total_redactions"] for f in files],
                         [2, 3, 2, 0])
        self.assertTrue(all(f["byte_integrity_verified"] for f in files))
        self.assertTrue(
            all(f["pattern_appearance_in_output"] == "none"
                for f in files))
        self.assertEqual(rec["symbols"], [
            {"symbol": "[REDACTED]1", "occurrences": 3, "files": 3},
            {"symbol": "[REDACTED]2", "occurrences": 2, "files": 2},
            {"symbol": "[REDACTED]3", "occurrences": 2, "files": 2},
        ])
        # the receipt carries no body and no paths (numbers, counts,
        # hashes only)
        blob = self.receipt.read_text(encoding="utf-8") + proc.stdout
        for banned in (NAME, "090", "1234", "a.txt", "予定"):
            self.assertNotIn(banned, blob)
        # per-file redactions keep the single-file entry shape
        self.assertEqual(len(files[0]["redactions"]), 2)
        for entry in files[0]["redactions"]:
            self.assertEqual(
                set(entry),
                {"rule_index", "matcher", "mode", "start", "end",
                 "length", "content_sha256", "replacement_length"})

    def test_order_is_deterministic_across_runs(self):
        self.run_folder(
            ["--rule", f"{NAME}:same-value",
             "--builtin", "phone-jp:same-value"])
        first = self.receipt.read_bytes()
        second_out = self.dir / "out2"
        second_rec = self.dir / "r2.json"
        self.ok_run([self.notes, "-o", second_out,
                     "--receipt", second_rec,
                     "--rule", f"{NAME}:same-value",
                     "--builtin", "phone-jp:same-value"])
        self.assertEqual(first, second_rec.read_bytes())

    def test_label_counter_runs_through_files(self):
        self.run_folder(["--rule", f"{NAME}:label"])
        self.assertEqual(
            (self.out / "a.txt").read_bytes(),
            f"[REDACTED]1です。連絡は 090-1234-5678 まで。\n".encode("utf-8"))
        self.assertEqual(
            (self.out / "b.txt").read_bytes(),
            f"[REDACTED]2さんへ。090-1234-5678 と 03-1234-5678。\n"
            .encode("utf-8"))
        self.assertEqual(
            (self.out / "sub" / "c.md").read_bytes(),
            f"[REDACTED]3の電話は 03-1234-5678。\n".encode("utf-8"))

    def test_alias_counter_runs_through_files(self):
        self.run_folder(["--rule", f"{NAME}:alias"])
        rec = json.loads(self.receipt.read_text(encoding="utf-8"))
        self.assertEqual(rec["totals"]["redactions"], 3)
        symbols = rec["symbols"]
        self.assertEqual([s["symbol"] for s in symbols],
                         ["[REDACTED]1", "[REDACTED]2", "[REDACTED]3"])
        self.assertEqual([s["occurrences"] for s in symbols], [1, 1, 1])
        self.assertEqual([s["files"] for s in symbols], [1, 1, 1])

    def test_symbols_key_appears_only_for_symbol_modes(self):
        # delete rules emit no symbols: the key stays out of the receipt
        self.run_folder(["--rule", f"{NAME}:delete"])
        rec = json.loads(self.receipt.read_text(encoding="utf-8"))
        self.assertNotIn("symbols", rec)
        self.assertEqual(rec["totals"]["redactions"], 3)
        # a label rule with no match keeps the key with an empty list
        out2 = self.dir / "out2"
        rec2_path = self.dir / "r2.json"
        self.ok_run([self.notes, "-o", out2, "--receipt", rec2_path,
                     "--rule", "存在しない値:label"])
        rec2 = json.loads(rec2_path.read_text(encoding="utf-8"))
        self.assertEqual(rec2["symbols"], [])


# ---------------------------------------------------------------------------
# output destination rules: new folder only, no overlap, rc2
# ---------------------------------------------------------------------------

class FolderDestinationRules(FolderBase):
    def setUp(self):
        super().setUp()
        self.notes = self.dir / "notes"
        self.notes.mkdir()
        make_notes(self.notes)

    def run_rc(self, out_rel, args=()):
        proc = run_cli([self.notes, "-o", self.dir / out_rel,
                        "--rule", f"{NAME}:delete"] + list(args))
        return proc

    def test_existing_output_folder_rc2_nothing_written(self):
        existing = self.dir / "out"
        existing.mkdir()
        (existing / "keep.txt").write_bytes(b"keep\n")
        proc = self.run_rc("out")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual((existing / "keep.txt").read_bytes(), b"keep\n")
        self.assertEqual(list(existing.iterdir()), [existing / "keep.txt"])

    def test_existing_output_file_rc2(self):
        (self.dir / "out").write_bytes(b"x")
        self.assertEqual(self.run_rc("out").returncode, 2)

    def test_output_inside_input_rc2(self):
        self.assertEqual(self.run_rc("notes/out").returncode, 2)
        self.assertFalse((self.notes / "out").exists())

    def test_output_is_input_rc2(self):
        proc = run_cli([self.notes, "-o", self.notes,
                        "--rule", f"{NAME}:delete"])
        self.assertEqual(proc.returncode, 2)

    def test_output_is_input_parent_rc2(self):
        # the parent of the input folder always exists, so the
        # existing-destination rule refuses it
        proc = run_cli([self.notes, "-o", self.dir,
                        "--rule", f"{NAME}:delete"])
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(list(self.dir.glob("a.txt")), [])

    def test_region_combined_with_folder_rc2(self):
        proc = run_cli([self.notes, "-o", self.dir / "out",
                        "--region", "0,0,2,2:delete"])
        self.assertEqual(proc.returncode, 2)
        self.assertFalse((self.dir / "out").exists())


# ---------------------------------------------------------------------------
# one commit for the whole set: nothing is written on any failure
# ---------------------------------------------------------------------------

class FolderAllOrNothing(FolderBase):
    def setUp(self):
        super().setUp()
        self.notes = self.dir / "notes"
        self.notes.mkdir()
        make_notes(self.notes)
        # an extra file that cannot be decoded
        (self.notes / "bad.md").write_bytes(b"\xff\xfe\x00bad")

    def test_undecodable_file_writes_nothing_rc1(self):
        out = self.dir / "out"
        receipt = self.dir / "r.json"
        proc = run_cli([self.notes, "-o", out,
                        "--rule", f"{NAME}:delete",
                        "--receipt", receipt])
        self.assertEqual(proc.returncode, 1)
        self.assertFalse(out.exists())
        self.assertFalse(receipt.exists())

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_unreadable_file_writes_nothing_rc1(self):
        # the undecodable fixture file would fail first; drop it so the
        # permission failure is the one that stops the run
        self.notes.joinpath("bad.md").unlink()
        blocked = self.notes / "locked.md"
        blocked.write_bytes("秘密のメモ\n".encode("utf-8"))
        blocked.chmod(0o000)
        try:
            out = self.dir / "out"
            proc = run_cli([self.notes, "-o", out,
                            "--rule", f"{NAME}:delete"])
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(out.exists())
        finally:
            blocked.chmod(0o644)

    def test_strict_blocks_everything_on_forced_integrity_failure(self):
        self.notes.joinpath("bad.md").unlink()
        out = self.dir / "out"
        orig = sr.verify_byte_integrity
        sr.verify_byte_integrity = lambda *a, **k: False
        try:
            with self.assertRaises(SystemExit) as cm:
                sr.main([str(self.notes), "-o", str(out),
                         "--rule", f"{NAME}:delete", "--strict"])
        finally:
            sr.verify_byte_integrity = orig
        self.assertEqual(cm.exception.code, 3)
        self.assertFalse(out.exists())

    def test_strict_passes_when_integrity_holds(self):
        self.notes.joinpath("bad.md").unlink()
        out = self.dir / "out"
        proc = run_cli([self.notes, "-o", out,
                        "--rule", f"{NAME}:delete", "--strict"])
        self.assertEqual(proc.returncode, 0)
        self.assertTrue((out / "a.txt").exists())


# ---------------------------------------------------------------------------
# targets: hidden folders, extensions, symlinks
# ---------------------------------------------------------------------------

class FolderTargets(FolderBase):
    def test_ext_list_selects_processed_files(self):
        root = self.dir / "notes"
        root.mkdir()
        make_notes(root)
        out = self.dir / "out"
        receipt = self.dir / "r.json"
        proc = run_cli([root, "-o", out, "--receipt", receipt,
                        "--ext", ".txt",
                        "--rule", f"{NAME}:delete"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rec = json.loads(receipt.read_text(encoding="utf-8"))
        # only the two .txt files are processed; the two .md files and
        # the png are skipped (the hidden folder adds its own counter)
        self.assertEqual(rec["totals"], {
            "files": 2, "redactions": 2, "skipped_files": 3,
            "skipped_hidden_dirs": 1, "name_matches": 0})
        self.assertTrue((out / "a.txt").exists())
        self.assertFalse((out / "sub" / "c.md").exists())

    def test_ext_is_case_insensitive_and_accepts_bare_names(self):
        root = self.dir / "notes"
        root.mkdir()
        (root / "up.MD").write_bytes("メモ\n".encode("utf-8"))
        (root / "low.md").write_bytes("メモ\n".encode("utf-8"))
        (root / "keep.txt").write_bytes("保持\n".encode("utf-8"))
        out = self.dir / "out"
        receipt = self.dir / "r.json"
        proc = run_cli([root, "-o", out, "--receipt", receipt,
                        "--ext", "MD",
                        "--rule", "メモ:delete"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rec = json.loads(receipt.read_text(encoding="utf-8"))
        self.assertEqual(rec["totals"]["files"], 2)
        self.assertEqual(rec["totals"]["skipped_files"], 1)
        self.assertTrue((out / "up.MD").exists())
        self.assertEqual((out / "up.MD").read_bytes().decode("utf-8"), "\n")

    def test_ext_usage_errors(self):
        root = self.dir / "notes"
        root.mkdir()
        make_notes(root)
        for bad in ("", ",", ",,", " . "):
            proc = run_cli([root, "-o", self.dir / "out",
                            "--ext", bad])
            self.assertEqual(proc.returncode, 2, msg=bad)
            self.assertFalse((self.dir / "out").exists())

    def test_nested_hidden_folder_is_not_counted(self):
        root = self.dir / "notes"
        (root / "sub" / ".git").mkdir(parents=True)
        (root / "sub" / ".git" / "config.md").write_bytes(b"x\n")
        (root / "a.md").write_bytes(b"y\n")
        out = self.dir / "out"
        receipt = self.dir / "r.json"
        proc = run_cli([root, "-o", out, "--receipt", receipt])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rec = json.loads(receipt.read_text(encoding="utf-8"))
        # the nested hidden folder is not counted (only top-level ones)
        self.assertEqual(rec["totals"]["skipped_hidden_dirs"], 0)
        self.assertEqual(rec["totals"]["files"], 1)
        self.assertFalse((out / "sub" / ".git" / "config.md").exists())

    @unittest.skipUnless(hasattr(os, "symlink"), "os.symlink unavailable")
    def test_symlinks_are_not_followed(self):
        root = self.dir / "notes"
        (root / "sub").mkdir(parents=True)
        real = self.dir / "real.md"
        real.write_bytes("秘密の本文\n".encode("utf-8"))
        (root / "link.md").symlink_to(real)
        far = self.dir / "far"
        far.mkdir()
        (far / "inside.md").write_bytes("遠くの本文\n".encode("utf-8"))
        (root / "sub" / "dirlink").symlink_to(far)
        out = self.dir / "out"
        receipt = self.dir / "r.json"
        proc = run_cli([root, "-o", out, "--receipt", receipt,
                        "--rule", "本文:delete"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse((out / "link.md").exists())
        self.assertFalse((out / "sub" / "dirlink").exists())
        self.assertFalse((out / "sub" / "dirlink" / "inside.md").exists())
        rec = json.loads(receipt.read_text(encoding="utf-8"))
        self.assertEqual(rec["totals"], {
            "files": 0, "redactions": 0, "skipped_files": 0,
            "skipped_hidden_dirs": 0, "name_matches": 0})

    def test_empty_folder_yields_empty_output(self):
        root = self.dir / "notes"
        root.mkdir()
        out = self.dir / "out"
        receipt = self.dir / "r.json"
        proc = run_cli([root, "-o", out, "--receipt", receipt])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(out.is_dir())
        self.assertEqual(list(out.iterdir()), [])
        rec = json.loads(receipt.read_text(encoding="utf-8"))
        self.assertEqual(rec["totals"], {
            "files": 0, "redactions": 0, "skipped_files": 0,
            "skipped_hidden_dirs": 0, "name_matches": 0})
        self.assertEqual(rec["files"], [])

    def test_hidden_file_with_matching_extension_is_processed(self):
        root = self.dir / "notes"
        root.mkdir()
        (root / ".note.md").write_bytes("秘密\n".encode("utf-8"))
        out = self.dir / "out"
        receipt = self.dir / "r.json"
        proc = run_cli([root, "-o", out, "--receipt", receipt,
                        "--rule", "秘密:delete"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rec = json.loads(receipt.read_text(encoding="utf-8"))
        self.assertEqual(rec["totals"]["files"], 1)
        self.assertTrue((out / ".note.md").exists())


# ---------------------------------------------------------------------------
# name matches and the from-encoding path
# ---------------------------------------------------------------------------

class FolderNameMatchesAndEncoding(FolderBase):
    def test_name_matches_counts_paths_not_content(self):
        root = self.dir / "notes"
        root.mkdir()
        (root / f"{NAME}のメモ.md").write_bytes("本文なし\n".encode("utf-8"))
        (root / "plain.md").write_bytes(f"{NAME}は本文にいる\n".encode("utf-8"))
        out = self.dir / "out"
        receipt = self.dir / "r.json"
        proc = run_cli([root, "-o", out, "--receipt", receipt,
                        "--rule", f"{NAME}:delete"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rec = json.loads(receipt.read_text(encoding="utf-8"))
        # one relative path carries the pattern; paths are not written
        self.assertEqual(rec["totals"]["name_matches"], 1)
        blob = receipt.read_text(encoding="utf-8") + proc.stdout
        self.assertNotIn(NAME, blob)
        self.assertNotIn("のメモ", blob)
        # the file whose name matches is written under the same name
        self.assertTrue((out / f"{NAME}のメモ.md").exists())
        self.assertEqual(
            (out / f"{NAME}のメモ.md").read_bytes(),
            "本文なし\n".encode("utf-8"))

    def test_from_encoding_folder(self):
        root = self.dir / "notes"
        root.mkdir()
        (root / "cp.txt").write_bytes("秘密はcp932\n".encode("cp932"))
        out = self.dir / "out"
        receipt = self.dir / "r.json"
        proc = run_cli([root, "-o", out, "--receipt", receipt,
                        "--from-encoding", "cp932",
                        "--rule", "秘密:delete"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual((out / "cp.txt").read_bytes(),
                         "はcp932\n".encode("utf-8"))
        rec = json.loads(receipt.read_text(encoding="utf-8"))
        self.assertTrue(rec["files"][0]["byte_integrity_verified"])


if __name__ == "__main__":
    unittest.main()
