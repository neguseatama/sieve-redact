#!/usr/bin/env python3
"""Sieve Redact — 決定的なテキスト redaction エンジン。

v0.1: 生文字列一致・5 様式・他バイト完全性・レシート
v0.2: 組込文字種 --builtin、語単位一致 '+' 接頭辞、
      設定ファイル --config と --from-lens
      (tests/test_v02_*.py)
v0.3: replace 様式、--from-lens twin 生成、
      phone-jp 拡張形
v0.7: 全角・異種ハイフンの正規化ビュー照合 (builtin matcher)・
      '~' 接頭辞による大小無視一致・phone-jp の 08/09 4 桁
      市外局番と短縮番号
v0.9: --from-lens の JSON 門番 — 重複キー・NaN/Infinity・未知キー・
      1 MiB 超を拒否し、エラーに JSON Pointer を付与
      (Sieve Schema Contract v1 の Redact 同梱ゲート)
v0.11: 値の別表記照合 alias MODE (第 7 MODE・--rule 専用) と
      検査桁つき組込 3 種 (mynumber / corporate-jp / card —
      「ちょうど」の桁幅の極大 digit run + 検査桁)
v0.12: same-value MODE (第 8 MODE・--rule と --builtin の両方 —
      同じ値には同じ記号・label/alias と 1 つの通しカウンタ・
      重複判定は (種類, 正規化した値))、区切りつきカード番号の
      検出 (4 桁ずつ同じ区切り・13..19 桁・Luhn・Amex の 4-6-5 と
      4-6-4 を含む)、--from-encoding (入力の文字コードを指定して
      厳密にデコードする・自動判定なし・出力は常に UTF-8)
v0.13: フォルダ全体の一括マスキング (入力がフォルダのときだけ —
      対象は --ext に合う通常ファイル・処理順は相対パスの
      コードポイント昇順・連番と same-value の表はフォルダ全体で
      1 つ・全ファイルの処理と検証の後に書き込む・受領書には
      本文もパスも載せず順序の番号とハッシュで示す)
v0.14: Word 文書 (.docx) のマスキング — 本文・表・見出し・脚注・
      文末脚注・ヘッダー・フッター・テキストボックスを
      run の区切りをまたいで照合し、置換後の書式は一致の最初の
      run に寄せる。文書プロパティは既定で除き --keep-properties で
      残す。コメントは既定で除き --keep-comments で残して
      マスキングする。変更履歴は承諾した後の本文になる。出力の
      zip は部品の順序と圧縮を保って決定的に作り直す (日時は固定値)。

コア不変条件:
  - 依存は stdlib のみ / 決定的 / オフライン / テレメトリなし
  - 入力は UTF-8 (既定) または --from-encoding で指定した文字コードの
    厳密デコード。出力は常に UTF-8
  - 他バイト完全性: マッチ区間外のバイトは 1 バイトも変えない
    (verify_byte_integrity で出力前に必ず機械検証する)。
    完全性の領域は UTF-8 — デコード済み入力を UTF-8 にした列と出力を
    比べる (既定の UTF-8 経路では元の入力バイト列と同一になる)
  - レシートに機密本文を載せない (位置・長さ・モード・ハッシュのみ)

受け入れ試験:
    python3 -m unittest discover -s tests -v
"""

import argparse
import bisect
import codecs
import hashlib
import io
import json
import os
import posixpath
import re
import sys
import tempfile
import warnings
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from collections import namedtuple

VERSION = "0.14.0"

# 画像モードで読み込む画像の画素数上限 (v0.9.1・A-1)。
# ヘッダから取得した寸法で重い処理 (画素のループ・整合検査) の前に拒否する。
# 一般的なカメラの写真 (〜50 メガピクセル級) が通る値。
MAX_IMAGE_PIXELS = 64_000_000

REGION_MODES = ("delete", "mosaic", "label", "noise", "decor", "replace")
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_SIGNATURE = b"\xff\xd8\xff"
LABEL_PREFIX_DEFAULT = "[REDACTED]"

try:
    from PIL import Image, ImageChops, ImageDraw, ImageFont
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False


def _same_target_file(input_path, output_path):
    """入力と出力が同一実体を指すか (v0.9.1・A-3)。

    出力が既に存在する場合は os.path.samefile (シンボリックリンク・
    ハードリンク・相対/絶対の表記差を実体で解決)。未作成の場合は
    解決した親ディレクトリ + ファイル名 (realpath) で比較する。
    テキスト・画像の両モードで使う。
    """
    if os.path.exists(output_path):
        try:
            return os.path.samefile(input_path, output_path)
        except OSError:
            pass
    return os.path.realpath(input_path) == os.path.realpath(output_path)


def _silent_unlink(path):
    # 失敗済み経路での後始末 — ここからの例外は無視する。
    try:
        os.unlink(path)
    except OSError:
        pass


def _adopt_output_permissions(path, tmp_name):
    """一時ファイルを出力先の権限に揃える (v0.9.1・A-4)。

    既存の出力を置き換える場合はその権限を継承し、新規作成の場合は
    直接 open(path, "wb") で作った場合と同じ 0666 & ~umask にする。
    """
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:
        cur = os.umask(0)
        os.umask(cur)
        mode = 0o666 & ~cur
    os.chmod(tmp_name, mode)


def _atomic_write(path, data):
    """一時ファイルに書いてから os.replace で置き換える (v0.9.1・A-4)。

    同じディレクトリに一時ファイルを作るため、置き換えは常に同じ
    ファイルシステム上で完結する。書き込みの途中で失敗しても既存の
    出力は壊れず、一時ファイルも残らない。成功時の内容・権限・名前は
    従来の直接書き込みと同じ。
    """
    path = Path(path)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    os.close(fd)
    try:
        with open(tmp_name, "wb") as fh:
            fh.write(data)
        _adopt_output_permissions(path, tmp_name)
        os.replace(tmp_name, path)
    except BaseException:
        _silent_unlink(tmp_name)
        raise


def _atomic_save_image(img, path):
    """画像モードの出力を原子的に書く (v0.9.1・A-4)。"""
    path = Path(path)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    os.close(fd)
    try:
        img.save(tmp_name, format="PNG")
        _adopt_output_permissions(path, tmp_name)
        os.replace(tmp_name, path)
    except BaseException:
        _silent_unlink(tmp_name)
        raise


def parse_region_spec(spec):
    # Parse x,y,w,h:MODE[:ARG]; raise ValueError on any bad input.
    parts = spec.split(":")
    if len(parts) not in (2, 3):
        raise ValueError("region format is x,y,w,h:MODE[:ARG]")
    coords = parts[0].split(",")
    if len(coords) != 4:
        raise ValueError("region needs exactly 4 coordinates")
    try:
        x, y, w, h = (int(c) for c in coords)
    except ValueError:
        raise ValueError("region coordinates must be integers")
    if w <= 0 or h <= 0:
        raise ValueError("region width and height must be positive")
    mode = parts[1]
    if mode not in REGION_MODES:
        raise ValueError("unknown region MODE: %s" % mode)
    arg = parts[2] if len(parts) == 3 else None
    if mode in ("delete", "noise") and arg is not None:
        raise ValueError("region MODE %s takes no ARG" % mode)
    if mode == "replace" and (arg is None or arg == ""):
        raise ValueError("region MODE replace requires an ARG")
    if mode == "decor":
        if arg is None or len(arg) != 6:
            raise ValueError("region MODE decor requires a RRGGBB hex color")
        try:
            int(arg, 16)
        except ValueError:
            raise ValueError("decor color must be hexadecimal RRGGBB")
    if mode == "mosaic" and arg is not None:
        try:
            if int(arg) <= 0:
                raise ValueError
        except ValueError:
            raise ValueError("mosaic ARG must be a positive integer")
    return {"x": x, "y": y, "w": w, "h": h, "mode": mode, "arg": arg}


def check_png_input(data):
    # Validate raw bytes as a supported PNG (8bit RGB/RGBA, no interlace).
    if len(data) < 33 or data[:8] != PNG_SIGNATURE:
        raise ValueError("input is not a PNG file")
    if data[12:16] != b"IHDR":
        raise ValueError("input is not a PNG file (IHDR missing)")
    depth = data[24]
    ctype = data[25]
    interlace = data[28]
    if depth != 8:
        raise ValueError("unsupported PNG bit depth: %d (8 only)" % depth)
    if ctype not in (2, 6):
        raise ValueError("unsupported PNG color type: %d (RGB or RGBA only)"
                         % ctype)
    if interlace != 0:
        raise ValueError("interlaced PNG is not supported")
    width = int.from_bytes(data[16:20], "big")
    height = int.from_bytes(data[20:24], "big")
    return width, height


JPEG_SOF_MARKERS = frozenset(
    (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
     0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF))


def check_jpeg_input(data):
    # Validate raw bytes as a JPEG (SOI + frame header) and return
    # (width, height) from the SOF segment without decoding pixels.
    # This gate only decides "is this a JPEG"; Pillow remains the decoder.
    if len(data) < 4 or data[:3] != JPEG_SIGNATURE:
        raise ValueError("input is not a JPEG file")
    i = 2
    n = len(data)
    while i + 4 <= n:
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker == 0xFF:
            i += 1
            continue
        if marker == 0x01 or 0xD0 <= marker <= 0xD9:
            i += 2
            continue
        seglen = int.from_bytes(data[i + 2:i + 4], "big")
        if seglen < 2:
            raise ValueError("invalid JPEG segment length")
        if marker in JPEG_SOF_MARKERS:
            if i + 2 + seglen > n or seglen < 8:
                raise ValueError("truncated JPEG frame header")
            height = int.from_bytes(data[i + 5:i + 7], "big")
            width = int.from_bytes(data[i + 7:i + 9], "big")
            if width == 0 or height == 0:
                raise ValueError("invalid JPEG dimensions")
            return width, height
        i += 2 + seglen
    raise ValueError("unsupported JPEG (frame header not found)")


def _rects_overlap(a, b):
    return not (a["x"] + a["w"] <= b["x"] or b["x"] + b["w"] <= a["x"]
                or a["y"] + a["h"] <= b["y"] or b["y"] + b["h"] <= a["y"])


def _rect_pixels(img, rect):
    px = img.load()
    return b"".join(bytes(px[x, y])
                    for y in range(rect["y"], rect["y"] + rect["h"])
                    for x in range(rect["x"], rect["x"] + rect["w"]))


def _fill_rect(px, rect, color):
    for y in range(rect["y"], rect["y"] + rect["h"]):
        for x in range(rect["x"], rect["x"] + rect["w"]):
            px[x, y] = color


MODES = ("delete", "mosaic", "label", "noise", "decor", "replace",
         "alias", "same-value")
DEFAULT_LABEL_PREFIX = "[REDACTED]"
DEFAULT_DECOR = "..."
NOISE_SAME_CLASS = "same-class"
# フォルダ処理の既定の拡張子 (--ext・v0.13.0 から .docx を追加、
# v0.14.0)。大小同一で比較する。
DEFAULT_EXT_LIST = ".md,.txt,.docx"

# ----------------------------------------------------- Word 文書 (.docx)
# v0.14.0 の閉じた語彙。受領書の docx の項と README 英日の語の表は
# この 2 つの定数と一致させる (tests/test_v0_14_0_docx.py が固定する)。
DOCX_PART_TYPES = ("body", "footnotes", "endnotes", "header", "footer",
                   "comments")
DOCX_RECEIPT_KEYS = ("processed_parts", "removed_comments",
                     "removed_revisions", "emptied_properties",
                     "unprocessed_parts", "integrity_definition")
DOCX_INTEGRITY_DEFINITION = (
    "unchanged parts are byte-identical to the input parts;"
    " rewritten text parts re-parse and their paragraph text"
    " outside the matches equals the input paragraph text")

# 展開の上限 (中央ディレクトリだけで判定し、部品を展開する前に拒否する)。
# 総展開サイズ 256 MiB / 部品数 4096 / 部品ごとの圧縮率 200 倍。
MAX_DOCX_TOTAL_UNCOMPRESSED = 268435456
MAX_DOCX_ENTRIES = 4096
MAX_DOCX_COMPRESSION_RATIO = 200

# 出力 zip の日時の固定値 (決定的出力 — 実行時刻を写さない)。
_DOCX_ZIP_DATE_TIME = (1980, 1, 1, 0, 0, 0)

_W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_DC_NS = "http://purl.org/dc/elements/1.1/"
_CP_NS = ("http://schemas.openxmlformats.org/package/2006/metadata/"
          "core-properties")
_EP_NS = ("http://schemas.openxmlformats.org/officeDocument/2006/"
          "extended-properties")
_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
_CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
_XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"


def _w(tag):
    """WordprocessingML 名前空間つきのタグ名。"""
    return "{%s}%s" % (_W_NS, tag)


_DOCX_MAIN = "word/document.xml"
_DOCX_FOOTNOTES = "word/footnotes.xml"
_DOCX_ENDNOTES = "word/endnotes.xml"
_DOCX_COMMENTS = "word/comments.xml"
# コメントの周辺部品 (コメントを除くときに一緒に除く)。
_DOCX_COMMENT_SIBLINGS = ("word/commentsExtended.xml", "word/commentsIds.xml",
                          "word/commentsExtensible.xml")
_DOCX_HEADER_RE = re.compile(r"^word/header\d+\.xml$")
_DOCX_FOOTER_RE = re.compile(r"^word/footer\d+\.xml$")
_DOCX_RELS_RE = re.compile(r"^(.*/)?_rels/[^/]+\.rels$")
_DOCX_ENCRYPTED_NAMES = frozenset(("encryptedpackage", "encryptioninfo"))
# 変更履歴の記録要素 (承諾で消す)。ins / del / moveFrom / moveTo は
# 文脈 (trPr / rPr) で扱いを変えるため別扱い。
_DOCX_CHANGE_TAGS = tuple(
    _w(tag) for tag in
    ("rPrChange", "pPrChange", "sectPrChange", "tblPrChange", "trPrChange",
     "tcPrChange", "numberingChange", "tblGridChange", "cellIns", "cellDel",
     "moveFromRangeStart", "moveFromRangeEnd", "moveToRangeStart",
     "moveToRangeEnd", "customXmlInsRangeStart", "customXmlInsRangeEnd",
     "customXmlDelRangeStart", "customXmlDelRangeEnd",
     "customXmlMoveRangeStart", "customXmlMoveRangeEnd"))
# 段落ビューのプレースホルダ (照合用の 1 文字): タブ・改行・
# ノーブレークハイフン。改行とタブは照合を区切り、
# ノーブレークハイフンは正規化ビューで '-' に畳まれる (電話番号の
# 区切りとして働く)。
_DOCX_TAB_CHAR = "\t"
_DOCX_BREAK_CHAR = "\n"
_DOCX_NBHYPHEN_CHAR = "\u2010"

# v0.11.0: 検査桁つき組込 3 種の「ちょうど」桁幅 (極大 digit run の長さ)。
# mynumber = 12 (本体 11 + 検査 1) / corporate-jp = 13 (検査 1 + 基礎 12) /
# card = 13..19 (標準的なカード番号の桁幅・sieve-crowd の形 #{13,19} と同期)。
_MYNUMBER_LENGTHS = frozenset((12,))
_CORPORATE_LENGTHS = frozenset((13,))
_CARD_LENGTHS = frozenset(range(13, 20))

# v0.12.0: 区切りつきカード番号の形 (組サイズのタプル・先頭から):
#   (4,4,4,1..4) = 13..16 桁 / (4,4,4,4,1..3) = 17..19 桁
#   Amex の 4-6-5 = 15 桁 / 4-6-4 = 14 桁
# 区切り 1 文字は全グループ間で同一 (標準ビュー上の集合)。
_CARD_GROUP_FORMS = frozenset(
    [(4, 4, 4, r) for r in range(1, 5)]
    + [(4, 4, 4, 4, r) for r in range(1, 4)]
    + [(4, 6, 4), (4, 6, 5)])
# 標準ビュー上の区切り文字: 半角空白・'-' (U+2010..2015 / U+2212 /
# U+FF0D は正規化で '-' に畳まれる)・U+3000 (全角空白)・U+30FC (長音)。
_CARD_SEPARATORS = frozenset((" ", "-", "\u3000", "\u30fc"))

# 組込文字種 (v0.11.0: 検査桁つき数字列 3 種を追加)
BUILTIN_NAMES = ("postal-jp", "phone-jp", "email", "chars",
                 "mynumber", "corporate-jp", "card")

# 6 文字クラス。各レンジはコードポイント昇順。
# tests 側の CLASS_RANGES と同一定義 (probe 6 再計算の前提)。
CLASS_RANGES = {
    "hiragana": range(0x3041, 0x3097),   # ぁ..ゖ
    "katakana": range(0x30A1, 0x30FB),   # ァ..ヶ
    "kanji":    range(0x4E00, 0xA000),   # 一..鿿
    "upper":    range(0x0041, 0x005B),   # A..Z
    "lower":    range(0x0061, 0x007B),   # a..z
    "digit":    range(0x0030, 0x003A),   # 0..9
}
CLASS_CHARS = {name: "".join(chr(cp) for cp in rng)
               for name, rng in CLASS_RANGES.items()}

# kind: "literal" (--rule) | "builtin" (--builtin)
# name: 組込名 (literal は "")
# pattern: literal = 生パターン / chars = 正規化 CP-LIST ("U+XXXX,U+YYYY")
# seed: noise の seed (literal=pattern / name 型=NAME /
#       chars="chars:"+正規化CP-LIST)
# word_unit — MODE の '+' 接頭辞。境界で両端いずれかが棄却なら
#            そのマッチ全体を棄却する
# ci — MODE の '~' 接頭辞。ASCII の大小を無視して照合する
#      (非 ASCII はそのまま。位置対応を保つため 1:1 折りたたみのみ)
Rule = namedtuple("Rule", "index kind name pattern seed mode arg word_unit ci")


class UsageError(Exception):
    """CLI 使用法の誤り (終了コード 2)。"""


# --------------------------------------------------------------- 文字ユーティリティ

def _is_ascii_digit(ch):
    return "0" <= ch <= "9"


def _is_ascii_alpha(ch):
    return "A" <= ch <= "Z" or "a" <= ch <= "z"


def _is_ascii_alnum(ch):
    return _is_ascii_digit(ch) or _is_ascii_alpha(ch)


def _all_ascii_digits(s):
    return all(_is_ascii_digit(ch) for ch in s)


def _fold_char(ch):
    """ASCII 大文字 → 小文字 (1:1)。それ以外はそのまま。"""
    if "A" <= ch <= "Z":
        return chr(ord(ch) + 32)
    return ch


def fold_text(text):
    """ASCII のみの大小折りたたみビュー (1:1 なので長さは入力と同一)。"""
    return "".join(_fold_char(ch) for ch in text)


# 正規化ビュー (v0.7): postal-jp / phone-jp / email は正規化して照合する。
# 対応表は 1 文字 → 1 文字に限定する (位置対応を保つため。NFKC のような
# 非 1:1 変換は使わない)。
#   - 全角 ASCII ブロック U+FF01..FF5E → U+0021..007E
#     (全角数字・全角英字・全角ハイフン U+FF0D・全角アット U+FF20 を含む)
#   - 異種ハイフン U+2010..2015 / U+2212 → U+002D ('-')
_NORMALIZED_BUILTINS = ("postal-jp", "phone-jp", "email",
                        "mynumber", "corporate-jp", "card")
_HYPHEN_CODEPOINTS = frozenset((0x2010, 0x2011, 0x2012, 0x2013,
                                0x2014, 0x2015, 0x2212))

# v0.10.0 (B): 長音記号 U+30FC (ー) / U+FF70 (ｰ)。数字の区切りとして
# 働く位置 (標準正規化ビューで両隣が ASCII digit) でのみ '-' に畳み込む。
# Lens の文字表 (sieve_lens_ext/chartable_v1.json の dashes 節) との
# 差分はこの 2 点だった (設計依頼書 §3.7 の観測)。
_LONG_VOWEL_CODEPOINTS = frozenset((0x30FC, 0xFF70))


def normalize_char(ch):
    """1 文字の正規化 (1:1 対応)。対応表外はそのまま。"""
    cp = ord(ch)
    if 0xFF01 <= cp <= 0xFF5E:
        return chr(cp - 0xFEE0)
    if cp in _HYPHEN_CODEPOINTS:
        return "-"
    return ch


def normalize_text(text):
    """正規化ビュー (1 文字 → 1 文字のため長さは入力と同一)。"""
    return "".join(normalize_char(ch) for ch in text)


def normalize_text_digits(text):
    """postal-jp / phone-jp 用の第 2 正規化ビュー (v0.10.0)。

    標準ビュー (normalize_text) を適用した後、長音記号 (U+30FC ー /
    U+FF70 ｰ) を「数字の区切りとして働く位置」— 標準ビューで両隣が
    ASCII digit の位置 — でのみ U+002D ('-') に畳み込む。1:1 の長さ
    保存は崩れないため位置対応は保たれる。カタカナ語の長音のように
    数字に挟まれない位置は畳みまない (email の照合にはこのビューを
    使わない — 数字以外の文脈で新規一致を生まないため)。
    """
    base = normalize_text(text)
    out = list(base)
    n = len(out)
    for i in range(n):
        if ord(out[i]) in _LONG_VOWEL_CODEPOINTS:
            if (0 < i < n - 1
                    and _is_ascii_digit(out[i - 1])
                    and _is_ascii_digit(out[i + 1])):
                out[i] = "-"
    return "".join(out)


# --------------------------------------------------------------- ルール解析

def _parse_mode(mode):
    """MODE ('+' / '~' 接頭辞つき) を解析する。

    戻り値: (word_unit, ci, base_mode)。接頭辞は任意の順で併用可
    (例: +label / ~label / +~label / ~+label)。接頭辞の後には
    MODE が必須 (空・未知は rc2)。
    """
    word_unit = False
    ci = False
    rest = mode
    while rest[:1] in ("+", "~"):
        if rest[0] == "+":
            word_unit = True
        else:
            ci = True
        rest = rest[1:]
    if rest not in MODES:
        raise UsageError(
            f"不明な MODE: {mode!r} (許容: {', '.join(MODES)}"
            " — 語単位一致は '+' 接頭辞, 大小無視は '~' 接頭辞"
            " (併用可, 例 秘密:+~label))")
    return word_unit, ci, rest


def _normalize_mode_arg(mode, arg):
    """MODE ごとの ARG 既定値と検証 (--rule / --builtin 共通)。"""
    if mode in ("label", "alias", "same-value"):
        # alias / same-value の ARG = 記号の接頭辞 (label と同じ既定・
        # 省略時 [REDACTED])。
        return arg if arg is not None else DEFAULT_LABEL_PREFIX
    if mode == "decor":
        return arg if arg is not None else DEFAULT_DECOR
    if mode == "replace":
        # ARG 必須 (空は delete が既に担う)
        if arg is None or arg == "":
            raise UsageError(
                "replace には置換後の文字列 (ARG) が必要です"
                " (空にしたい場合は delete を使用してください)")
        return arg
    if mode == "noise":
        if arg is None or arg == NOISE_SAME_CLASS:
            return None  # same-class (クラス外文字は据え置き)
        if arg not in CLASS_RANGES:
            raise UsageError(
                "noise の ARG は same-class または "
                f"{', '.join(sorted(CLASS_RANGES))} のいずれか: {arg!r}")
        return arg
    return None  # delete / mosaic は ARG を使わない


def parse_rule(spec, index):
    """--rule PATTERN:MODE[:ARG] を解析する。

    先頭 2 個の ':' で最大 3 分割 → PATTERN に ':' は使用不可、ARG は可。
    """
    parts = spec.split(":", 2)
    if len(parts) < 2:
        raise UsageError(
            "--rule は PATTERN:MODE[:ARG] の形式で指定してください"
            f" (MODE なし): {spec!r}")
    pattern, mode = parts[0], parts[1]
    arg = parts[2] if len(parts) == 3 else None
    if not pattern:
        raise UsageError("PATTERN が空です (空パターンは禁止)")
    word_unit, ci, mode = _parse_mode(mode)
    arg = _normalize_mode_arg(mode, arg)
    return Rule(index, "literal", "", pattern, pattern, mode, arg,
                word_unit, ci)


def parse_chars_arg(arg):
    """chars の CP-LIST (U+XXXX[,U+XXXX...]) を解析・正規化する。

    hex は大小同一・重複は初出順で排除。正規化形は U+ と 4 桁以上の
    大文字 16 進。サロゲート (D800–DFFF) と 0x10FFFF 超は使用法エラー。
    """
    if arg is None or arg == "":
        raise UsageError("chars には CP-LIST (U+XXXX[,U+XXXX...]) が必要です")
    cps = []
    for token in arg.split(","):
        t = token.strip()
        if len(t) < 3 or t[:2].upper() != "U+":
            raise UsageError(f"chars の CP-LIST は U+XXXX 表記で指定: {token!r}")
        hexpart = t[2:]
        if not hexpart or any(c not in "0123456789abcdefABCDEF"
                              for c in hexpart):
            raise UsageError(f"chars の CP-LIST は U+XXXX 表記で指定: {token!r}")
        cp = int(hexpart, 16)
        if 0xD800 <= cp <= 0xDFFF:
            raise UsageError(f"サロゲートは chars に指定できません: {t!r}")
        if cp > 0x10FFFF:
            raise UsageError(f"コードポイントが範囲外です: {t!r}")
        if cp not in cps:
            cps.append(cp)
    return ",".join(f"U+{cp:04X}" for cp in cps)


def parse_builtin(spec, index):
    """--builtin の spec を解析する。

    name 型:  NAME:MODE[:ARG]           (例: phone-jp:label:TEL-)
    chars 型: chars:CP-LIST:MODE[:ARG]  (例: chars:U+200B:delete)
    CP-LIST は --rule の PATTERN に対応する第 2 セグメントに置く。
    これにより chars + noise / replace の ARG と両立する
    (例: chars:U+0041:noise:digit / chars:U+0430:replace:a)。
    MODE には '+' 接頭辞可 (例: chars:U+0042:+delete)。
    """
    parts = spec.split(":", 3)
    name = parts[0]
    if name not in BUILTIN_NAMES:
        raise UsageError(
            f"不明な builtin NAME: {name!r} (許容: {', '.join(BUILTIN_NAMES)})")
    if name == "chars":
        if len(parts) < 3:
            raise UsageError(
                "chars は chars:CP-LIST:MODE[:ARG] の形式で指定してください"
                f": {spec!r}")
        cplist, mode = parts[1], parts[2]
        word_unit, ci, mode = _parse_mode(mode)
        if mode == "alias":
            raise UsageError(
                "alias は --rule (値の完全一致) 専用の MODE です"
                " (--builtin では使用できません)")
        arg = ":".join(parts[3:]) if len(parts) > 3 else None
        arg = _normalize_mode_arg(mode, arg)
        canon = parse_chars_arg(cplist)
        return Rule(index, "builtin", name, canon, "chars:" + canon,
                    mode, arg, word_unit, ci)
    if len(parts) < 2:
        raise UsageError(
            "--builtin は NAME:MODE[:ARG] の形式で指定してください"
            f" (MODE なし): {spec!r}")
    word_unit, ci, mode = _parse_mode(parts[1])
    if mode == "alias":
        raise UsageError(
            "alias は --rule (値の完全一致) 専用の MODE です"
            " (--builtin では使用できません)")
    arg = ":".join(parts[2:]) if len(parts) > 2 else None
    arg = _normalize_mode_arg(mode, arg)
    return Rule(index, "builtin", name, "", name, mode, arg,
                word_unit, ci)


# --------------------------------------------- 設定ファイルと --from-lens

def parse_config_lines(cfg_text, path):
    """--config の本文を解析し、(kind, spec) 列を返す。

    行書式: rule <spec> / builtin <spec> / '#' コメント / 空行。
    kind 後の最初の空白 1 個で分離し、spec 内の空白は保持する
    (spec は --rule / --builtin と同一文法)。
    未知 kind・書式不正は UsageError (rc2)。
    """
    matchers = []
    for lineno, raw in enumerate(cfg_text.split("\n"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        kind, _, spec = line.partition(" ")
        if kind not in ("rule", "builtin", "region"):
            raise UsageError(
                f"--config {path!r} {lineno} 行目: 不明な kind: {kind!r}")
        if not spec:
            raise UsageError(
                f"--config {path!r} {lineno} 行目: spec が空です")
        matchers.append((kind, spec))
    return matchers


# --------------------------------- スキーマゲート (契約 v1 同梱部)

_FROM_LENS_MAX_BYTES = 1048576  # --from-lens 入力の上限 (超過は rc2)


def _reject_constant(name):
    """JSON 層の門番: NaN / Infinity / -Infinity を拒否する。"""
    raise UsageError(
        f"--from-lens: JSON 仕様外の定数は許可されません: {name}")


def _pairs_without_duplicates(pairs):
    """JSON 層の門番: 同一オブジェクト内の重複キーを拒否する。"""
    obj = {}
    for key, val in pairs:
        if key in obj:
            raise UsageError(
                f"--from-lens: JSON オブジェクトでキーが重複しています: "
                f"{key!r}")
        obj[key] = val
    return obj


def _strict_json_loads(text):
    """重複キーと NaN/Infinity を拒否する json.loads (stdlib のみ)。"""
    return json.loads(text, parse_constant=_reject_constant,
                      object_pairs_hook=_pairs_without_duplicates)


def _pointer(base, token):
    """JSON Pointer (RFC 6901) のトークンを 1 段追加する。"""
    return base + "/" + token.replace("~", "~0").replace("/", "~1")


def _type_ok(val, expected):
    """期待型の判定。bool は int の亜種として厳格に排除する。"""
    if expected is int:
        return isinstance(val, int) and not isinstance(val, bool)
    return isinstance(val, expected)


def _validate_schema(data, spec, ptr):
    """宣言スキーマによる構造検証 (Schema Contract v1 の Redact 同梱部)。

    語彙: type / required / enum / item_type / item_schema — Contract v1
    全語彙のうち catalog v1 が使うサブセットのみを同梱する。
    規則: 未知キーは無視せず拒否 / 型変換 (coercion) は一切しない /
    fail-fast / エラーは JSON Pointer 付き UsageError (rc2)。
    再帰深さはスキーマ深さで有界 (入力データの深さに依存しない)。
    """
    if not isinstance(data, dict):
        raise UsageError(
            f"--from-lens: {ptr or '(root)'}: オブジェクトである必要があります: "
            f"{type(data).__name__}")
    extra = sorted(set(data) - set(spec))
    if extra:
        raise UsageError(
            f"--from-lens: {ptr or '(root)'}: 許可されていないキー: "
            f"{', '.join(extra)} (許可: {', '.join(sorted(spec))})")
    for key, rule in spec.items():
        if key not in data:
            if rule.get("required", True):
                raise UsageError(
                    f"--from-lens: {_pointer(ptr, key)}: "
                    "必須フィールドが欠損しています")
            continue
        val = data[key]
        field = _pointer(ptr, key)
        expected = rule.get("type")
        if expected is not None and not _type_ok(val, expected):
            raise UsageError(
                f"--from-lens: {field}: 型が不正です "
                f"(期待: {expected.__name__}, 実際: {type(val).__name__})")
        allowed_values = rule.get("enum")
        if allowed_values is not None and val not in allowed_values:
            raise UsageError(
                f"--from-lens: {field}: 許可された値ではありません: {val!r} "
                f"(許可: {', '.join(repr(v) for v in allowed_values)})")
        item_type = rule.get("item_type")
        if item_type is not None:
            for idx, item in enumerate(val):
                if not _type_ok(item, item_type):
                    raise UsageError(
                        f"--from-lens: {field}/{idx}: 型が不正です "
                        f"(期待: {item_type.__name__}, "
                        f"実際: {type(item).__name__})")
        item_schema = rule.get("item_schema")
        if item_schema is not None:
            for idx, item in enumerate(val):
                _validate_schema(item, item_schema, f"{field}/{idx}")


# 契約 v1 (Redact Bridge catalog) の宣言スキーマ。実装からの抽出であり、
# lens / kind は契約上のキーだが Redact は使用しない (検証のみ)。
# count / positions は省略可。値域の追加制約 (例: count >= 0) は現行の
# 受容範囲を変えるため導入しない。
_FROM_LENS_SCHEMA = {
    "lens": {"required": False, "type": str},
    "version": {"required": True, "type": int, "enum": (1,)},
    "observations": {"required": True, "type": list, "item_schema": {
        "kind": {"required": False, "type": str},
        "codepoint": {"required": True, "type": str},
        "count": {"required": False, "type": int},
        "positions": {"required": False, "type": list, "item_type": int},
        "twin": {"required": False, "type": str},
    }},
}


def load_lens_codepoints(path):
    """--from-lens の観測 JSON (契約 v1 + twin) を読む。

    二層検証 (Schema Contract v1 の Redact 同梱ゲート):
      1. JSON 層: UTF-8 厳格・重複キー拒否・NaN/Infinity 拒否・
         _FROM_LENS_MAX_BYTES 上限。
      2. スキーマ層: _FROM_LENS_SCHEMA による構造・型・enum 検証。
         未知キーは無視せず拒否し、型変換は一切行わない。
    意味層: codepoint / twin を parse_chars_arg で解釈し、単一コード
    ポイントに制限する。戻り値: [(正規化CP, twin正規化CP or None)] —
    初出順・重複排除 (同一 codepoint は初出エントリの twin 属性を採用)。
    twin ありのエントリは chars:<CP>:replace:<twin の文字>、なしは
    chars:<CP>:delete になる (呼び出し側で生成)。
    全ての入力拒否は UsageError (rc2)。読み込み失敗 (OSError) は
    呼び出し側で rc1 にする。
    """
    with open(path, "rb") as fh:
        fh.seek(0, 2)
        if fh.tell() > _FROM_LENS_MAX_BYTES:
            raise UsageError(
                f"--from-lens: ファイルが大きすぎます "
                f"(上限: {_FROM_LENS_MAX_BYTES} バイト): {path!r}")
        fh.seek(0)
        raw = fh.read()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UsageError(f"--from-lens を UTF-8 として解釈できません: {exc}")
    try:
        doc = _strict_json_loads(text)
    except json.JSONDecodeError as exc:
        raise UsageError(f"--from-lens の JSON を解釈できません: {exc}")
    _validate_schema(doc, _FROM_LENS_SCHEMA, "")
    order = []  # [(canon, twin_canon or None)] — 初出順
    seen = {}   # canon -> twin (初出の属性を採用)
    for i, item in enumerate(doc["observations"]):
        base = f"/observations/{i}"
        try:
            canon = parse_chars_arg(item["codepoint"])
        except UsageError as exc:
            raise UsageError(f"--from-lens: {base}/codepoint: {exc}")
        if "," in canon:
            raise UsageError(
                f"--from-lens: {base}/codepoint: 複数のコードポイントは"
                f" 許可されません: {item['codepoint']!r}")
        twin = None
        if "twin" in item:
            try:
                twin = parse_chars_arg(item["twin"])
            except UsageError as exc:
                raise UsageError(f"--from-lens: {base}/twin: {exc}")
            if "," in twin:
                raise UsageError(
                    f"--from-lens: {base}/twin: 単一コードポイントのみ"
                    f" 許可されます: {item['twin']!r}")
        if canon not in seen:
            seen[canon] = twin
            order.append((canon, twin))
    return order


# --------------------------------------------------------------- マッチング

def find_matches(text, pattern):
    """左端優先・非重複で全一致を列挙する。戻り値: [(開始文字位置, 長さ)]。"""
    matches = []
    n = len(pattern)
    if n == 0:
        return matches
    pos = 0
    limit = len(text) - n
    while pos <= limit:
        if text[pos:pos + n] == pattern:
            matches.append((pos, n))
            pos += n  # 重なりは排他
        else:
            pos += 1
    return matches


def classify(ch):
    """文字のクラス名。6 クラスのどれにも属さなければ None。"""
    for name, rng in CLASS_RANGES.items():
        if ord(ch) in rng:
            return name
    return None


def char_byte_offsets(text):
    """各文字の入力先頭からのバイトオフセット (長さ len(text)+1 の配列)。"""
    offs = [0] * (len(text) + 1)
    acc = 0
    for i, ch in enumerate(text):
        offs[i] = acc
        acc += len(ch.encode("utf-8"))
    offs[-1] = acc
    return offs


def noise_char(seed, byte_offset, ch, pool):
    """SHA-256(seed:byte_offset:original_char) の先頭バイトを pool の索引に使う。"""
    h = hashlib.sha256(f"{seed}:{byte_offset}:{ch}".encode("utf-8")).digest()
    return pool[h[0] % len(pool)]


# ----------------------------------------------------- 組込文字種 matcher

def match_postal_jp(text):
    """[0-9]{3}-[0-9]{4}。直前・直後が ASCII digit なら不一致。"""
    matches = []
    n = len(text)
    pos = 0
    while pos + 8 <= n:
        if (text[pos + 3] == "-"
                and _is_ascii_digit(text[pos])
                and _is_ascii_digit(text[pos + 1])
                and _is_ascii_digit(text[pos + 2])
                and _is_ascii_digit(text[pos + 4])
                and _is_ascii_digit(text[pos + 5])
                and _is_ascii_digit(text[pos + 6])
                and _is_ascii_digit(text[pos + 7])):
            before_ok = pos == 0 or not _is_ascii_digit(text[pos - 1])
            after_ok = pos + 8 >= n or not _is_ascii_digit(text[pos + 8])
            if before_ok and after_ok:
                matches.append((pos, 8))
                pos += 8  # 重なりは排他
                continue
        pos += 1
    return matches


# phone-jp の形状と試行順 (総長降順・同長はこの固定順)。
# 各要素: (市外局番長, 市内局番長, 加入者番号長, 接頭辞制約)
#   None  : 0 開始のみで追加制約なし
#   "433" : 接頭辞が {0120, 0570, 0800} のみ
#   "424" : 接頭辞が 0[1-9]XX かつ "433" 接頭辞集合に非所属
#           (08xx / 09xx の地理 4 桁市外局番を含む — v0.7)
_PHONE_SHAPES = (
    (3, 4, 4, None),
    (4, 3, 3, "433"),
    (3, 3, 4, None),
    (4, 2, 4, "424"),
    (2, 4, 4, None),
)

_PHONE_433_PREFIXES = ("0120", "0570", "0800")

# 短縮番号 (3 桁・ハイフンなし)。v0.7 から phone-jp に含める。
_PHONE_SHORT_NUMBERS = frozenset(
    ("104", "106", "110", "117", "118", "119", "171"))


def _phone_prefix_ok(constraint, area):
    """形状ごとの接頭辞制約。area は検証済みの数字列 (先頭 '0')。"""
    if constraint is None:
        return True
    if constraint == "433":
        return area in _PHONE_433_PREFIXES
    # "424": 0[1-9]XX かつ 433 接頭辞に非所属 (08xx/09xx を含む)
    return area[1] in "123456789" and area not in _PHONE_433_PREFIXES


def match_phone_jp(text):
    """0 開始の電話番号と短縮番号。両側 ASCII digit 境界。

    試行順: (3,4,4) → (4,3,3) → (3,3,4) → (4,2,4) → (2,4,4)、
    短縮番号 (104/106/110/117/118/119/171 — ハイフンなし 3 桁)。
    """
    matches = []
    n = len(text)
    pos = 0
    while pos < n:
        if text[pos] == "0":
            for a, b, c, constraint in _PHONE_SHAPES:
                total = a + b + c + 2
                end = pos + total
                if end > n:
                    continue
                seg = text[pos:end]
                hy1, hy2 = a, a + 1 + b
                if seg[hy1] != "-" or seg[hy2] != "-":
                    continue
                g1 = seg[:hy1]
                g2 = seg[hy1 + 1:hy2]
                g3 = seg[hy2 + 1:]
                if not (_all_ascii_digits(g1) and _all_ascii_digits(g2)
                        and _all_ascii_digits(g3)):
                    continue
                if not _phone_prefix_ok(constraint, g1):
                    continue
                before_ok = pos == 0 or not _is_ascii_digit(text[pos - 1])
                after_ok = end >= n or not _is_ascii_digit(text[end])
                if before_ok and after_ok:
                    matches.append((pos, total))
                    pos = end
                    break
            else:
                pos += 1
        elif text[pos] == "1":
            # 短縮番号 (3 桁・ハイフンなし)。両側 ASCII digit 境界。
            end = pos + 3
            if text[pos:end] in _PHONE_SHORT_NUMBERS:
                before_ok = pos == 0 or not _is_ascii_digit(text[pos - 1])
                after_ok = end >= n or not _is_ascii_digit(text[end])
                if before_ok and after_ok:
                    matches.append((pos, 3))
                    pos = end
                    continue
            pos += 1
        else:
            pos += 1
    return matches


_EMAIL_LOCAL = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-")
_EMAIL_TAIL_BAD = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-")


def _match_domain(text, i):
    """domain = label('.'label)+ を解析する。

    label は英数字開始終端・内部ハイフン可。列挙は構造上の破綻で打ち
    切り、それまでの label 列で確定を試みる (手前まで一致 — テールの
    非 ASCII 境界で一致全体を潰さない)。label 2 個未満、または最終
    label が英字 2 文字未満なら None。戻り値はドメイン末尾位置。
    """
    n = len(text)
    labels = []
    pos = i
    while True:
        if pos >= n or not _is_ascii_alnum(text[pos]):
            break
        j = pos
        while j < n and (_is_ascii_alnum(text[j]) or text[j] == "-"):
            j += 1
        if text[j - 1] == "-":
            break
        labels.append((pos, j))
        if j < n and text[j] == ".":
            pos = j + 1
            continue
        break
    if len(labels) < 2:
        return None
    fs, fe = labels[-1]
    tld = text[fs:fe]
    if len(tld) < 2 or not all(_is_ascii_alpha(c) for c in tld):
        return None
    return fe


def match_email(text):
    """ASCII 簡易 email 一致。

    local = [A-Za-z0-9._%+-]+ の連続走査。末尾 '.' を除去、先頭 '.' は
    一致に含めない。一致直後の文字が [A-Za-z0-9.-] なら全体を拒否
    (部分一致を残さない)。'、' 等の非 ASCII 境界では手前まで一致。
    """
    matches = []
    n = len(text)
    pos = 0
    while pos < n:
        if text[pos] in _EMAIL_LOCAL:
            k = pos
            while k < n and text[k] in _EMAIL_LOCAL:
                k += 1
            li = pos
            while li < k and text[li] == ".":
                li += 1
            le = k
            while le > li and text[le - 1] == ".":
                le -= 1
            if li < le and le < n and text[le] == "@":
                end = _match_domain(text, le + 1)
                if end is not None and (end >= n
                                        or text[end] not in _EMAIL_TAIL_BAD):
                    matches.append((li, end - li))
                    pos = end
                    continue
        pos += 1
    return matches


def match_chars(text, canon, ci=False):
    """正規化 CP-LIST の各コードポイントの全出現 (単独・位置昇順)。

    ci=True の場合は ASCII 英字の大小両方を対象にする
    (U+0041 は 'A' と 'a' の両方に一致)。
    """
    matches = []
    for token in canon.split(","):
        ch = chr(int(token[2:], 16))
        if ci:
            # 大小両方の ASCII 変種を対象にする (U+0041 ↔ U+0061)
            targets = {ch, _fold_char(ch)}
            if "a" <= ch <= "z":
                targets.add(chr(ord(ch) - 32))
        else:
            targets = (ch,)
        for target in targets:
            start = text.find(target)
            while start >= 0:
                matches.append((start, 1))
                start = text.find(target, start + 1)
    matches.sort()
    return matches


def my_number_check_ok(digits):
    """マイナンバー (12 桁 = 本体 11 + 検査 1・残差 11) の検査桁検証。

    sieve-crowd と同一式: 本体 11 桁に重み (6, 5, 4, 3, 2, 7, 6, 5,
    4, 3, 2) を左から掛けた総和を 11 で割った余り r に対し、期待値は
    r <= 1 なら 0、それ以外は 11 - r。12 桁目 (末尾) が検査用数字。
    """
    if len(digits) != 12:
        return False
    body, check = digits[:11], int(digits[11])
    weights = (6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2)
    total = sum(int(d) * w for d, w in zip(body, weights))
    r = total % 11
    expected = 0 if r <= 1 else 11 - r
    return check == expected


def corporate_number_check_ok(digits):
    """法人番号 (13 桁 = 検査 1 + 基礎 12) の検査用数字検証。

    法人番号の指定等に関する省令第 6 条: 先頭 1 桁が検査用数字で、
    基礎番号 12 桁の最下位の桁から順に 1, 2, 1, 2, ... を掛けた
    総和を 9 で割った余りを 9 から引いた値と一致する。
    国税庁公表の指定例 7000012050002 (基礎番号 000012050002) で
    検算 = 7。
    """
    if len(digits) != 13:
        return False
    total = 0
    for i, d in enumerate(reversed(digits[1:])):
        total += int(d) * (1 if i % 2 == 0 else 2)
    return int(digits[0]) == 9 - total % 9


def luhn_ok(digits):
    """標準 Luhn (カード番号の検査桁)。逆順で奇数番目を 2 倍し、
    9 を超えたら 9 を引いて総和が 10 の倍数。"""
    total = 0
    for k, d in enumerate(reversed(digits)):
        x = int(d) * (2 if k % 2 else 1)
        total += x - 9 if x > 9 else x
    return total % 10 == 0


def match_number_runs(view, lengths, check_ok):
    """正規化ビュー上の極大 ASCII digit run を走査する (v0.11.0)。

    run は「ちょうど」— ビュー上で両隣が ASCII digit でない最大幅の
    数字列。長さが lengths に属し check_ok(数字列) が真の run だけを
    (開始位置, 長さ) で返す。ビューは 1:1 のため位置は元テキストと同一。
    """
    matches = []
    n = len(view)
    pos = 0
    while pos < n:
        if _is_ascii_digit(view[pos]):
            end = pos + 1
            while end < n and _is_ascii_digit(view[end]):
                end += 1
            if (end - pos) in lengths and check_ok(view[pos:end]):
                matches.append((pos, end - pos))
            pos = end
        else:
            pos += 1
    return matches


def _card_chain_at(view, words, i):
    """words[i] を先頭に、同じ区切り 1 文字でつながる鎖を greedy に組む。

    鎖は最大構造 — 同じ区切りで隣接し続ける限り延長し、そのうえで
    組サイズが _CARD_GROUP_FORMS に属し・合計 13..19 桁・Luhn が通る
    鎖だけを (開始位置, 長さ, 末尾 word 番号) で返す。形も Luhn も通ら
    ない鎖はその始点からの一致を作らない (「ちょうど」の規律・None)。
    """
    if i + 1 >= len(words):
        return None
    first_start, first_len = words[i]
    sep_pos = first_start + first_len
    if sep_pos >= len(view) or view[sep_pos] not in _CARD_SEPARATORS:
        return None
    sep = view[sep_pos]
    digits = [view[first_start:first_start + first_len]]
    last = i
    for k in range(i + 1, len(words)):
        prev_start, prev_len = words[k - 1]
        prev_end = prev_start + prev_len
        if (prev_end < len(view) and view[prev_end] == sep
                and words[k][0] == prev_end + 1):
            digits.append(view[words[k][0]:words[k][0] + words[k][1]])
            last = k
        else:
            break
    if last == i:
        return None
    sizes = tuple(len(d) for d in digits)
    if sizes not in _CARD_GROUP_FORMS:
        return None
    number = "".join(digits)
    if not luhn_ok(number):
        return None
    last_end = words[last][0] + words[last][1]
    return (first_start, last_end - first_start, last)


def match_card(view):
    """card の一致列 (標準ビュー上・v0.12.0)。

    無区切り: 13..19 桁の極大 digit run + Luhn (0.11.0 と同一)。
    区切りつき (v0.12.0): 極大 digit word を単位に、同じ区切り 1 文字
    (空白・'-'・U+3000・U+30FC) でつながる鎖を組み、4 桁ずつ + 末尾
    1..3/4 桁または Amex の 4-6-5 / 4-6-4 の組サイズ・合計 13..19 桁・
    Luhn を満たす鎖を一致にする (一致区間は区切りを含む)。
    鎖の始点はすべての word で試す — 20 桁の鎖自体は対象外でも、その
    末尾の有効な 16 桁は境界が区切り文字で閉じているため観測される
    (有効な番号の取りこぼしを起こさない fail-safe)。
    戻り値は (開始位置, 長さ) の昇順リスト (両分岐は重ならない)。
    """
    words = []
    n = len(view)
    pos = 0
    while pos < n:
        if _is_ascii_digit(view[pos]):
            end = pos + 1
            while end < n and _is_ascii_digit(view[end]):
                end += 1
            words.append((pos, end - pos))
            pos = end
        else:
            pos += 1
    matches = []
    # 無区切りの分岐 (0.11.0 から不変)
    for start, length in words:
        if length in _CARD_LENGTHS and luhn_ok(view[start:start + length]):
            matches.append((start, length))
    # 区切りつきの分岐 (v0.12.0)
    i = 0
    while i < len(words):
        hit = _card_chain_at(view, words, i)
        if hit is None:
            i += 1
        else:
            start, length, last = hit
            matches.append((start, length))
            i = last + 1
    matches.sort()
    return matches


def enumerate_matches(text, rule, norm_text=None, digit_text=None):
    """1 matcher の全一致を左端優先・非重複で列挙する。

    postal-jp / phone-jp は長音記号畳み込み済みの第 2 ビュー
    (normalize_text_digits・v0.10.0) で照合する。email と検査桁つき
    組込 3 種 (v0.11.0) は標準ビュー (normalize_text)。card は
    v0.12.0 から無区切りの digit run に区切りつきの形を加えた
    match_card で照合する。正規化はいずれも
    1:1 なので戻り値の位置は元の text と同一。norm_text / digit_text は
    呼び出し側で再利用する場合に渡す (省略時は内部で計算)。
    literal と chars は常に元の text で照合する (正規化の対象外)。
    ただし literal の alias MODE (v0.11.0) は値の別表記を観測するため
    標準ビューで照合する (値側も同じビューに通す = 完全一致)。
    """
    if rule.kind == "literal":
        if rule.mode == "alias":
            view = normalize_text(text)
            target = normalize_text(rule.pattern)
            if rule.ci:
                return find_matches(fold_text(view), fold_text(target))
            return find_matches(view, target)
        if rule.ci:
            return find_matches(fold_text(text), fold_text(rule.pattern))
        return find_matches(text, rule.pattern)
    if rule.name == "postal-jp":
        if digit_text is None:
            digit_text = normalize_text_digits(text)
        return match_postal_jp(digit_text)
    if rule.name == "phone-jp":
        if digit_text is None:
            digit_text = normalize_text_digits(text)
        return match_phone_jp(digit_text)
    if rule.name == "email":
        if norm_text is None:
            norm_text = normalize_text(text)
        return match_email(norm_text)
    if rule.name == "mynumber":
        if norm_text is None:
            norm_text = normalize_text(text)
        return match_number_runs(norm_text, _MYNUMBER_LENGTHS,
                                 my_number_check_ok)
    if rule.name == "corporate-jp":
        if norm_text is None:
            norm_text = normalize_text(text)
        return match_number_runs(norm_text, _CORPORATE_LENGTHS,
                                 corporate_number_check_ok)
    if rule.name == "card":
        if norm_text is None:
            norm_text = normalize_text(text)
        return match_card(norm_text)
    return match_chars(text, rule.pattern, rule.ci)  # chars


# ----------------------------------------------------- 語単位一致

def _boundary_rejects(edge, neigh):
    """1 辺判定: 辺文字と隣接文字が (a) 同一クラス (非 None) または
    (b) ともに ASCII 英数字、ならば棄却。"""
    ce, cn = classify(edge), classify(neigh)
    if ce is not None and cn is not None and ce == cn:
        return True
    return _is_ascii_alnum(edge) and _is_ascii_alnum(neigh)


def word_unit_ok(text, start, length):
    """マッチ両端の境界判定。

    テキスト端は隣接文字なし = 境界 (棄却しない)。どちらか片端でも
    棄却されれば False (マッチ全体を棄却)。
    """
    end = start + length
    if start > 0 and _boundary_rejects(text[start], text[start - 1]):
        return False
    if end < len(text) and _boundary_rejects(text[end - 1], text[end]):
        return False
    return True


# --------------------------------------------------------------- コア適用

def _same_value_key(text, start, length, rule, norm_text, digit_text):
    """same-value MODE の重複判定の鍵 = (種類, 正規化した値)。

    種類はリテラルなら (literal, PATTERN)、組込なら (builtin, NAME)。
    値はその matcher が照合に使ったビュー上の区間 — リテラルは生の
    区間 ('~' 併用時は ASCII 折りたたみ後の区間)、postal-jp /
    phone-jp は第 2 ビューの区間、email / mynumber / corporate-jp は
    標準ビューの区間、card は区切りを除いた数字列だけ (区切りの違う
    同一番号 = 同じ値)、chars は一致した 1 文字そのもの。
    """
    seg = text[start:start + length]
    if rule.kind == "literal":
        value = fold_text(seg) if rule.ci else seg
        return (("literal", rule.pattern), value)
    if rule.name == "card":
        view = norm_text[start:start + length]
        return (("builtin", "card"),
                "".join(ch for ch in view if _is_ascii_digit(ch)))
    if rule.name in ("postal-jp", "phone-jp"):
        if digit_text is None:
            digit_text = normalize_text_digits(text)
        return (("builtin", rule.name), digit_text[start:start + length])
    if rule.name == "chars":
        return (("builtin", "chars"), seg)
    return (("builtin", rule.name), norm_text[start:start + length])


class _RedactState:
    """label / alias / same-value の通しカウンタと same-value の表。

    単一ファイルでは apply_redactions が毎回新しい状態を作る。
    フォルダ処理 (v0.13.0) では同じ状態を全ファイルで共有する —
    連番がファイルをまたいで進み、同じ値はどのファイルでも同じ
    記号になる。symbols_used (この 1 回の出現数) と symbol_numbers
    (記号ごとの番号) はフォルダの受領書の統計のための記録で、
    出力には関わらない。
    """

    __slots__ = ("label_counter", "same_seen", "symbols_used",
                 "symbol_numbers")

    def __init__(self):
        self.label_counter = 0
        self.same_seen = {}      # (種類, 正規化した値) -> 記号
        self.symbols_used = {}   # 記号 -> この 1 回の出現数
        self.symbol_numbers = {}  # 記号 -> 初出時の連番


def _record_symbol(state, symbol, ordinal):
    """記号の使用 1 件を記録する (フォルダの受領書の統計用)。"""
    if symbol not in state.symbol_numbers:
        state.symbol_numbers[symbol] = ordinal
    state.symbols_used[symbol] = state.symbols_used.get(symbol, 0) + 1


def apply_redactions(text, rules):
    """重複解決と全様式の適用 (全 matcher ソースを通算)。

    戻り値: (出力テキスト, redactions)
      - redactions の start/end/length は入力バイトオフセット
      - label / alias の連番は適用順 (= 位置昇順) で全ルール通し
        (v0.11.0: alias も label と同じ 1 つの通しカウンタを共有。
        v0.12.0: same-value も同じ 1 つの通しカウンタに加わる —
        同じ値の 2 回目以降は同じ記号を再用し、番号を消費しない。
        重複の判定は (種類, 正規化した値) — _same_value_key)
      - 語単位のマッチは列挙時に境界棄却される
      - postal-jp / phone-jp は長音記号畳み込み済みの第 2 ビューで、
        email は標準ビューで照合し、マスクは元テキストの区間に適用する
        (レシートの位置も元テキスト基準)
    """
    return _apply_redactions(text, rules, _RedactState())


def _collect_confirmed(text, rules, norm_text=None, digit_text=None,
                       span_rejected=None):
    """全ルールの一致を列挙し、確定区間へ解決する (共通部)。

    ルールは宣言順に試行し、既確定区間と重なる後発マッチは捨てる。
    確定区間は常に非交差なので、開始位置の整列配列 + 2 分探索で
    重なりを判定する (v0.9.1・A-5 — v0.9.0 は全確定区間への線形走査で
    件数の 2 乗で遅かった。結果は素朴な実装と完全一致。
    tests/test_v0_9_1_hardening.py の参照実装がそれを固定する)。
    span_rejected(start, length) が真の一致は確定前に棄てる
    (docx 経路: 段落ビューのプレースホルダ跨ぎ)。postal-jp /
    phone-jp の第 2 ビューは遅延計算し、戻り値で返す (呼び出し側が
    受領書の normalized 判定で再利用する)。戻り値:
    ((start, length, rule) の位置昇順リスト, norm_text, digit_text)。
    """
    if norm_text is None:
        norm_text = normalize_text(text)
    confirmed = []  # (開始文字位置, 長さ, Rule)
    starts = []     # 確定区間の開始位置 (整列・非交差)
    ends = []       # 確定区間の終了位置 (開始位置と同順で整列)
    for rule in rules:
        if (rule.kind == "builtin" and rule.name in ("postal-jp", "phone-jp")
                and digit_text is None):
            digit_text = normalize_text_digits(text)
        for start, length in enumerate_matches(text, rule, norm_text,
                                               digit_text):
            if rule.word_unit and not word_unit_ok(text, start, length):
                continue
            if span_rejected is not None and span_rejected(start, length):
                continue
            end = start + length
            # 最後の「start 未満で終わる可能性がある」区間だけ調べる:
            # hi = 開始位置が end 未満の最後の区間。確定区間は非交差
            # なので ends も整列しており、ends[hi] > start なら重なる。
            hi = bisect.bisect_left(starts, end) - 1
            if hi >= 0 and ends[hi] > start:
                continue
            idx = bisect.bisect_right(starts, start)
            starts.insert(idx, start)
            ends.insert(idx, end)
            confirmed.append((start, length, rule))
    # 確定した全区間は位置昇順でソートしてから適用
    confirmed.sort(key=lambda c: (c[0], c[1]))
    return confirmed, norm_text, digit_text


def _compute_replacement(seg, rule, state, text, norm_text, digit_text,
                         offs, start, length):
    """1 つの確定区間の置換文字列 (全様式の共通部)。

    位置・状態・受領書の記録だけを扱い、出力テキストの構築は
    呼び出し側が行う (テキスト経路と docx 経路で同じ意味の
    置換になる)。連番と same-value の表は渡された state に記録する。
    """
    if rule.mode == "delete":
        return ""
    if rule.mode == "mosaic":
        return "█" * length  # 1 文字ごとに埋め (文字数保存)
    if rule.mode in ("label", "alias"):
        # 連番 = 位置昇順の適用順・1 起 (label と alias で通し)。
        state.label_counter += 1
        repl = f"{rule.arg}{state.label_counter}"
        _record_symbol(state, repl, state.label_counter)
        return repl
    if rule.mode == "same-value":
        # 同じ値には同じ記号 — 初出のときだけカウンタを進め、
        # 以降は同じ記号を再用する (番号を消費しない)。
        key = _same_value_key(text, start, length, rule,
                              norm_text, digit_text)
        symbol = state.same_seen.get(key)
        if symbol is None:
            state.label_counter += 1
            symbol = f"{rule.arg}{state.label_counter}"
            state.same_seen[key] = symbol
            ordinal = state.label_counter
        else:
            ordinal = state.symbol_numbers[symbol]
        repl = symbol
        _record_symbol(state, symbol, ordinal)
        return repl
    if rule.mode == "decor":
        return f"{rule.arg}{seg}{rule.arg}"
    if rule.mode == "replace":
        return rule.arg  # 区間を ARG で一括置換 (1 回)
    # noise
    pieces = []
    for k, ch in enumerate(seg):
        pool_name = rule.arg if rule.arg is not None else classify(ch)
        if (pool_name is None and rule.kind == "builtin"
                and rule.name in _NORMALIZED_BUILTINS):
            # 正規化ビューで照合したクラス外文字 (全角数字など)
            # は正規化後のクラスで same-class 置換する
            pool_name = classify(norm_text[start + k])
        if pool_name is None:
            pieces.append(ch)  # クラス外は same-class では据え置き
        else:
            pool = CLASS_CHARS[pool_name]
            pieces.append(
                noise_char(rule.seed, offs[start + k], ch, pool))
    return "".join(pieces)


def _apply_redactions(text, rules, state):
    """apply_redactions の本体 (状態を引数で受ける内部関数)。

    state は呼び出し側が用意する _RedactState — フォルダ処理では
    全ファイルで 1 つの状態を共有し、連番と same-value の表が
    フォルダ全体で 1 つになる (v0.13.0)。
    """
    confirmed, norm_text, digit_text = _collect_confirmed(text, rules)
    offs = char_byte_offsets(text)
    # 厳密に UTF-8 デコード済みなので再エンコードは元バイト列と完全一致する
    data = text.encode("utf-8")

    # 確定区間の置換と受領書の記録 (置換文字列の計算は共通部)。
    out_parts = []
    redactions = []
    same_seen = state.same_seen
    pos = 0
    for start, length, rule in confirmed:
        out_parts.append(text[pos:start])
        seg = text[start:start + length]
        seg_bytes = data[offs[start]:offs[start + length]]

        repl = _compute_replacement(seg, rule, state, text, norm_text,
                                    digit_text, offs, start, length)

        out_parts.append(repl)
        entry = {
            "rule_index": rule.index,
            "matcher": ("literal" if rule.kind == "literal"
                        else f"builtin:{rule.name}"),
            "mode": rule.mode,
            "start": offs[start],
            "end": offs[start + length],
            "length": offs[start + length] - offs[start],
            "content_sha256": hashlib.sha256(seg_bytes).hexdigest(),
            "replacement_length": len(repl.encode("utf-8")),
        }
        if rule.word_unit:
            entry["word_unit"] = True  # additive (語単位のみ出現)
        if rule.kind == "builtin" and rule.name in _NORMALIZED_BUILTINS:
            # 照合に使った正規化ビューと元テキストの区間が異なるときだけ
            # additive キーを出す (postal/phone は第 2 ビュー・他は標準)。
            view = (digit_text if (digit_text is not None
                                   and rule.name in ("postal-jp",
                                                     "phone-jp"))
                    else norm_text)
            if seg != view[start:start + length]:
                entry["normalized"] = True  # additive (正規化ビューで照合)
        elif rule.mode == "alias":
            # 値の別表記を標準ビューで照合した (additive・既存キー)。
            if seg != norm_text[start:start + length]:
                entry["normalized"] = True
        if rule.ci:
            entry["case_insensitive"] = True  # additive ('~' ルール)
        redactions.append(entry)
        pos = start + length
    out_parts.append(text[pos:])
    return "".join(out_parts), redactions


# --------------------------------------------------------------- 完全性検証

def verify_byte_integrity(input_bytes, output_bytes, redactions):
    """非マッチ区間のバイト列が入出力で完全一致することを検証する。

    注意: 受け入れ試験が fault-injection でこの関数を差し替えるため、
    モジュールレベルの公開契約 (名前と呼び出し形態) は変更しないこと。
    """
    i = o = 0
    for r in sorted(redactions, key=lambda r: r["start"]):
        gap = r["start"] - i
        if gap < 0:
            return False
        if input_bytes[i:i + gap] != output_bytes[o:o + gap]:
            return False
        i = r["start"] + r["length"]
        o += gap + r["replacement_length"]
    return input_bytes[i:] == output_bytes[o:]


# --------------------------------------------------------------- レシート

def measure_pattern_appearance(out_text, rules):
    """「パターンが出力に残っていない」ことの測定 (約束ではなく測定)。

    literal の生パターンのみを測定対象とする (組込 matcher は
    可変長なので「パターン文字列」が定義されない)。'~' ルールは
    ASCII 折りたたみ同士で比較する (大小無視の残留も検出する)。
    """
    for rule in rules:
        if rule.kind != "literal":
            continue
        if rule.ci:
            if fold_text(rule.pattern) in fold_text(out_text):
                return "found"
        elif rule.pattern in out_text:
            return "found"
    return "none"


def build_machine_receipt(input_byte_len, out_bytes, redactions,
                          integrity_ok, appearance):
    """Machine Receipt (JSON)。機密本文は含まない (content_sha256 のみ)。"""
    return {
        "input_bytes": input_byte_len,
        "output_bytes": len(out_bytes),
        "redactions": redactions,
        "total_redactions": len(redactions),
        "byte_integrity_verified": integrity_ok,
        "pattern_appearance_in_output": appearance,
    }


def human_receipt(lang, input_byte_len, out_bytes, redactions,
                  integrity_ok, appearance):
    """Human Receipt (標準出力)。位置・長さ・モード・ハッシュのみ。"""
    if lang == "en":
        lines = [
            f"Sieve Redact v{VERSION} — receipt",
            f"input: {input_byte_len} bytes -> output: {len(out_bytes)} bytes",
            f"redactions: {len(redactions)}",
        ]
        integ = ("byte integrity: verified" if integrity_ok
                 else "byte integrity: FAILED")
        appear = f"pattern appearance in output: {appearance}"
    else:
        lines = [
            f"Sieve Redact v{VERSION} — レシート",
            f"入力: {input_byte_len} バイト -> 出力: {len(out_bytes)} バイト",
            f"redact 件数: {len(redactions)}",
        ]
        integ = ("他バイト完全性: 検証済み" if integrity_ok
                 else "他バイト完全性: 検証失敗")
        appear = f"出力内パターン残留: {appearance}"
    for n, r in enumerate(redactions, 1):
        extra = ""
        if r.get("normalized"):
            extra += " normalized"
        if r.get("case_insensitive"):
            extra += " ci"
        lines.append(
            f"  #{n} rule={r['rule_index']} matcher={r['matcher']}"
            f" mode={r['mode']}"
            f" pos={r['start']}..{r['end']} len={r['length']}B"
            f" -> {r['replacement_length']}B"
            f" sha256={r['content_sha256'][:12]}...{extra}")
    lines.append(integ)
    lines.append(appear)
    return "\n".join(lines)


# --------------------------------------------------------------- フォルダ処理
# 入力がフォルダのときだけ使う経路 (v0.13.0)。単一ファイルの経路と
# 出力・受領書・終了符号は独立 — 単一ファイルの使い方は 1 バイトも
# 変わらない。フォルダの受領書には機密の本文もパスも載せない
# (順序の番号・件数・相対パスの SHA-256 のみ)。

def parse_ext_list(spec):
    """--ext の LIST を解析する (カンマ区切り・大小同一)。

    各項目は前後の空白を除き、先頭の '.' がなくても付け足す。
    空の項目と '.' だけの項目は使い方の誤り (rc2)。
    戻り値: 小文字の拡張子の set (先頭に '.' つき)。
    """
    exts = set()
    for token in spec.split(","):
        t = token.strip()
        if not t or t == ".":
            raise UsageError(
                f"--ext はカンマ区切りの拡張子の並びです (空の項目は"
                f"使用できません): {spec!r}")
        if not t.startswith("."):
            t = "." + t
        exts.add(t.lower())
    return exts


def collect_folder_files(input_dir, exts):
    """フォルダ処理の対象を収集する。

    対象: input_dir の下の通常ファイルで、拡張子 (小文字で比較) が
    exts に属するもの。名前が '.' で始まるフォルダの中は処理しない。
    シンボリックリンクはたどらない (リンク自体も対象にしない)。
    戻り値: (targets, skipped_files, skipped_hidden_dirs)
      targets — (相対パス (/ 区切り), 絶対パス) のリスト。相対パスの
        コードポイント昇順で整列済み (実際のつづりの一覧から数える)。
      skipped_files — 拡張子が合わず処理しなかった通常ファイルの数
        (隠しフォルダの中は数えない)。
      skipped_hidden_dirs — 処理しなかった隠しフォルダの数 (入力の
        直下のものだけ。入れ子の中のものは数えない)。
    """
    targets = []
    skipped_files = 0
    skipped_hidden_dirs = 0
    stack = [(str(input_dir), "")]
    while stack:
        base, prefix = stack.pop()
        with os.scandir(base) as entries:
            listing = list(entries)
        for entry in listing:
            name = entry.name
            rel = prefix + "/" + name if prefix else name
            if entry.is_dir(follow_symlinks=False):
                if name.startswith("."):
                    # 隠しフォルダの中は処理しない。件数は入力の直下の
                    # ものだけを数える (入れ子の中のものは数えない)。
                    if not prefix:
                        skipped_hidden_dirs += 1
                else:
                    stack.append((entry.path, rel))
                continue
            if entry.is_file(follow_symlinks=False):
                ext = os.path.splitext(name)[1].lower()
                if ext in exts:
                    targets.append((rel, entry.path))
                else:
                    skipped_files += 1
            # シンボリックリンクやその他の特殊ファイルは対象外
    targets.sort(key=lambda item: item[0])
    return targets, skipped_files, skipped_hidden_dirs


def _path_matches_any_rule(rel, rules):
    """相対パスの文字列が、指定した規則のどれかに 1 つでも一致するか。

    照合は規則の matcher そのもの (語単位の '+' は境界判定まで)。
    様式 (MODE) は関係しない — 一致の有無だけを観測する。
    """
    for rule in rules:
        for start, length in enumerate_matches(rel, rule):
            if rule.word_unit and not word_unit_ok(rel, start, length):
                continue
            return True
    return False


def build_folder_receipt(file_records, totals, symbols):
    """フォルダ処理の Machine Receipt (JSON)。

    機密の本文もパスも載せない (順序の番号・件数・ハッシュのみ)。
    symbols は label / alias / same-value を使ったときだけ鍵ごと
    現れる (それ以外の様式では鍵を作らない)。
    """
    receipt = {"files": file_records, "totals": totals}
    if symbols is not None:
        receipt["symbols"] = symbols
    return receipt


def human_folder_receipt(lang, file_records, totals, symbols):
    """フォルダ処理の Human Receipt (標準出力)。番号と件数だけ。"""
    if lang == "en":
        lines = [
            f"Sieve Redact v{VERSION} — receipt (folder)",
            ("totals: files={files} redactions={redactions}"
             " skipped_files={skipped_files}"
             " skipped_hidden_dirs={skipped_hidden_dirs}"
             " name_matches={name_matches}").format(**totals),
        ]
        verified = sum(1 for r in file_records
                       if r["byte_integrity_verified"])
        integ = ("byte integrity: verified" if verified == len(file_records)
                 else "byte integrity: FAILED")
        appear = ("pattern appearance in output: none"
                  if all(r["pattern_appearance_in_output"] == "none"
                         for r in file_records)
                  else "pattern appearance in output: found")
    else:
        lines = [
            f"Sieve Redact v{VERSION} — レシート (フォルダ)",
            ("totals: files={files} redactions={redactions}"
             " skipped_files={skipped_files}"
             " skipped_hidden_dirs={skipped_hidden_dirs}"
             " name_matches={name_matches}").format(**totals),
        ]
        verified = sum(1 for r in file_records
                       if r["byte_integrity_verified"])
        integ = ("他バイト完全性: 検証済み" if verified == len(file_records)
                 else "他バイト完全性: 検証失敗")
        appear = ("出力内パターン残留: none"
                  if all(r["pattern_appearance_in_output"] == "none"
                         for r in file_records)
                  else "出力内パターン残留: found")
    for r in file_records:
        lines.append(
            f"  #{r['index']} path_sha256={r['path_sha256'][:12]}..."
            f" in={r['input_bytes']}B out={r['output_bytes']}B"
            f" redactions={r['total_redactions']}"
            f" integrity={'verified' if r['byte_integrity_verified'] else 'FAILED'}"
            f" appearance={r['pattern_appearance_in_output']}")
    if symbols is not None:
        parts = [f"{s['symbol']} x{s['occurrences']} (files {s['files']})"
                 for s in symbols]
        lines.append("symbols: " + (", ".join(parts) if parts else "(none)"))
    lines.append(f"{integ} {verified}/{len(file_records)}")
    lines.append(appear)
    return "\n".join(lines)


def _build_rules(config_matchers, cli_matchers):
    """config → CLI の左から右の順でルールを構築する (単一・フォルダ共通)。

    --from-lens はそのフラグ位置で初出順・重複排除の chars ルールに展開
    (twin あり → replace / なし → delete)。--from-lens の読み込み失敗は
    rc1・書式不正は rc2 (単一ファイルの経路と同じ)。
    """
    rules = []
    index = 1
    try:
        for kind, spec in config_matchers:
            if kind == "builtin":
                rules.append(parse_builtin(spec, index))
            else:
                rules.append(parse_rule(spec, index))
            index += 1
        for kind, spec in (cli_matchers or []):
            if kind == "fromlens":
                try:
                    entries = load_lens_codepoints(spec)
                except OSError as exc:
                    print(f"sieve-redact: error: --from-lens を読めません: {exc}",
                          file=sys.stderr)
                    raise SystemExit(1)
                for canon, twin in entries:  # 初出順・重複排除
                    if twin is None:
                        rules.append(
                            parse_builtin(f"chars:{canon}:delete", index))
                    else:
                        twin_ch = chr(int(twin[2:], 16))
                        rules.append(
                            parse_builtin(
                                f"chars:{canon}:replace:{twin_ch}", index))
                    index += 1
            else:
                if kind == "builtin":
                    rules.append(parse_builtin(spec, index))
                else:
                    rules.append(parse_rule(spec, index))
                index += 1
    except UsageError as exc:
        print(f"sieve-redact: error: {exc}", file=sys.stderr)
        raise SystemExit(2)
    return rules


def main_folder(args, config_matchers):
    """フォルダ入力の処理 (v0.13.0)。戻り値は終了コード。

    全ファイルをメモリ上で処理・検証してから書き込む (全体で 1 回の
    確定)。どれか 1 つでも読めない・デコードできないときは何も書かず
    終了コード 1、--strict で 1 つでも他バイト完全性が失敗したら
    何も書かず終了コード 3。
    """
    if args.region:
        print("sieve-redact: error: --region はフォルダ入力と"
              "併用できません", file=sys.stderr)
        return 2
    # --from-encoding: 単一ファイルと同じ解決 (未知の名前は rc2)。
    if args.from_encoding:
        try:
            codec = codecs.lookup(args.from_encoding)
        except LookupError:
            print("sieve-redact: error: --from-encoding の文字コードとして"
                  f"解釈できる名前ではありません: {args.from_encoding!r}",
                  file=sys.stderr)
            return 2
        enc = codec.name
        enc_label = enc
    else:
        enc = "utf-8"
        enc_label = "UTF-8"

    rules = _build_rules(config_matchers, args.matchers)

    try:
        exts = parse_ext_list(args.ext)
    except UsageError as exc:
        print(f"sieve-redact: error: {exc}", file=sys.stderr)
        return 2

    out_dir = args.output
    if os.path.exists(out_dir):
        print("sieve-redact: error: 出力先フォルダが既に存在します: "
              f"{out_dir!r}", file=sys.stderr)
        return 2
    real_in = os.path.normcase(os.path.realpath(args.input))
    real_out = os.path.normcase(os.path.realpath(out_dir))
    in_prefix = real_in.rstrip(os.sep) + os.sep
    out_prefix = real_out.rstrip(os.sep) + os.sep
    if (real_out == real_in or real_out.startswith(in_prefix)
            or real_in.startswith(out_prefix)):
        print("sieve-redact: error: 出力先フォルダが入力フォルダと"
              f"重なります (同一・内部・親は禁止): {out_dir!r}",
              file=sys.stderr)
        return 2

    targets, skipped_files, skipped_hidden_dirs = collect_folder_files(
        args.input, exts)

    # 全ファイルをメモリ上で処理・検証する (この間は何も書かない)。
    # 連番と same-value の表はフォルダ全体で 1 つ。
    state = _RedactState()
    symbol_stats = {}   # 記号 -> {"ordinal", "occurrences", "files"}
    file_records = []
    outputs = []        # (相対パス, 出力バイト列) — 書き込みは最後の一括で
    name_matches = 0
    for idx, (rel, path) in enumerate(targets, 1):
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            print(f"sieve-redact: error: 入力ファイルを読めません: "
                  f"{rel}: {exc}", file=sys.stderr)
            return 1
        docx_item = None
        appearance = "none"
        integrity_ok = False
        redactions = []
        input_len = len(data)
        if _docx_is_docx(rel):
            # Word 文書 — フォルダの連番と same-value の表を共有する。
            # 形式の拒否は 1 ファイルの読めない/解釈できないのと同じ
            # 取り扱い (何も書かず rc1)。
            try:
                out_bytes, redactions, docx_item, integrity_ok, \
                    appearance = _docx_build(
                        data, rules, state,
                        getattr(args, "keep_properties", False),
                        getattr(args, "keep_comments", False))
            except DocxFormatError as exc:
                print(f"sieve-redact: error: 入力ファイルを読めません: "
                      f"{rel}: docx を読めません: {exc}", file=sys.stderr)
                return 1
        else:
            try:
                text = data.decode(enc)  # 厳密デコード (自動判定なし)
            except UnicodeDecodeError as exc:
                print(f"sieve-redact: error: 入力を {enc_label} として"
                      f"解釈できません: {rel}: {exc}", file=sys.stderr)
                return 1
            out_text, redactions = _apply_redactions(text, rules, state)
            out_bytes = out_text.encode("utf-8")
            # 完全性の領域は単一ファイルと同じく UTF-8 (--from-encoding の
            # ときはデコード済み入力を UTF-8 にした列と比べる)。
            if args.from_encoding:
                canonical = text.encode("utf-8")
            else:
                canonical = data
            integrity_ok = verify_byte_integrity(canonical, out_bytes,
                                                 redactions)
            appearance = measure_pattern_appearance(out_text, rules)
            input_len = len(canonical)
        if args.strict and not integrity_ok:
            print("sieve-redact: error: 他バイト完全性の検証に失敗 —"
                  f" --strict により出力を拒否します: {rel}",
                  file=sys.stderr)
            return 3
        # 記号の統計をこのファイルぶんだけ吸い上げる (連番の表と
        # same-value の表は共有のまま残る)。
        for sym, count in state.symbols_used.items():
            stats = symbol_stats.get(sym)
            if stats is None:
                stats = {"ordinal": state.symbol_numbers[sym],
                         "occurrences": 0, "files": set()}
                symbol_stats[sym] = stats
            stats["occurrences"] += count
            stats["files"].add(idx)
        state.symbols_used = {}
        if _path_matches_any_rule(rel, rules):
            name_matches += 1
        record = {
            "index": idx,
            "path_sha256": hashlib.sha256(
                rel.encode("utf-8", "surrogateescape")).hexdigest(),
            "input_bytes": input_len,
            "output_bytes": len(out_bytes),
            "total_redactions": len(redactions),
            "byte_integrity_verified": integrity_ok,
            "pattern_appearance_in_output": appearance,
            "redactions": redactions,
        }
        if docx_item is not None:
            record["docx"] = build_docx_receipt_item(docx_item)
        file_records.append(record)
        outputs.append((rel, out_bytes))

    # 全ファイルの処理と検証が済んだので、ここで初めて書き込む。
    try:
        os.mkdir(out_dir)
    except OSError as exc:
        print(f"sieve-redact: error: 出力フォルダを作れません: {exc}",
              file=sys.stderr)
        return 1
    for rel, out_bytes in outputs:
        dest = Path(out_dir) / rel
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write(dest, out_bytes)
        except OSError as exc:
            print(f"sieve-redact: error: 出力ファイルを書けません: "
                  f"{exc}", file=sys.stderr)
            return 1

    totals = {
        "files": len(file_records),
        "redactions": sum(r["total_redactions"] for r in file_records),
        "skipped_files": skipped_files,
        "skipped_hidden_dirs": skipped_hidden_dirs,
        "name_matches": name_matches,
    }
    symbols = None
    if any(r.mode in ("label", "alias", "same-value") for r in rules):
        symbols = [
            {"symbol": sym,
             "occurrences": stats["occurrences"],
             "files": len(stats["files"])}
            for sym, stats in sorted(symbol_stats.items(),
                                     key=lambda kv: kv[1]["ordinal"])
        ]
    if args.receipt:
        receipt = build_folder_receipt(file_records, totals, symbols)
        try:
            _atomic_write(
                args.receipt,
                (json.dumps(receipt, ensure_ascii=False, indent=2)
                 + "\n").encode("utf-8"))
        except OSError as exc:
            print(f"sieve-redact: error: レシートを書けません: {exc}",
                  file=sys.stderr)
            return 1
    print(human_folder_receipt(args.lang, file_records, totals, symbols))
    return 0


# --------------------------------------------------------------- Word 文書
# 入力の拡張子が .docx (大小同一) のときだけ使う経路 (v0.14.0)。
# テキスト・フォルダ・画像の各経路と出力・受領書・終了符号は独立。
# 部品の展開の前に中央ディレクトリだけで門番し、出力の zip は部品の
# 順序と圧縮を保って日時固定で作り直す。受領書には本文・パス・部品名を
# 載せない (部品は種別の語と件数で示す)。

class DocxFormatError(Exception):
    """docx 入力が壊れている・暗号化されている・上限超過 (rc2)。"""


_DOCX_XMLNS_RE = re.compile(
    r'xmlns(?::([A-Za-z_][\w.\-]*))?="([^"]*)"')
_DOCX_DECL_RE = re.compile(rb"^\s*<\?xml[^>]*\?>")


def _docx_is_docx(path):
    """入力パスが .docx (大小同一) か。"""
    return os.path.splitext(path)[1].lower() == ".docx"


def _docx_split_prolog(data):
    """(XML 宣言のバイト列, 残り)。宣言が無ければ (b"", data)。"""
    m = _DOCX_DECL_RE.match(data)
    if m is None:
        return b"", data
    return data[:m.end()], data[m.end():]


def _docx_register_namespaces(body):
    """部品の宣言を名前空間の接頭辞として登録する。

    変更部品の直列化で元の接頭辞を再現するため (mc:Ignorable は
    接頭辞の名前を参照するため、名前の保存が意味を持つ)。
    """
    try:
        text = body.decode("utf-8", "surrogateescape")
    except (UnicodeDecodeError, ValueError):
        return
    for prefix, uri in _DOCX_XMLNS_RE.findall(text):
        try:
            ET.register_namespace(prefix, uri)
        except ValueError:
            continue


def _docx_parse_xml(body):
    """1 部品の XML を解析する (コメントと処理命令を保持)。"""
    try:
        parser = ET.XMLParser(target=ET.TreeBuilder(
            insert_comments=True, insert_pis=True))
        return ET.fromstring(body, parser=parser)
    except ET.ParseError as exc:
        raise DocxFormatError(f"XML is not well-formed: {exc}")


def _docx_parse_part(data):
    """1 部品を (root, prolog) で解析する。"""
    prolog, body = _docx_split_prolog(data)
    _docx_register_namespaces(body)
    return _docx_parse_xml(body), prolog


def _docx_root_start_tag(text):
    """ルート要素の開始タグ (属性値内の引用符を拾わない走査)。"""
    i = text.index("<")
    j = i + 1
    quote = None
    while j < len(text):
        c = text[j]
        if quote:
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == ">":
            return text[i:j + 1]
        j += 1
    raise DocxFormatError("XML root start tag not found")


def _docx_reconcile_namespaces(body, original_body):
    """直列化で落ちた未使用の名前空間宣言をルートに戻す。

    ET は木の中で使われた名前空間だけを出力する。元の部品が
    mc:Ignorable などで参照する宣言を保つため、元のルート開始タグの
    宣言のうち出力に無いものを末尾に足す (宣言の追記は決定的)。
    body も original_body も宣言を除いた文字列。
    """
    out_tag = _docx_root_start_tag(body)
    emitted = set(_DOCX_XMLNS_RE.findall(out_tag))
    orig_tag = _docx_root_start_tag(original_body)
    missing = []
    seen = set()
    for prefix, uri in _DOCX_XMLNS_RE.findall(orig_tag):
        if (prefix, uri) in emitted or prefix in seen:
            continue
        seen.add(prefix)
        missing.append((prefix, uri))
    if not missing:
        return body
    extra = "".join(
        f' xmlns="{uri}"' if prefix == "" else f' xmlns:{prefix}="{uri}"'
        for prefix, uri in missing)
    return body.replace(out_tag, out_tag[:-1] + extra + ">", 1)


def _docx_serialize(root, prolog, original_data):
    """木を元の宣言つきでバイト列へ戻す (未使用宣言を補完)。"""
    body = ET.tostring(root, encoding="unicode")
    _, original_body = _docx_split_prolog(original_data)
    body = _docx_reconcile_namespaces(
        body, original_body.decode("utf-8", "surrogateescape"))
    return prolog + body.encode("utf-8")


def _docx_gate(data):
    """zip を展開せずに中央ディレクトリだけで門番する。

    戻り値: (ZipFile, 部品情報のリスト — 元の順序)。拒否は
    DocxFormatError。判定の対象: zip の形式・暗号化の痕・部品数・
    総展開サイズ・部品ごとの圧縮率・部品名の重複・主部品の在庫。
    部品の中身はまだ 1 バイトも展開しない。
    """
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise DocxFormatError(f"not a zip archive: {exc}")
    infos = zf.infolist()
    if len(infos) > MAX_DOCX_ENTRIES:
        zf.close()
        raise DocxFormatError(
            f"too many parts (limit: {MAX_DOCX_ENTRIES} parts)")
    names = set()
    total = 0
    for zi in infos:
        name = zi.filename
        if name.rsplit("/", 1)[-1].lower() in _DOCX_ENCRYPTED_NAMES:
            zf.close()
            raise DocxFormatError("encrypted docx is not supported")
        if name in names:
            zf.close()
            raise DocxFormatError(f"duplicate part name: {name}")
        names.add(name)
        size = zi.file_size
        csize = zi.compress_size
        if (size > 0 and csize > 0
                and size / csize > MAX_DOCX_COMPRESSION_RATIO):
            zf.close()
            raise DocxFormatError(
                "a part exceeds the compression ratio limit "
                f"(limit: {MAX_DOCX_COMPRESSION_RATIO})")
        total += size
        if total > MAX_DOCX_TOTAL_UNCOMPRESSED:
            zf.close()
            raise DocxFormatError(
                "the package exceeds the total size limit "
                f"(limit: {MAX_DOCX_TOTAL_UNCOMPRESSED} bytes)")
    if _DOCX_MAIN not in names:
        zf.close()
        raise DocxFormatError(
            "not a docx package (word/document.xml is missing)")
    return zf, infos


def _docx_read_all(zf, infos):
    """全部品を展開して読む (名前 -> バイト列、元の順序を保つ)。"""
    entries = {}
    try:
        for zi in infos:
            try:
                entries[zi.filename] = zf.read(zi)
            except (zipfile.BadZipFile, NotImplementedError, OSError,
                    RuntimeError, ValueError) as exc:
                raise DocxFormatError(
                    f"cannot read part {zi.filename}: {exc}")
    finally:
        zf.close()
    return entries


def _docx_build_parent_map(root):
    return {child: parent for parent in root.iter() for child in parent}


def _docx_paragraph_view(p):
    """段落ビュー: (連結した文字列, 文字ごとの出処)。

    文字の出処は (w:t 要素, 要素内の位置) — プレースホルダ
    (タブ・改行・ノーブレークハイフン) は None を置く。
    テキストボックスの中 (w:txbxContent) はこの段落のビューに入れない
    (その中の段落は別の段落として処理する)。w:pPr の中 (タブ停止位置
    など) と w:delText・w:instrText は表示文字ではないので入れない。
    """
    pieces = []
    origins = []
    tab = _w("tab")
    br = _w("br")
    cr = _w("cr")
    nbh = _w("noBreakHyphen")
    txbx = _w("txbxContent")
    ppr = _w("pPr")

    def visit(el):
        tag = el.tag
        if tag == _w("t"):
            text = el.text or ""
            for i, ch in enumerate(text):
                pieces.append(ch)
                origins.append((el, i))
            return
        if tag == tab:
            pieces.append(_DOCX_TAB_CHAR)
            origins.append(None)
            return
        if tag in (br, cr):
            pieces.append(_DOCX_BREAK_CHAR)
            origins.append(None)
            return
        if tag == nbh:
            pieces.append(_DOCX_NBHYPHEN_CHAR)
            origins.append(None)
            return
        if tag == txbx or tag == ppr:
            return
        for child in el:
            visit(child)

    for child in p:
        visit(child)
    return "".join(pieces), origins


def _docx_span_rejector(origins):
    """プレースホルダ跨ぎの一致を棄てる述語 (累積和で判定)。"""
    acc = [0]
    for origin in origins:
        acc.append(acc[-1] + (1 if origin is None else 0))

    def reject(start, length):
        return acc[start + length] - acc[start] > 0

    return reject


def _docx_fix_space(el):
    """書き込んだ w:t の前後に空白があれば preserve を付ける。"""
    text = el.text or ""
    if text and (text[:1].isspace() or text[-1:].isspace()):
        el.set(_XML_SPACE, "preserve")


def _docx_write_span(origins, start, length, rule, repl):
    """1 つの確定区間を run の w:t へ書き込む。

    呼び出し順は位置降順 (先に書いた編集が後の編集の位置をずらさない)。
    置換後の書式は一致の最初の run に寄せる: 置換文字列は一致の最初の
    文字の w:t に入り、一致の残りの文字は各 w:t から除去する。
    decor だけは元文字列を残すため、接頭辞を最初の w:t の一致開始位置
    に挿入し、接尾辞を最後の文字の w:t の一致終了位置に挿入する。
    """
    if length <= 0:
        return
    first_el, first_i = origins[start]
    last_el, last_j = origins[start + length - 1]
    if rule.mode == "decor":
        arg = rule.arg
        t = first_el.text or ""
        if first_el is last_el:
            first_el.text = (t[:first_i] + arg + t[first_i:first_j + 1]
                             + arg + t[first_j + 1:])
            _docx_fix_space(first_el)
            return
        first_el.text = t[:first_i] + arg + t[first_i:]
        _docx_fix_space(first_el)
        count_last = sum(
            1 for i in range(start, start + length)
            if origins[i][0] is last_el)
        last_i = last_j + 1 - count_last
        lt = last_el.text or ""
        last_el.text = lt[:last_i] + arg + lt[last_j + 1:]
        _docx_fix_space(last_el)
        return
    if first_el is last_el:
        t = first_el.text or ""
        first_el.text = t[:first_i] + repl + t[first_i + length:]
        _docx_fix_space(first_el)
        return
    count_first = sum(
        1 for i in range(start, start + length)
        if origins[i][0] is first_el)
    count_last = sum(
        1 for i in range(start, start + length)
        if origins[i][0] is last_el)
    t = first_el.text or ""
    first_el.text = t[:first_i] + repl + t[first_i + count_first:]
    _docx_fix_space(first_el)
    lt = last_el.text or ""
    last_el.text = lt[:last_j + 1 - count_last] + lt[last_j + 1:]
    _docx_fix_space(last_el)
    done = {id(first_el), id(last_el)}
    for i in range(start, start + length):
        el = origins[i][0]
        if id(el) not in done:
            done.add(id(el))
            el.text = ""


def _docx_accept_revisions(root):
    """変更履歴を「承諾した後の本文」にする。戻り値は処理した件数。

    行の削除 (trPr/del) は行ごと除き、内容の削除 (del・moveFrom) は
    中ごと除き、挿入 (ins・moveTo) は解_wrapして中身を残す。書式や
    範囲の記録要素は消す。段落記号の削除 (pPr の rPr の del) は次の
    段落との統合になる (次の段落が無ければ記録だけ消す)。
    """
    count = 0
    tag_del = _w("del")
    tag_ins = _w("ins")
    tag_move_from = _w("moveFrom")
    tag_move_to = _w("moveTo")
    tag_tr_pr = _w("trPr")
    tag_r_pr = _w("rPr")
    tag_p_pr = _w("pPr")
    tag_tr = _w("tr")

    # 1) 行の削除と行の挿入の記録 (trPr の中の del / ins)
    parent = _docx_build_parent_map(root)
    for el in list(root.iter()):
        p = parent.get(el)
        if p is None or p.tag != tag_tr_pr:
            continue
        if el.tag == tag_del:
            row = parent.get(p)
            if row is not None and row.tag == tag_tr:
                grand = parent.get(row)
                if grand is not None:
                    grand.remove(row)
                    count += 1
        elif el.tag == tag_ins:
            p.remove(el)
            count += 1

    # 2) 内容の削除 (del・moveFrom — trPr / rPr の中は記録なので除外)
    doomed = []

    def collect_deletions(el):
        for child in list(el):
            if (child.tag in (tag_del, tag_move_from)
                    and el.tag not in (tag_tr_pr, tag_r_pr)):
                doomed.append((el, child))
            else:
                collect_deletions(child)

    collect_deletions(root)
    for p, el in doomed:
        try:
            p.remove(el)
            count += 1
        except ValueError:
            continue

    # 3) 挿入の解_wrap (ins・moveTo — trPr / rPr の中は記録なので除外)
    def unwrap_pass(parent, el):
        for child in list(el):
            unwrap_pass(el, child)
        if (parent is None or el.tag not in (tag_ins, tag_move_to)
                or parent.tag in (tag_tr_pr, tag_r_pr)):
            return
        index = list(parent).index(el)
        for offset, child in enumerate(list(el)):
            parent.insert(index + offset, child)
        parent.remove(el)
        unwrap_pass.count += 1

    unwrap_pass.count = count
    unwrap_pass(None, root)
    count = unwrap_pass.count

    # 4) 書式・範囲・セルの記録要素と rPr の中の ins / del —
    #    現在の木をたどって集める (1)〜3) で除いた部分は見ない)
    parent = _docx_build_parent_map(root)
    doomed = []

    def collect_markers(el):
        for child in list(el):
            if child.tag in (tag_ins, tag_del, tag_move_from, tag_move_to,
                             *_DOCX_CHANGE_TAGS):
                if el.tag == tag_r_pr and child.tag == tag_del:
                    grand = parent.get(el)
                    if grand is not None and grand.tag == tag_p_pr:
                        continue  # 段落記号の削除は 5) の統合で処理する
                doomed.append((el, child))
                continue  # 記録の中は見ない (丸ごと除く)
            collect_markers(child)

    collect_markers(root)
    for p, el in doomed:
        try:
            p.remove(el)
            count += 1
        except ValueError:
            continue

    # 5) 段落記号の削除 — 段落を次の段落に統合する
    parent = _docx_build_parent_map(root)
    for p in list(root.iter(_w("p"))):
        ppr = p.find(_w("pPr"))
        if ppr is None:
            continue
        rpr = ppr.find(_w("rPr"))
        if rpr is None:
            continue
        del_marker = rpr.find(tag_del)
        if del_marker is None:
            continue
        container = parent.get(p)
        if container is None:
            continue
        rpr.remove(del_marker)
        siblings = list(container)
        index = siblings.index(p)
        nxt = siblings[index + 1] if index + 1 < len(siblings) else None
        if nxt is not None and nxt.tag == _w("p"):
            for offset, child in enumerate(
                    [c for c in list(p) if c is not ppr]):
                nxt.insert(offset, child)
            container.remove(p)
        count += 1
    return count


def _docx_strip_comment_anchors(root):
    """コメントの anchor 要素 (範囲と参照) を取り除く。

    戻り値は取り除いた要素の数 (部品を書き直すかの判定に使う)。
    """
    targets = {_w(tag) for tag in
               ("commentRangeStart", "commentRangeEnd", "commentReference")}
    parent = _docx_build_parent_map(root)
    removed = 0
    for el in list(root.iter()):
        if el.tag not in targets:
            continue
        p = parent.get(el)
        if p is None:
            continue
        try:
            p.remove(el)
            removed += 1
        except ValueError:
            continue
    return removed


def _docx_empty_properties(entries, changed):
    """文書プロパティ (作成者・最終更新者・会社・タイトル) を除く。

    戻り値は除いた要素の数。部品が無い・要素が無い場合は何もしない
    (部品も変えない)。--keep-properties のときは呼び出さない。
    """
    count = 0
    core = entries.get("docProps/core.xml")
    if core is not None:
        root, prolog = _docx_parse_part(core)
        removed_any = False
        parent = _docx_build_parent_map(root)
        for tag in (_dc("creator"), _cp("lastModifiedBy"), _dc("title")):
            for el in list(root.iter(tag)):
                p = parent.get(el)
                if p is None:
                    continue
                p.remove(el)
                count += 1
                removed_any = True
        if removed_any:
            changed["docProps/core.xml"] = _docx_serialize(
                root, prolog, core)
    app = entries.get("docProps/app.xml")
    if app is not None:
        root, prolog = _docx_parse_part(app)
        parent = _docx_build_parent_map(root)
        removed_any = False
        for el in list(root.iter(_ep("Company"))):
            p = parent.get(el)
            if p is None:
                continue
            p.remove(el)
            count += 1
            removed_any = True
        if removed_any:
            changed["docProps/app.xml"] = _docx_serialize(root, prolog, app)
    return count


def _dc(local):
    return "{%s}%s" % (_DC_NS, local)


def _cp(local):
    return "{%s}%s" % (_CP_NS, local)


def _ep(local):
    return "{%s}%s" % (_EP_NS, local)


def _docx_resolve_target(rels_name, target):
    """Relationship の Target を部品名に解決する (外部は None)。"""
    if target.startswith("External"):
        return None
    if target.startswith("/"):
        return target[1:]
    m = _DOCX_RELS_RE.match(rels_name)
    base = m.group(1) or ""
    return posixpath.normpath(base + target)


def _docx_drop_parts(entries, changed, removed):
    """除いた部品の関係 (rels) と既定の上書き (Content_Types) を消す。

    部品名 (解除した要素の有無) で対象を決める。変えた rels と
    [Content_Types].xml だけを changed に入れる。
    """
    for rels_name in [n for n in entries if _DOCX_RELS_RE.match(n)]:
        root, prolog = _docx_parse_part(entries[rels_name])
        dropped = False
        for rel in list(root):
            if rel.get("TargetMode") == "External":
                continue
            target = rel.get("Target") or ""
            if _docx_resolve_target(rels_name, target) in removed:
                root.remove(rel)
                dropped = True
        if dropped:
            changed[rels_name] = _docx_serialize(
                root, prolog, entries[rels_name])
    ct_name = "[Content_Types].xml"
    if ct_name in entries:
        root, prolog = _docx_parse_part(entries[ct_name])
        dropped = False
        wanted = {"/" + name for name in removed}
        for override in list(root):
            if (override.tag == "{%s}Override" % _CT_NS
                    and override.get("PartName") in wanted):
                root.remove(override)
                dropped = True
        if dropped:
            changed[ct_name] = _docx_serialize(
                root, prolog, entries[ct_name])


def _docx_rebuild(infos, entries, changed, removed):
    """zip を決定的に作り直す (順序と圧縮を保ち・日時は固定値)。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for zi in infos:
            name = zi.filename
            if name in removed:
                continue
            zinfo = zipfile.ZipInfo(name, date_time=_DOCX_ZIP_DATE_TIME)
            zinfo.compress_type = zi.compress_type
            zinfo.create_system = 0
            zinfo.external_attr = 0
            zf.writestr(zinfo, changed.get(name, entries[name]))
    return buf.getvalue()


def _docx_verify(infos, entries, out_bytes, changed, removed,
                 expected_views):
    """出力の zip を読み直して整合を確かめる (docx の完全性)。

    部品の名簿が入力 (除いた部品を除く) と一致すること・変えていない
    部品の内容がバイト一致すること・書き直した本文部品をもう一度
    解析した段落ビューが処理時の期待値と一致すること。
    """
    try:
        zf = zipfile.ZipFile(io.BytesIO(out_bytes))
    except (zipfile.BadZipFile, OSError, ValueError):
        return False
    try:
        out_names = [zi.filename for zi in zf.infolist()]
        want_names = [zi.filename for zi in infos
                      if zi.filename not in removed]
        if out_names != want_names:
            return False
        for zi in zf.infolist():
            name = zi.filename
            try:
                data = zf.read(name)
            except (zipfile.BadZipFile, NotImplementedError, OSError,
                    RuntimeError, ValueError):
                return False
            if name in changed:
                if name in expected_views:
                    try:
                        root, _ = _docx_parse_part(data)
                    except DocxFormatError:
                        return False
                    views = [_docx_paragraph_view(p)[0]
                             for p in root.iter(_w("p"))]
                    if views != expected_views[name]:
                        return False
            elif data != entries[name]:
                return False
        return True
    finally:
        zf.close()


def _docx_process_text_part(name, data, part_type, rules, state,
                            strip_anchors):
    """1 つの本文部品の処理 (変更履歴の承諾 → anchor の除去 → 照合)。

    戻り値: (新しいバイト列, redactions, 変更履歴の件数, 段落ビューの
    期待値リスト)。連番と same-value の表は渡された state で共有する。
    木が 1 つも変わらなかった部品は元のバイト列のまま返す
    (変えていない部品のバイト一致を広く保つ)。
    """
    root, prolog = _docx_parse_part(data)
    revisions = _docx_accept_revisions(root)
    anchors_removed = _docx_strip_comment_anchors(root) if strip_anchors \
        else 0
    redactions = []
    expected_views = []
    for ordinal, p in enumerate(root.iter(_w("p")), 1):
        view, origins = _docx_paragraph_view(p)
        confirmed, norm_text, digit_text = _collect_confirmed(
            view, rules, span_rejected=_docx_span_rejector(origins))
        if not confirmed:
            expected_views.append(view)
            continue
        offs = char_byte_offsets(view)
        replacements = []
        for start, length, rule in confirmed:
            seg = view[start:start + length]
            repl = _compute_replacement(seg, rule, state, view, norm_text,
                                        digit_text, offs, start, length)
            replacements.append(repl)
            entry = {
                "rule_index": rule.index,
                "matcher": ("literal" if rule.kind == "literal"
                            else f"builtin:{rule.name}"),
                "mode": rule.mode,
                "part": part_type,
                "paragraph": ordinal,
                "start": offs[start],
                "end": offs[start + length],
                "length": offs[start + length] - offs[start],
                "content_sha256": hashlib.sha256(
                    seg.encode("utf-8")).hexdigest(),
                "replacement_length": len(repl.encode("utf-8")),
            }
            if rule.word_unit:
                entry["word_unit"] = True
            if (rule.kind == "builtin"
                    and rule.name in _NORMALIZED_BUILTINS):
                span_view = (digit_text
                             if (digit_text is not None
                                 and rule.name in ("postal-jp", "phone-jp"))
                             else norm_text)
                if seg != span_view[start:start + length]:
                    entry["normalized"] = True
            elif rule.mode == "alias":
                if seg != norm_text[start:start + length]:
                    entry["normalized"] = True
            if rule.ci:
                entry["case_insensitive"] = True
            redactions.append(entry)
        # 位置降順で書き込む (先の編集が後の編集の位置をずらさない)
        for (start, length, rule), repl in zip(
                reversed(confirmed), reversed(replacements)):
            _docx_write_span(origins, start, length, rule, repl)
        expected_views.append(_docx_paragraph_view(p)[0])
    if revisions == 0 and anchors_removed == 0 and not redactions:
        # 木が変わらないままなら元のバイト列を保つ (XML の再構成で
        # 表記だけが変わることを避ける)
        return data, redactions, revisions, expected_views
    new_bytes = _docx_serialize(root, prolog, data)
    return new_bytes, redactions, revisions, expected_views


def _docx_build(data, rules, state, keep_properties, keep_comments):
    """docx 1 個のマスキング本体。

    戻り値: (出力バイト列, redactions, 受領書の docx の項, 完全性,
    出力内パターン残留の測定)。形式の拒否は DocxFormatError —
    呼び出し側が終了符号に対応付ける。
    """
    zf, infos = _docx_gate(data)
    entries = _docx_read_all(zf, infos)
    changed = {}
    removed = set()
    redactions = []
    processed_parts = {name: 0 for name in DOCX_PART_TYPES}
    expected_views = {}
    view_lines = []
    removed_comments = 0
    removed_revisions = 0

    # 処理順は部品の種別の順 (本文 → 脚注 → 文末脚注 → ヘッダー →
    # フッター → コメント)。ヘッダー・フッターの中は名前の昇順。
    text_targets = []
    for name, part_type in (
            (_DOCX_MAIN, "body"), (_DOCX_FOOTNOTES, "footnotes"),
            (_DOCX_ENDNOTES, "endnotes")):
        if name in entries:
            text_targets.append((name, part_type))
    for pattern, part_type in ((_DOCX_HEADER_RE, "header"),
                               (_DOCX_FOOTER_RE, "footer")):
        for name in sorted(n for n in entries if pattern.match(n)):
            text_targets.append((name, part_type))
    if keep_comments and _DOCX_COMMENTS in entries:
        text_targets.append((_DOCX_COMMENTS, "comments"))

    if not keep_comments and _DOCX_COMMENTS in entries:
        root, _ = _docx_parse_part(entries[_DOCX_COMMENTS])
        removed_comments = sum(1 for _ in root.iter(_w("comment")))
        removed.add(_DOCX_COMMENTS)
        for sibling in _DOCX_COMMENT_SIBLINGS:
            if sibling in entries:
                removed.add(sibling)

    for name, part_type in text_targets:
        new_bytes, part_redactions, revisions, views = \
            _docx_process_text_part(
                name, entries[name], part_type, rules, state,
                strip_anchors=not keep_comments)
        changed[name] = new_bytes
        processed_parts[part_type] += 1
        redactions.extend(part_redactions)
        removed_revisions += revisions
        expected_views[name] = views
        view_lines.extend(views)

    emptied_properties = 0
    if not keep_properties:
        emptied_properties = _docx_empty_properties(entries, changed)

    if removed:
        _docx_drop_parts(entries, changed, removed)

    out_bytes = _docx_rebuild(infos, entries, changed, removed)
    integrity_ok = _docx_verify(infos, entries, out_bytes, changed, removed,
                                expected_views)
    appearance = measure_pattern_appearance("\n".join(view_lines), rules)
    docx_item = {
        "processed_parts": processed_parts,
        "removed_comments": removed_comments,
        "removed_revisions": removed_revisions,
        "emptied_properties": emptied_properties,
        "unprocessed_parts": (len(entries) - len(changed) - len(removed)),
        "integrity_definition": DOCX_INTEGRITY_DEFINITION,
    }
    return out_bytes, redactions, docx_item, integrity_ok, appearance


def build_docx_receipt_item(docx_item):
    """受領書の docx の項を語彙の定数どおりの形にする (語の表の一致)。"""
    return {key: docx_item[key] for key in DOCX_RECEIPT_KEYS}


def human_docx_receipt(lang, input_byte_len, out_bytes, redactions,
                       docx_item, integrity_ok, appearance):
    """docx の Human Receipt (標準出力)。部品の種別と件数のみ。"""
    parts = docx_item["processed_parts"]
    if lang == "en":
        lines = [
            f"Sieve Redact v{VERSION} — receipt (docx)",
            f"input: {input_byte_len} bytes -> output: {len(out_bytes)} bytes",
            f"redactions: {len(redactions)}",
        ]
        integ = ("docx integrity: verified" if integrity_ok
                 else "docx integrity: FAILED")
        parts_line = " ".join(
            f"{kind}={parts[kind]}" for kind in DOCX_PART_TYPES)
        parts_line = (f"processed parts: {parts_line}"
                      f" unprocessed={docx_item['unprocessed_parts']}")
        counts = (f"comments removed: {docx_item['removed_comments']}"
                  f" / revisions accepted: {docx_item['removed_revisions']}"
                  f" / properties emptied:"
                  f" {docx_item['emptied_properties']}")
    else:
        lines = [
            f"Sieve Redact v{VERSION} — レシート (docx)",
            f"入力: {input_byte_len} バイト -> 出力: {len(out_bytes)} バイト",
            f"redact 件数: {len(redactions)}",
        ]
        integ = ("docx 完全性: 検証済み" if integrity_ok
                 else "docx 完全性: 検証失敗")
        parts_line = " ".join(
            f"{kind}={parts[kind]}" for kind in DOCX_PART_TYPES)
        parts_line = (f"処理部品: {parts_line}"
                      f" 未処理={docx_item['unprocessed_parts']}")
        counts = (f"コメント除去: {docx_item['removed_comments']}"
                  f" / 変更履歴承諾: {docx_item['removed_revisions']}"
                  f" / プロパティ空: {docx_item['emptied_properties']}")
    for n, r in enumerate(redactions, 1):
        extra = ""
        if r.get("normalized"):
            extra += " normalized"
        if r.get("case_insensitive"):
            extra += " ci"
        lines.append(
            f"  #{n} rule={r['rule_index']} matcher={r['matcher']}"
            f" mode={r['mode']} part={r['part']} para={r['paragraph']}"
            f" pos={r['start']}..{r['end']} len={r['length']}B"
            f" -> {r['replacement_length']}B"
            f" sha256={r['content_sha256'][:12]}...{extra}")
    lines.append(parts_line)
    lines.append(counts)
    lines.append(integ)
    lines.append(f"出力内パターン残留: {appearance}" if lang != "en"
                 else f"pattern appearance in output: {appearance}")
    return "\n".join(lines)


def main_docx(args, config_matchers):
    """docx 入力の処理 (v0.14.0)。戻り値は終了コード。

    読み込み・門番・処理・整合の検証をすべてメモリ上で行い、
    検証の後で書き込む (--strict は検証失敗で書かずに終了コード 3)。
    形式の拒否 (zip でない・暗号化・上限超過・壊れた XML) は
    終了コード 2 — 部品を展開する前の門番で決める。
    """
    rules = _build_rules(config_matchers, args.matchers)
    if _same_target_file(args.input, args.output):
        print("sieve-redact: error: in-place は禁止です"
              " (-o には入力と別のファイルを指定)", file=sys.stderr)
        return 2
    try:
        with open(args.input, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        print(f"sieve-redact: error: 入力ファイルを読めません: {exc}",
              file=sys.stderr)
        return 1
    try:
        state = _RedactState()
        out_bytes, redactions, docx_item, integrity_ok, appearance = \
            _docx_build(data, rules, state,
                        getattr(args, "keep_properties", False),
                        getattr(args, "keep_comments", False))
    except DocxFormatError as exc:
        print(f"sieve-redact: error: docx を読めません: {exc}",
              file=sys.stderr)
        return 2
    if args.strict and not integrity_ok:
        print("sieve-redact: error: docx の完全性の検証に失敗 —"
              " --strict により出力を拒否します", file=sys.stderr)
        return 3
    try:
        _atomic_write(args.output, out_bytes)
    except OSError as exc:
        print(f"sieve-redact: error: 出力ファイルを書けません: {exc}",
              file=sys.stderr)
        return 1
    machine = build_machine_receipt(len(data), out_bytes, redactions,
                                    integrity_ok, appearance)
    machine["docx"] = build_docx_receipt_item(docx_item)
    if args.receipt:
        try:
            _atomic_write(
                args.receipt,
                (json.dumps(machine, ensure_ascii=False, indent=2)
                 + "\n").encode("utf-8"))
        except OSError as exc:
            print(f"sieve-redact: error: レシートを書けません: {exc}",
                  file=sys.stderr)
            return 1
    print(human_docx_receipt(args.lang, len(data), out_bytes, redactions,
                             docx_item, integrity_ok, appearance))
    return 0


# --------------------------------------------------------------- CLI

class _MatcherAction(argparse.Action):
    """--rule / --builtin / --from-lens を CLI の宣言順に 1 つのリストへ
    保持する。--from-lens は ("fromlens", path) として記録され、
    ルール構築時にその位置で chars ルールへ展開される。"""

    def __call__(self, parser, namespace, values, option_string=None):
        if option_string == "--builtin":
            kind = "builtin"
        elif option_string == "--from-lens":
            kind = "fromlens"
        else:
            kind = "literal"
        matchers = getattr(namespace, "matchers", None)
        if matchers is None:
            matchers = []
            namespace.matchers = matchers
        matchers.append((kind, values))


def build_argparser():
    parser = argparse.ArgumentParser(
        prog="sieve-redact",
        description="Sieve Redact — 決定的なテキスト redaction"
                    " (生文字列一致のみ・正規表現は扱わない)")
    parser.add_argument("input", help="入力テキストファイル・フォルダまたは"
                                     " .docx ファイル (フォルダのときは下の"
                                     "対象ファイルを一括処理する。既定は UTF-8・"
                                     "--from-encoding で文字コードを指定可。"
                                     ".docx は Word 文書として処理する)")
    parser.add_argument("-o", "--output", required=True,
                        help="出力先 (入力と同一パスは拒否 — in-place 不可"
                             "・出力は常に UTF-8)")
    parser.add_argument("--rule", action=_MatcherAction, dest="matchers",
                        metavar="PATTERN:MODE[:ARG]",
                        help="ルール。複数回指定可・宣言順に試行。"
                             "MODE: delete|mosaic|label|noise|decor|replace"
                             "|alias|same-value (alias は値の別表記を"
                             "正規化ビューで完全一致照合する --rule 専用"
                             " MODE・same-value は同じ値に同じ記号 —"
                             " 連番は label / alias と 1 つの通しカウンタ・"
                             "ARG は記号の接頭辞。"
                             "語単位一致は '+' 接頭辞, 大小無視は '~' 接頭辞"
                             " — 併用可, 例 秘密:+~label。"
                             "PATTERN に ':' は使用不可)")
    parser.add_argument("--builtin", action=_MatcherAction, dest="matchers",
                        metavar="NAME:MODE[:ARG]",
                        help="組込文字種。NAME: postal-jp|phone-jp|email|chars"
                             "|mynumber|corporate-jp|card (chars は"
                             " chars:CP-LIST:MODE[:ARG]・mynumber は 12 桁"
                             " residual-11・corporate-jp は 13 桁 省令第 6 条"
                             "・card は 13..19 桁 Luhn — いずれも「ちょうど」"
                             "の桁幅の極大 digit run。card は区切りつきの"
                             "表記 (4 桁ずつ同じ区切り・13..19 桁・"
                             "Amex の 4-6-5 と 4-6-4 を含む) も対象 —"
                             " 置換範囲は区切りを含む)。"
                             "複数回指定可・--rule と通しで宣言順に試行")
    parser.add_argument("--from-lens", action=_MatcherAction, dest="matchers",
                        metavar="FILE",
                        help="Sieve Lens 観測 JSON (契約 v1 + twin) から"
                             " chars ルールを生成し、このフラグ位置に展開する。"
                             "複数回指定可")
    parser.add_argument("--config", metavar="FILE",
                        help="設定ファイル。行書式: rule <spec> / builtin <spec>"
                             " / '#' コメント / 空行。spec は CLI と同一文法。"
                             "適用順は常に --rule / --builtin / --from-lens より先"
                             " (このファイルの文字コードは常に UTF-8)")
    parser.add_argument("--from-encoding", metavar="ENC", default=None,
                        help="入力ファイルの文字コード (例: cp932,"
                             " shift_jis, euc_jp, utf-16)。指定した"
                             " 文字コードで厳密にデコードする"
                             " (自動判定なし・未知の名前は rc2・"
                             " 解釈できない入力は rc1)。出力は常に"
                             " UTF-8 — 完全性と受領書のバイト数は"
                             " UTF-8 の領域で測る。既定は UTF-8 のみ")
    parser.add_argument("--ext", metavar="LIST", default=DEFAULT_EXT_LIST,
                        help="フォルダ入力で処理する拡張子 (カンマ区切り・"
                             "大小同一・既定 .md,.txt,.docx。単一ファイルの"
                             "入力では使用しません)")
    parser.add_argument("--keep-properties", action="store_true",
                        help="docx 入力で文書プロパティ (作成者・最終"
                             "更新者・会社・タイトル) を残す (既定は"
                             "出力から除く。テキスト・画像入力では"
                             "使用しません)")
    parser.add_argument("--keep-comments", action="store_true",
                        help="docx 入力でコメントを残し、残したコメントの"
                             "中も同じ規則でマスキングする (既定はコメントを"
                             "除く。変更履歴はこの旗号とは無関係に承諾後の"
                             "本文になる。テキスト・画像入力では"
                             "使用しません)")
    parser.add_argument("--strict", action="store_true",
                        help="他バイト完全性の検証に失敗したら出力せず終了コード 3")
    parser.add_argument("--receipt", metavar="FILE",
                        help="Machine Receipt (JSON) の出力先")
    parser.add_argument("--lang", choices=("ja", "en"), default="ja",
                        help="Human Receipt の言語 (既定 ja)")
    parser.add_argument(
        "--region", action="append", default=None,
        metavar="x,y,w,h:MODE[:ARG]",
        help="image region masking (PNG/JPEG input; output is always PNG): x,y,w,h then MODE and optional ARG; repeatable; overlapping regions discarded")
    return parser



def _mosaic_rect(px, rect, block):
    rx, ry, rw, rh = rect["x"], rect["y"], rect["w"], rect["h"]
    for by in range(ry, ry + rh, block):
        for bx in range(rx, rx + rw, block):
            ex = min(bx + block, rx + rw)
            ey = min(by + block, ry + rh)
            xs = range(bx, ex)
            ys = range(by, ey)
            count = len(xs) * len(ys)
            totals = None
            for y in ys:
                for x in xs:
                    v = px[x, y]
                    if totals is None:
                        totals = list(v)
                    else:
                        for i in range(len(v)):
                            totals[i] += v[i]
            avg = tuple(t // count for t in totals)
            for y in ys:
                for x in xs:
                    px[x, y] = avg


def _border_rect(px, rect, color, width):
    rx, ry, rw, rh = rect["x"], rect["y"], rect["w"], rect["h"]
    for y in range(ry, ry + rh):
        for x in range(rx, rx + rw):
            on = (x < rx + width or x >= rx + rw - width
                  or y < ry + width or y >= ry + rh - width)
            if on:
                px[x, y] = color


def main_image(args):
    if getattr(args, "matchers", None):
        print("sieve-redact: error: --rule cannot be combined with "
              "--region (image mode)", file=sys.stderr)
        return 2
    if _same_target_file(args.input, args.output):
        print("sieve-redact: error: in-place output is not allowed "
              "(-o must differ from the input)", file=sys.stderr)
        return 2
    if not PIL_AVAILABLE:
        print("sieve-redact: error: Pillow is required for --region "
              "(pip install sieve-redact[image])", file=sys.stderr)
        return 2
    try:
        regions = [parse_region_spec(s) for s in args.region]
    except ValueError as exc:
        print("sieve-redact: error: %s" % exc, file=sys.stderr)
        return 2
    try:
        data = Path(args.input).read_bytes()
    except OSError as exc:
        print("sieve-redact: error: cannot read input: %s" % exc,
              file=sys.stderr)
        return 1
    try:
        width, height = check_png_input(data)
        input_format = "PNG"
    except ValueError as png_exc:
        try:
            width, height = check_jpeg_input(data)
            input_format = "JPEG"
        except ValueError as jpeg_exc:
            detail = jpeg_exc if data[:3] == JPEG_SIGNATURE else png_exc
            print("sieve-redact: error: %s" % detail, file=sys.stderr)
            return 2
    # A-1 (v0.9.1): 画素数の上限。ヘッダから取得した寸法で、画素を
    # 展開する重い処理の前に拒否する。メッセージには数値のみを載せる。
    if width * height > MAX_IMAGE_PIXELS:
        print("sieve-redact: error: image too large: %d pixels "
              "(limit: %d pixels)" % (width * height, MAX_IMAGE_PIXELS),
              file=sys.stderr)
        return 2
    for r in regions:
        if r["x"] + r["w"] > width or r["y"] + r["h"] > height:
            print("sieve-redact: error: region %d,%d,%d,%d exceeds image "
                  "bounds %dx%d" % (r["x"], r["y"], r["w"], r["h"],
                                    width, height), file=sys.stderr)
            return 2
    import io
    try:
        # A-1 (v0.9.1): Pillow の decompression bomb 閾値を超えた画像は
        # 警告・例外とも同じ拒否に変換する (トレースバックを出さない)。
        # 警告は例外に昇格させてから既存の except で受ける。
        with warnings.catch_warnings():
            warnings.simplefilter(
                "error", getattr(Image, "DecompressionBombWarning", UserWarning))
            img = Image.open(io.BytesIO(data))
            img.load()
    except Exception as exc:
        # JPEG payloads are not byte-prevalidated; decode failures must
        # surface as a clean usage error, never a traceback.
        print("sieve-redact: error: cannot decode image: %s" % exc,
              file=sys.stderr)
        return 2
    if getattr(img, "is_animated", False) or getattr(img, "n_frames", 1) > 1:
        print("sieve-redact: error: animated image is not supported",
              file=sys.stderr)
        return 2
    if img.mode not in ("RGB", "RGBA"):
        print("sieve-redact: error: unsupported image color mode: %s "
              "(RGB/RGBA PNG or RGB JPEG only)" % img.mode,
              file=sys.stderr)
        return 2

    accepted = []
    for r in regions:
        if any(_rects_overlap(r, a) for a in accepted):
            continue
        accepted.append(r)

    orig = img.copy()
    out = img.copy()
    orig_px = orig.load()
    out_px = out.load()
    bands = len(img.getbands())
    white = tuple([255] * bands)
    black = tuple([0] * bands)
    rect_rows = []
    ordinal = 0
    font = ImageFont.load_default() if PIL_AVAILABLE else None
    for r in accepted:
        ordinal += 1
        rect_rows.append({
            "x": r["x"], "y": r["y"], "w": r["w"], "h": r["h"],
            "mode": r["mode"],
            "arg_sha256": (hashlib.sha256(r["arg"].encode("utf-8")).hexdigest()
                           if r["arg"] is not None else None),
            "pixel_sha256": hashlib.sha256(_rect_pixels(orig, r)).hexdigest(),
        })
        if r["mode"] == "delete":
            _fill_rect(out_px, r, white)
        elif r["mode"] == "mosaic":
            _mosaic_rect(out_px, r, int(r["arg"]) if r["arg"] else 8)
        elif r["mode"] == "noise":
            for y in range(r["y"], r["y"] + r["h"]):
                for x in range(r["x"], r["x"] + r["w"]):
                    v = orig_px[x, y]
                    d = hashlib.sha256(
                        ("img:%d:%d:%d,%d,%d"
                         % (x, y, v[0], v[1], v[2])).encode("utf-8")
                    ).digest()
                    out_px[x, y] = (d[0], d[1], d[2]) + tuple(v[3:])
        elif r["mode"] == "decor":
            color = tuple(int(r["arg"][i:i + 2], 16) for i in (0, 2, 4))
            if bands == 4:
                color = color + (255,)
            _border_rect(out_px, r, color, 2)
        elif r["mode"] == "label":
            label_bg = (0, 0, 0) + ((255,) if bands == 4 else ())
            _fill_rect(out_px, r, label_bg)
            tile = Image.new(img.mode, (r["w"], r["h"]), label_bg)
            tdraw = ImageDraw.Draw(tile)
            tdraw.text((2, 2), "%s%d" % (LABEL_PREFIX_DEFAULT, ordinal),
                       font=font, fill=white)
            out.paste(tile, (r["x"], r["y"]))
        elif r["mode"] == "replace":
            _fill_rect(out_px, r, white)
            tile = Image.new(img.mode, (r["w"], r["h"]), white)
            tdraw = ImageDraw.Draw(tile)
            tdraw.text((2, 2), r["arg"], font=font, fill=black)
            out.paste(tile, (r["x"], r["y"]))

    # A-2 (v0.9.1): 整合検査を Pillow の C 実装に置き換えた。
    # 差分画像 (ImageChops.difference) の「領域外が全て 0」を判定する
    # のは、従来の純 Python の画素ループと同じ述語 — getbbox は
    # RGBA で既定が alpha のみ判定のため alpha_only=False が必須。
    # 64 メガピクセルで 37 秒 → 0.07 秒 (実測・当環境)。
    integrity_ok = True
    if accepted:
        diff = ImageChops.difference(orig, out)
        wipe = ImageDraw.Draw(diff)
        for r in accepted:
            wipe.rectangle((r["x"], r["y"],
                            r["x"] + r["w"] - 1, r["y"] + r["h"] - 1),
                           fill=0)
        integrity_ok = diff.getbbox(alpha_only=False) is None
    if args.strict and not integrity_ok:
        print("sieve-redact: error: pixel integrity verification failed — "
              "--strict refuses to write the output", file=sys.stderr)
        return 3

    clean = Image.frombytes(img.mode, img.size, out.tobytes())
    out_path = Path(args.output)
    # A-4 (v0.9.1): 一時ファイルに書いてから置き換える。
    try:
        _atomic_save_image(clean, out_path)
    except OSError as exc:
        print("sieve-redact: error: cannot write output: %s" % exc,
              file=sys.stderr)
        return 1
    out_bytes = out_path.stat().st_size
    receipt = {
        "input_bytes": len(data),
        "output_bytes": out_bytes,
        "input_format": input_format,
        "input_mode": img.mode,
        "redactions": [],
        "rects": rect_rows,
        "total_redactions": 0,
        "byte_integrity_verified": None,
        "pixel_integrity_verified": integrity_ok,
        "pattern_appearance_in_output": "none",
    }
    if args.receipt:
        try:
            _atomic_write(
                args.receipt,
                (json.dumps(receipt, ensure_ascii=False, indent=2)
                 + "\n").encode("utf-8"))
        except OSError as exc:
            print("sieve-redact: error: cannot write receipt: %s" % exc,
                  file=sys.stderr)
            return 1
    print("Sieve Redact v%s — レシート" % VERSION)
    print("入力: %s %dx%d (%s) -> 出力: PNG %dx%d"
          % (input_format, width, height, img.mode, width, height))
    print("redact regions: %d (discarded overlaps: %d)"
          % (len(accepted), len(regions) - len(accepted)))
    print("完全性: %s(画素)"
          % ("検証済み" if integrity_ok else "失敗"))
    print("metadata: 除去")
    return 0



def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # ASCII ロケール環境の安全装置
    # stderr も固定する: windows の cp1252 母型では日本語のエラー文が
    # backslashreplace の \uXXXX 並びに化け、読めない (3 OS CI 実測)。
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")
    args = build_argparser().parse_args(argv)
    # --config: 読み込み失敗は rc1・書式不正は rc2。
    # 適用順は config が常に先頭 (CLI 上のフラグ位置に依存しない)。
    config_matchers = []
    config_regions = []
    if args.config:
        try:
            with open(args.config, "r", encoding="utf-8") as fh:
                cfg_text = fh.read()
        except (OSError, UnicodeDecodeError) as exc:
            print(f"sieve-redact: error: --config を読めません: {exc}",
                  file=sys.stderr)
            raise SystemExit(1)
        try:
            all_lines = parse_config_lines(cfg_text, args.config)
            config_matchers = [(k, s) for k, s in all_lines if k != "region"]
            config_regions = [s for k, s in all_lines if k == "region"]
        except UsageError as exc:
            print(f"sieve-redact: error: {exc}", file=sys.stderr)
            raise SystemExit(2)

    # config regions: 画像モードへの経路 (config 常に CLI より先)。
    if config_regions:
        if args.region:
            args.region = config_regions + list(args.region)
        else:
            args.region = config_regions
    elif args.region:
        args.region = list(args.region)

    # フォルダ入力: フォルダ処理の経路へ (v0.13.0)。
    # 入力がフォルダのときだけフォルダの動作になる (ファイルは従来どおり)。
    # --region との併用は main_folder が拒否する (rc2)。
    if os.path.isdir(args.input):
        sys.exit(main_folder(args, config_matchers))

    if args.region:
        if config_matchers:
            print("sieve-redact: error: config rule/builtin lines cannot "
                  "be combined with image mode (--region)", file=sys.stderr)
            return 2
        if args.from_encoding:
            print("sieve-redact: error: --from-encoding cannot be combined "
                  "with --region (image mode is binary)", file=sys.stderr)
            return 2
        sys.exit(main_image(args))

    # Word 文書の入力: docx 処理の経路へ (v0.14.0)。拡張子が .docx
    # (大小同一) のときだけ Word 文書として扱う (他のファイルは
    # 従来どおり)。--region との併用は画像モードの拒否に従う。
    if _docx_is_docx(args.input):
        sys.exit(main_docx(args, config_matchers))

    # --from-encoding: 入力の文字コードの解決 (未知の名前は rc2)。
    # 解決した canonical 名でデコードする (エイリアスも正規化)。
    if args.from_encoding:
        try:
            codec = codecs.lookup(args.from_encoding)
        except LookupError:
            print("sieve-redact: error: --from-encoding の文字コードとして"
                  f"解釈できる名前ではありません: {args.from_encoding!r}",
                  file=sys.stderr)
            raise SystemExit(2)
        enc = codec.name
        enc_label = enc
    else:
        enc = "utf-8"
        enc_label = "UTF-8"

    # ルール構築: config → CLI 左から右 (--from-lens はフラグ位置で展開)。
    rules = _build_rules(config_matchers, args.matchers)

    if _same_target_file(args.input, args.output):
        print("sieve-redact: error: in-place は禁止です"
              " (-o には入力と別のファイルを指定)", file=sys.stderr)
        raise SystemExit(2)

    try:
        with open(args.input, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        print(f"sieve-redact: error: 入力ファイルを読めません: {exc}",
              file=sys.stderr)
        raise SystemExit(1)

    try:
        text = data.decode(enc)  # 厳密デコード (自動判定なし)
    except UnicodeDecodeError as exc:
        print(f"sieve-redact: error: 入力を {enc_label} として"
              f"解釈できません: {exc}",
              file=sys.stderr)
        raise SystemExit(1)

    out_text, redactions = apply_redactions(text, rules)
    out_bytes = out_text.encode("utf-8")
    # 完全性の領域は UTF-8: デコード済み入力を UTF-8 にした列と出力を
    # 比べる。既定の UTF-8 経路では再エンコードが元バイト列と完全一致
    # するため data のまま (0.11.0 からバイト等価)。
    if args.from_encoding:
        canonical = text.encode("utf-8")
    else:
        canonical = data
    integrity_ok = verify_byte_integrity(canonical, out_bytes, redactions)

    if args.strict and not integrity_ok:
        print("sieve-redact: error: 他バイト完全性の検証に失敗 —"
              " --strict により出力を拒否します", file=sys.stderr)
        raise SystemExit(3)

    try:
        _atomic_write(args.output, out_bytes)
    except OSError as exc:
        print(f"sieve-redact: error: 出力ファイルを書けません: {exc}",
              file=sys.stderr)
        raise SystemExit(1)

    appearance = measure_pattern_appearance(out_text, rules)
    machine = build_machine_receipt(len(canonical), out_bytes, redactions,
                                    integrity_ok, appearance)
    if args.receipt:
        try:
            _atomic_write(
                args.receipt,
                (json.dumps(machine, ensure_ascii=False, indent=2)
                 + "\n").encode("utf-8"))
        except OSError as exc:
            print(f"sieve-redact: error: レシートを書けません: {exc}",
                  file=sys.stderr)
            raise SystemExit(1)

    print(human_receipt(args.lang, len(canonical), out_bytes, redactions,
                        integrity_ok, appearance))


if __name__ == "__main__":
    # main() が終了符号を返す経路 (併用拒否の 2 経路) も出口で反映する
    raise SystemExit(main())
