# Sieve Redact v0.14.0

A command-line tool that removes sensitive information from documents —
**deterministically**, while preserving **byte-for-byte integrity** of
everything else.

[![CI](https://github.com/neguseatama/sieve-redact/actions/workflows/test.yml/badge.svg)](https://github.com/neguseatama/sieve-redact/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python Version](https://img.shields.io/badge/python-3.9%20%7C%203.10%20%7C%203.11%20%7C%203.12-blue)](https://www.python.org/)

**English** | [日本語](README.ja.md)

## 💡 Concept

Personal information in resumes, reports and logs is converted into a second
file that is safe to publish and share.

- **Deterministic** — Same input plus same rules always produces the same
  output. Character selection in `noise` is derived from SHA-256; it depends
  on nothing else — not on the environment, the clock, or any RNG.
- **Byte-for-byte integrity** — Bytes outside a match are left untouched,
  down to the last byte. CRLF line endings survive. Integrity is verified
  mechanically before output; `--strict` refuses to write on failure
  (exit code 3).
- **No guessing** — The user specifies what is sensitive. The engine never
  guesses.
- **Receipts** — The receipt records the facts of processing (positions,
  lengths, modes, hashes) but never the sensitive body itself. Even
  "no pattern remains" is reported as a measurement
  (`pattern_appearance_in_output`), not a promise.

> The name refers to a sieve: drop only what is specified, and leave
> everything else unharmed, byte for byte.

Companion tool to [Sieve Lens](https://github.com/neguseatama/sieve-lens)
(observation of invisible content) — Lens observes, Redact masks.

---

## 🧩 The Sieve Series

Sieve is a family of deterministic, zero-dependency engines that share
the same design principles (deterministic output, no telemetry, fully
local) — each engine observes or masks one specific risk, and they
compose:

| Package | Role | Connects to |
|---------|------|-------------|
| [sieve-core-engine](https://github.com/neguseatama/sieve-core) | Base logic / plugin host for the ecosystem | — |
| [sieve-lens](https://github.com/neguseatama/sieve-lens) | Observes invisible content & hidden prompts in documents | → redact via `--from-lens` |
| [sieve-scope](https://github.com/neguseatama/sieve-scope) | Detects structurally similar code pairs | — |
| [sieve-referee](https://github.com/neguseatama/sieve-referee) | Detects paraphrased / reused text pairs | — |
| [sieve-redact](https://github.com/neguseatama/sieve-redact) | Masks sensitive regions (text & PNG/JPEG) with receipts | ← lens, → tray |
| [sieve-tray](https://github.com/neguseatama/sieve-tray) | Desktop front-end that routes files to the right engine | ← all engines |

Observation → masking in one pass: Lens finds what a human can't see,
Redact removes it with a receipt that proves nothing else changed.

## 🔥 Features

### Folder-wide masking

A notes folder is anonymized in one run: point the input at a folder and
every file whose extension matches `--ext` (default `.md,.txt,.docx`) is
masked with the same rules, in a deterministic relative-path order. The
symbol counter and the `same-value` table span the whole folder — the
same person
name, the same phone number gets the same symbol in every file, which is
what a consistent anonymization of a shared folder needs. Hidden folders
(folder names starting with `.`) and symlinks are left unprocessed, and
the folder receipt reports each file by order number and path hash — no
paths and no body text ever leave the machine in it.

    python sieve_redact.py notes/ -o clean/ \
      --rule "鈴木一郎:same-value" \
      --builtin phone-jp:same-value \
      --receipt receipt.json

The output folder must not exist yet and must not overlap the input
folder. Nothing is written unless every file decodes and verifies: one
undecodable file (exit 1) or a `--strict` integrity failure (exit 3)
leaves the output folder uncreated.

Example folder receipt (stdout):

    Sieve Redact v0.13.0 — レシート (フォルダ)
    totals: files=4 redactions=7 skipped_files=1 skipped_hidden_dirs=1 name_matches=1
      #1 path_sha256=18b7cb099a9e... in=55B out=52B redactions=2 integrity=verified appearance=none
      #2 path_sha256=ffa0da5d885f... in=58B out=54B redactions=3 integrity=verified appearance=none
      #3 path_sha256=35246d616d91... in=41B out=39B redactions=2 integrity=verified appearance=none
      #4 path_sha256=41e2729b3e16... in=13B out=13B redactions=0 integrity=verified appearance=none
    symbols: [REDACTED]1 x3 (files 3), [REDACTED]2 x2 (files 2), [REDACTED]3 x2 (files 2)
    他バイト完全性: 検証済み 4/4
    出力内パターン残留: none

`name_matches` counts the relative paths that still carry a rule match
(the names are never changed, so the count is the observation that they
remain); matched paths themselves are not written anywhere.

### Word document masking (.docx)

Input files with the `.docx` extension take the Word path (single file
or, through `--ext`, inside a folder). Text is matched across run
boundaries — each paragraph's characters are concatenated for matching, so
a name split over several runs is found — and the replacement takes the
formatting of the first run of the match. The masked places are the body
(tables, headings and text boxes included), footnotes, endnotes, headers
and footers, and — with `--keep-comments` — the comments. By default the
document properties (creator, last modified by, company, title) leave the
output (`--keep-properties` keeps them) and comments leave with their
anchors. Tracked changes are accepted: insertions stay, deletions
disappear, and the output carries the post-acceptance body. Images and
embedded objects are not read. The receipt's `docx` item reports the
`processed_parts` counts per part type, `removed_comments`,
`removed_revisions`, `emptied_properties`, `unprocessed_parts` and the
fixed `integrity_definition` sentence — the integrity check re-reads the
output zip (parts that were not rewritten stay byte-identical; rewritten
parts re-parse with their non-masked text equal to the input). The output
zip keeps the input's part order and compression with a fixed timestamp,
so two runs on the same input are byte-identical. Encrypted, broken and
oversized packages are refused with exit code 2 before any part is
decompressed.

### Eight redaction modes

| MODE | Operation | Content |
|------|-----------|---------|
| `delete` | remove the region | empty string |
| `mosaic` | fill per character | `█` repeated for the original character count |
| `label` | numbered labels | prefix (default `[REDACTED]`) + sequence number |
| `noise` | same-class replacement | picked deterministically within the same character class (hiragana / katakana / kanji / upper / lower / digit) |
| `decor` | wrap | `ARG + original + ARG` |
| `replace` | bulk replace | ARG |
| `alias` | numbered labels for a value's written forms | prefix (default `[REDACTED]`) + sequence number — the value matches through the same 1:1 normalization view as the built-ins, so its other spellings (full-width/half-width, dash variants) are observed as the same value; `--rule` only (numbering shares the label counter, position-ascending from 1) |
| `same-value` | one symbol per value | prefix (default `[REDACTED]`) + ordinal — every occurrence of the same value carries the same symbol; the ordinals share one counter with `label` / `alias` and a repeat consumes no number; duplicates are judged by (kind, normalized value), so for `card` the same number spelled with different separators is the same value; works with `--rule` and `--builtin` |

### Built-in matchers (`--builtin`)

| NAME | Target |
|------|--------|
| `postal-jp` | Japanese postal codes `NNN-NNNN` |
| `phone-jp` | Japanese phone numbers (`090-…` / `03-…` / `050-…` / `0120-…` / 4-digit area codes `01XX-09XX`) and short numbers (`104` / `106` / `110` / `117` / `118` / `119` / `171`) — long-vowel separators (`090ー1234ー5678`) count as hyphens |
| `email` | Email addresses (ASCII) |
| `chars` | All occurrences of given codepoints (`U+200B,U+00AD` form) |
| `mynumber` | Japanese My Number — a maximal digit run of exactly 12 digits whose check digit validates (residue 11, the same formula as sieve-crowd) |
| `corporate-jp` | Japanese corporate number (13-digit) — a maximal digit run of exactly 13 digits whose leading check digit validates (the Corporate Number Ordinance art. 6 formula; the published example 7000012050002 carries check digit 7) |
| `card` | Card numbers — a maximal digit run of 13..19 digits that passes the standard Luhn checksum, and the separated spellings: groups of 4 digits joined by one identical separator (space, the dash variants, U+3000, U+30FC), 13..19 digits total, plus the 4-6-5 and 4-6-4 groupings; the replacement covers the separators |

`postal-jp` / `phone-jp` / `email` match through a 1:1 normalization
view: full-width ASCII forms (`１２３`, `ＡＢＣ`, `－`, `＠`) and dash
variants (U+2010–2015, U+2212) are folded to their ASCII counterparts
before matching, while masking still applies to the original bytes
(receipts record `normalized: true` on such spans); other compatibility
forms (e.g. U+3000 spaces) stay exact. `phone-jp` and
`postal-jp` additionally fold the long-vowel marks U+30FC (`ー`) and
U+FF70 (`ｰ`) to `-` when they sit between digits — so `090ー1234ー5678`
and `100ー0001` are observed like their hyphenated spellings — while
katakana long vowels (`コーヒー`) and `email` matching stay exact.
Beyond the fixed short numbers and the hyphenated shapes, `phone-jp`
does not observe hyphen-less spellings or unusual digit groupings —
match such spellings explicitly with `--rule`.
The v0.11.0 number matchers (`mynumber` / `corporate-jp` / `card`) and
the `alias` MODE use the same 1:1 view, so full-width spellings of the
numbers are observed with `normalized: true`; the runs themselves are
exact-length ("ちょうど") — a 12-digit run never matches inside a
13-digit run. For the separated card spellings the chain is judged
form-by-form with the Luhn gate, and every group start is tried, so a
valid number is not missed inside a longer same-separator run; card
spellings whose groups do not share one separator (e.g.
`4111 1111-1111-1111`), two-character separators, glued digits and the
8+8 / 7+9 groupings do not reach the `card` matcher, and kanji glyph
variants (同形異字, e.g. 髙/高) are not folded anywhere — alias matching
is 1:1-table exact on kanji.
`chars` and plain literal rules stay exact.

### Image masking (`--region`)

PNG images (8-bit RGB/RGBA, non-interlaced, non-animated) and RGB JPEG
images are masked by explicit regions: `--region x,y,w,h:MODE[:ARG]`
(repeatable; overlapping regions are discarded in declaration order;
zero-area or out-of-bounds regions are usage errors; `--rule` cannot be
combined with `--region`). The output is always PNG — JPEG input is
never re-compressed as JPEG, so masking adds no further loss (the
decoded pixels are preserved into the PNG).

| MODE | Effect |
|------|--------|
| `delete` | opaque white fill |
| `mosaic` | block average over all channels (blocks align to the region origin; ARG = block size, default 8) |
| `noise` | per-pixel deterministic replacement — SHA-256(`img:x:y:R,G,B`) drives the new RGB; alpha is kept, so semi-transparent pixels keep their visibility (content changes, visibility does not) |
| `label` | black band with `[REDACTED]n` (Pillow's default font) |
| `decor` | 2px border in the ARG color (RRGGBB hex) |
| `replace` | ARG text drawn on a white fill (Pillow's default font) |

Image receipts set `byte_integrity_verified` to `null` (not applicable —
the output is always PNG, so file bytes change structurally even for PNG
input), record the detected format as `input_format` (`PNG` or `JPEG`),
and report pixel integrity outside every region as
`pixel_integrity_verified`; `--strict` exits 3 when it fails. File
metadata (EXIF etc.) is always dropped on save — a privacy-friendly
default by design. Output bytes are deterministic across platforms and
pinned in CI (with Pillow 12.3.0; future Pillow updates may change
encoded bytes, never pixels). Grayscale/CMYK images and other formats
(GIF/WebP etc.) are out of scope.

### Word-unit and case-insensitive matching (`+` / `~` prefixes)

`太郎:label` also matches the `太郎` inside `田中太郎`; `太郎:+label`
matches only at word boundaries (adjacent characters of the same class, or
both alphanumeric, cause rejection).

`Taro:~label` ignores ASCII case when matching (`TARO` / `taro` also
match; non-ASCII stays exact). The prefixes compose in any order —
`秘密:+~label` is word-unit plus case-insensitive. `chars` with `~`
matches both case variants of the listed ASCII letters.

### Config files and Lens integration

- `--config rules.cfg`: load rules from a file (`rule <spec>` / `builtin <spec>`
  line format).
- `--from-lens catalog.json`: generate masking rules from an observation
  catalog (JSON) produced by [Sieve Lens](https://github.com/neguseatama/sieve-lens).
  Invisible characters become deletions; look-alike letters
  (Cyrillic/Greek → Latin) become replacements based on the `twin` field.
  A zero-dependency schema gate validates the catalog strictly and
  rejects (rc2, with JSON Pointer error paths): duplicate JSON keys,
  `NaN`/`Infinity`, unknown keys, wrong types (including `true` as an
  integer) and files over 1 MiB. Nothing is guessed or coerced, and
  catalog keys outside contract v1 are refused, not ignored — future
  Lens versions extend the contract explicitly.

---

## 💻 Quick start

    git clone https://github.com/neguseatama/sieve-redact.git
    cd sieve-redact

    # Mosaic a name, label phone numbers
    python sieve_redact.py in.txt -o out.txt \
      --rule "田中太郎:mosaic" \
      --builtin phone-jp:label \
      --receipt receipt.json

    # A CP932 (Windows-31J) input file; the output stays UTF-8
    python sieve_redact.py in_sjis.txt -o out.txt \
      --from-encoding cp932 \
      --builtin card:label

Example receipt (stdout) — `in.txt` contains `x秘密y`, run with
`--rule "秘密:delete"`:

    Sieve Redact v0.12.1 — レシート
    入力: 8 バイト -> 出力: 2 バイト
    redact 件数: 1
      #1 rule=1 matcher=literal mode=delete pos=1..7 len=6B -> 0B sha256=062a2931da68...
    他バイト完全性: 検証済み
    出力内パターン残留: none

The sensitive body never appears in the receipt — hashes only. In
image mode (`--region`) `byte_integrity_verified` is `null` (not
applicable) and pixel integrity is measured by
`pixel_integrity_verified` instead.

### Integration with Sieve Lens

    # (1) Lens produces an observation catalog
    python -m sieve_lens_ext.redact_bridge input.txt catalog.json
    # (2) Redact masks everything
    python sieve_redact.py input.txt -o clean.txt --from-lens catalog.json

---

## 🔬 Determinism guarantees

Character selection in `noise` is fully determined by:

    char = POOL[ SHA-256("<pattern>:<byte_offset>:<original char>").digest()[0] % len(POOL) ]

No seed. No environment dependence. Same input, same output, always.
The bundled tests verify exact agreement with this formula by recomputation.

The normalization view (built-in matchers) and the ASCII case folding
(`~` rules) are per-character 1:1 mappings — they never shift positions,
so masking still applies to the original bytes.

With `--from-encoding` the byte integrity and the receipt's byte counts
live in the UTF-8 domain: the decoded input as UTF-8 vs the output (the
two sides must share one domain for the check to mean anything). For
the default UTF-8 path the decoded text re-encodes to the original
bytes, so the receipt is byte-identical to previous versions.

Overlapping matches are resolved deterministically as well: rules are tried
in declaration order, each rule scans leftmost-first, later matches that
overlap a confirmed region are discarded, and confirmed regions are applied
in ascending order of position.

---

## 🔬 Tests

    python -m unittest discover -s tests -v

449 tests (Word document masking, folder-wide masking, eight modes,
built-in matchers including
the separated card spellings, word-unit matching, case-insensitive
matching, the normalization view, input encodings, image masking with
JPEG input, config files, Lens integration with the schema gate, the
Schema Contract v1 conformance corpus replica (JSON layer), CLI
boundaries, the sdist contents with a fresh-venv test run, the
public-text watch). No additional dependencies.

`tests/corpus/schema_contract_v1.json` is a sha256-pinned replica of
the Sieve Schema Contract v1 conformance corpus (44 accept/reject
cases) maintained in the sieve-lens repository, which also hosts the
contract text (`docs/SCHEMA_CONTRACT_v1.md`) and the canonical engine
(`sieve_lens_ext/schema.py`). The replica exercises Redact's JSON
layer — strict catalog loading: duplicate keys, `NaN`/`Infinity` and
a UTF-8 BOM are refused — and the pin turns any silent drift from the
canonical copy into a test failure (the sieve-tray vendor-sync
precedent).

---

## ⚠️ Known limitations

1. **No regex** — patterns are literal strings, optionally with ASCII
   case-insensitive folding (`~`); no wildcards, classes or quantifiers
2. **No automatic sensitive-data detection** — the user specifies what is
   sensitive (by design)
3. **Text, Word and images** — PDF, `.xlsx`/`.pptx` and the legacy
   `.doc` are not supported; image masking accepts PNG (8-bit RGB/RGBA)
   and RGB JPEG input and always writes PNG output

---

## 📄 License

MIT. See [LICENSE](LICENSE).

Copyright (c) 2026 Kai IWASAKI

---

## 👤 Author

* **Kai IWASAKI**
