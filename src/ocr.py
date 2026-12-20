"""Local OCR for PDF pages that have no text layer (scanned or image-only pages).

Pages are rendered with pypdfium2 (already installed with pdfplumber) and read by the
Tesseract OCR engine, which runs as a local program. Nothing is sent over the network.
"""
from __future__ import annotations

import io
import math
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

_DPI = 300
# Cap on rendered page size so a PDF with a giant page box cannot exhaust memory.
# 40 MP is a little over an A3 page at 300 DPI.
_MAX_PIXELS = 40_000_000
_TIMEOUT_SECONDS = 180
# psm 6 reads the page as one block of text, which keeps statement rows on one line
# (date, description and amount together) instead of splitting columns apart.
_PSM = "6"
_NOISE_CONF = 60.0
_LANG_RE = re.compile(r"^[A-Za-z_]+(?:\+[A-Za-z_]+)*$")

INSTALL_HINT = (
    "Install Tesseract OCR to read scanned pages:\n"
    "  Windows: winget install --id UB-Mannheim.TesseractOCR\n"
    "  macOS:   brew install tesseract\n"
    "If it is installed somewhere unusual, set TESSERACT_CMD to the full path of the tesseract executable."
)

_WINDOWS_DEFAULTS = (
    Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Tesseract-OCR" / "tesseract.exe",
    Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Tesseract-OCR" / "tesseract.exe",
    Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Tesseract-OCR" / "tesseract.exe",
)


class OcrError(RuntimeError):
    """Raised when Tesseract is present but fails to OCR a page."""


@dataclass
class OcrPage:
    text: str
    # Mean Tesseract word confidence (0-100), or None if no words were found.
    confidence: float | None
    # Words Tesseract was less than 60% sure of.
    low_confidence_words: int


def find_tesseract() -> str | None:
    """Locate the tesseract executable: TESSERACT_CMD, then PATH, then the usual Windows install dirs."""
    env = os.environ.get("TESSERACT_CMD")
    if env:
        return env if Path(env).is_file() else None
    found = shutil.which("tesseract")
    if found:
        return found
    if sys.platform == "win32":
        for p in _WINDOWS_DEFAULTS:
            if p.is_file():
                return str(p)
    return None


def validate_lang(lang: str) -> str:
    if not _LANG_RE.match(lang):
        raise ValueError(f"Invalid OCR language {lang!r}. Use Tesseract codes such as 'eng' or 'eng+chi_sim'.")
    return lang


# A short run of letters Tesseract often confuses with digits, sitting between two digits:
# "4111 1l11" -> "4111 1111", "S12O4567D" -> "S1204567D". Card numbers and NRICs carry
# checksums, so one misread character would otherwise stop them being recognised.
_LOOKALIKE_RUN = re.compile(r"(?<=\d)[OoIl|]{1,3}(?=\d)")
_LOOKALIKE_MAP = str.maketrans({"O": "0", "o": "0", "I": "1", "l": "1", "|": "1"})


def normalize_digits(text: str) -> str:
    """Repair letters misread inside numbers. Only touches letters with a digit on both sides."""
    return _LOOKALIKE_RUN.sub(lambda m: m.group(0).translate(_LOOKALIKE_MAP), text)


def parse_tsv(tsv: str) -> OcrPage:
    """Turn Tesseract TSV output into text lines, keeping wide gaps between words as column breaks."""
    lines: dict[tuple[int, int, int], list[tuple[int, int, str]]] = {}
    confs: list[float] = []
    rows = tsv.splitlines()
    for row in rows[1:]:  # first row is the header
        cols = row.split("\t")
        if len(cols) < 12 or cols[0] != "5":  # level 5 = word
            continue
        word = cols[11].strip()
        if not word:
            continue
        try:
            block, par, line = int(cols[2]), int(cols[3]), int(cols[4])
            left, width = int(cols[6]), int(cols[8])
            conf = float(cols[10])
        except ValueError:
            continue
        # Specks and scan edges come out as low-confidence "|", "-" or "." words. Left in, they
        # break the date / description / amount pattern used to find transaction rows.
        if 0 <= conf < _NOISE_CONF and not any(ch.isalnum() for ch in word):
            continue
        lines.setdefault((block, par, line), []).append((left, width, word))
        if conf >= 0:
            confs.append(conf)

    out_lines: list[str] = []
    for key in sorted(lines):
        words = sorted(lines[key])
        parts: list[str] = []
        prev_end = None
        for left, width, word in words:
            if prev_end is not None:
                char_w = max(width / max(len(word), 1), 1.0)
                # A gap of several characters means a new column: use two spaces so the
                # column break survives (the CSV writer splits merchant names on "  ").
                parts.append("  " if left - prev_end > 3 * char_w else " ")
            parts.append(word)
            prev_end = left + width
        out_lines.append("".join(parts))

    text = normalize_digits("\n".join(out_lines))
    confidence = round(sum(confs) / len(confs), 1) if confs else None
    return OcrPage(text=text, confidence=confidence, low_confidence_words=sum(1 for c in confs if c < 60))


def render_page_png(pdf_path: Path, page_number: int) -> bytes:
    """Render one page (1-based) to a grayscale PNG at ~300 DPI, capped at _MAX_PIXELS."""
    import pypdfium2 as pdfium

    pdf = pdfium.PdfDocument(str(pdf_path))
    try:
        page = pdf[page_number - 1]
        try:
            width_pt, height_pt = page.get_size()
            scale = _DPI / 72
            if width_pt * height_pt * scale * scale > _MAX_PIXELS:
                scale = math.sqrt(_MAX_PIXELS / (width_pt * height_pt))
            bitmap = page.render(scale=scale)
            image = bitmap.to_pil().convert("L")
        finally:
            page.close()
    finally:
        pdf.close()
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    return buf.getvalue()


def run_tesseract(tesseract: str, png: bytes, lang: str) -> str:
    """OCR a PNG with Tesseract and return its TSV output. The image goes over stdin, not a temp file."""
    cmd = [tesseract, "stdin", "stdout", "-l", lang, "--psm", _PSM,
           "-c", "preserve_interword_spaces=1", "tsv"]
    try:
        proc = subprocess.run(cmd, input=png, capture_output=True, timeout=_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        raise OcrError(f"Tesseract took longer than {_TIMEOUT_SECONDS}s on one page and was stopped.")
    except OSError as exc:
        raise OcrError(f"Could not run Tesseract at {tesseract}: {exc}")
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-3:]
        raise OcrError("Tesseract failed: " + " | ".join(detail))
    return proc.stdout.decode("utf-8", "replace")


def ocr_page(pdf_path: Path, page_number: int, tesseract: str, lang: str) -> OcrPage:
    return parse_tsv(run_tesseract(tesseract, render_page_png(pdf_path, page_number), lang))
