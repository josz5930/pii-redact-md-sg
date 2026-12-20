"""Golden-file-style test. Requires Presidio + spaCy model installed.

Run:  pytest -q
"""
from __future__ import annotations

import pytest

from src.verify import audit, assert_clean, VerificationFailed, _luhn
from src.extract import extract_csv, extract_markdown, extract_file


SYNTHETIC = """\
Cardholder: John Tan
Card number: 4532 0151 1283 0366
Email: john.tan@example.com
Mobile: +65 9123 4567
Home mobile: 91234567
NRIC: S1234567D
IP: 192.168.1.1
ETH wallet: 0x742d35Cc6634C0532925a3b844Bc454e4438f44e
Address: 123 Orchard Road Singapore 238888

Transactions:
12 Mar  NTUC FAIRPRICE     42.50
13 Mar  SHELL ESSO         65.00
"""


@pytest.fixture(scope="module")
def redactor():
    from src.redactor import Redactor
    return Redactor()


def test_luhn_card_detected_by_verifier():
    assert _luhn("4532015112830366") is True
    assert _luhn("1234567890123456") is False


def test_end_to_end_no_pii_leaks(redactor):
    result = redactor.redact(SYNTHETIC)

    # None of the sensitive literals should remain.
    sensitive = [
        "4532 0151 1283 0366",
        "4532015112830366",
        "john.tan@example.com",
        "9123 4567",
        "91234567",
        "S1234567D",
        "192.168.1.1",
        "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
        "238888",
    ]
    for s in sensitive:
        assert s not in result.text, f"Leaked: {s!r}"

    # Merchants and amounts must be preserved.
    assert "NTUC FAIRPRICE" in result.text
    assert "SHELL" in result.text
    assert "42.50" in result.text
    assert "65.00" in result.text

    # Independent verifier agrees.
    assert audit(result.text) == []


def test_verifier_catches_unredacted_card():
    dirty = "Leaked card: 4532015112830366"
    with pytest.raises(VerificationFailed):
        assert_clean(dirty)


def test_verifier_ignores_random_digits_without_luhn():
    # Non-Luhn 16-digit run should not trip the credit-card check.
    assert_clean("Reference ID: 1234567890123456")  # no raise; no other patterns match


# ---------------------------------------------------------------------------
# CSV and Markdown extraction tests (no Presidio required)
# ---------------------------------------------------------------------------

def test_extract_csv_basic(tmp_path):
    csv_file = tmp_path / "data.csv"
    csv_file.write_text("name,email,amount\nJohn Tan,john@example.com,42.50\n", encoding="utf-8")
    extracted = extract_csv(csv_file)
    assert extracted.raw_rows == [["name", "email", "amount"], ["John Tan", "john@example.com", "42.50"]]
    assert len(extracted.pages) == 1
    assert "john@example.com" in extracted.pages[0].tables_md[0]


def test_extract_csv_empty_raises(tmp_path):
    csv_file = tmp_path / "empty.csv"
    csv_file.write_text("", encoding="utf-8")
    with pytest.raises(RuntimeError, match="No data"):
        extract_csv(csv_file)


def test_extract_markdown_basic(tmp_path):
    md_file = tmp_path / "report.md"
    content = "# Report\n\nJohn Tan, john@example.com\n"
    md_file.write_text(content, encoding="utf-8")
    extracted = extract_markdown(md_file)
    assert extracted.pages[0].text == content
    assert extracted.raw_rows is None
    assert extracted.pages[0].tables_md == []


def test_extract_markdown_empty_raises(tmp_path):
    md_file = tmp_path / "empty.md"
    md_file.write_text("   \n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="No content"):
        extract_markdown(md_file)


def test_extract_file_unsupported(tmp_path):
    fake = tmp_path / "data.xlsx"
    fake.write_text("fake")
    with pytest.raises(ValueError, match="Unsupported"):
        extract_file(fake)


# ---------------------------------------------------------------------------
# End-to-end CSV redaction (requires Presidio)
# ---------------------------------------------------------------------------

def test_csv_redaction_end_to_end(redactor, tmp_path):
    from redact import _redact_csv_cells

    csv_file = tmp_path / "data.csv"
    csv_file.write_text(
        "name,email,amount\nJohn Tan,john.tan@example.com,42.50\n",
        encoding="utf-8",
    )
    out_csv = tmp_path / "data.redacted.csv"

    extracted = extract_csv(csv_file)
    counts, findings, redacted_rows = _redact_csv_cells(extracted.raw_rows, redactor, out_csv)

    assert "john.tan@example.com" not in redacted_rows[1][1]
    assert redacted_rows[1][2] == "42.50"  # amount must be preserved
    combined = "\n".join("\t".join(row) for row in redacted_rows)
    assert audit(combined) == []
    assert out_csv.exists()


def test_markdown_redaction_end_to_end(redactor, tmp_path):
    from redact import _redact_markdown_text

    text = "Contact: john.tan@example.com, mobile 91234567\n\nAmount: 42.50"
    md_text, counts, findings = _redact_markdown_text(text, redactor)

    assert "john.tan@example.com" not in md_text
    assert "42.50" in md_text
    assert audit(md_text) == []


# ---------------------------------------------------------------------------
# Image-only / partly scanned PDF handling (no Presidio required)
# ---------------------------------------------------------------------------

def _write_pdf(path, page_texts):
    """Write a minimal PDF. A page whose text is None has no content stream, which is what
    an image-only page looks like to pdfplumber: no characters to extract."""
    objs = ["<< /Type /Catalog /Pages 2 0 R >>", None,
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    kids = []
    for text in page_texts:
        page_num = len(objs) + 1
        kids.append(f"{page_num} 0 R")
        if text is None:
            objs.append("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>")
        else:
            objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                        f"/Resources << /Font << /F1 3 0 R >> >> /Contents {page_num + 1} 0 R >>")
            stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET"
            objs.append(f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream")
    objs[1] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(kids)} >>"

    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objs, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n{body}\nendobj\n".encode("latin-1")
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    path.write_bytes(bytes(out))


@pytest.fixture
def no_tesseract(monkeypatch):
    """Make the run behave as if Tesseract is not installed, whatever this machine has."""
    import src.ocr
    monkeypatch.setattr(src.ocr, "find_tesseract", lambda: None)


@pytest.fixture
def fake_tesseract(monkeypatch):
    """Pretend Tesseract is installed and return canned OCR text instead of running it.

    Set fake_tesseract["text"] (and optionally ["confidence"]) before extracting.
    """
    import src.ocr
    canned = {"text": "", "confidence": 91.5, "calls": []}

    def fake_ocr_page(pdf_path, page_number, tesseract, lang):
        canned["calls"].append((page_number, lang))
        return src.ocr.OcrPage(text=canned["text"], confidence=canned["confidence"], low_confidence_words=0)

    monkeypatch.setattr(src.ocr, "find_tesseract", lambda: "tesseract")
    monkeypatch.setattr(src.ocr, "ocr_page", fake_ocr_page)
    return canned


def test_extract_pdf_all_pages_empty_raises(tmp_path, no_tesseract):
    from src.extract import NoExtractableText
    pdf = tmp_path / "scan.pdf"
    _write_pdf(pdf, [None, None])
    with pytest.raises(NoExtractableText, match="Tesseract OCR is not installed"):
        extract_file(pdf)


def test_extract_pdf_reports_empty_pages(tmp_path, no_tesseract):
    pdf = tmp_path / "mixed.pdf"
    _write_pdf(pdf, ["Statement page one", None, "Statement page three"])
    extracted = extract_file(pdf)
    assert len(extracted.pages) == 3
    assert extracted.empty_pages == [2]
    assert extracted.ocr_pages == []
    assert "not installed" in extracted.ocr_skipped_reason
    assert "Statement page one" in extracted.pages[0].text


def test_cli_image_only_pdf_returns_error_without_traceback(tmp_path, capsys, no_tesseract):
    import redact
    pdf = tmp_path / "scan.pdf"
    _write_pdf(pdf, [None])
    assert redact.main([str(pdf), "-o", str(tmp_path / "out")]) == 1
    err = capsys.readouterr().err
    assert err.startswith("error: No text or tables extracted")
    assert "winget install --id UB-Mannheim.TesseractOCR" in err
    assert "Traceback" not in err


def test_cli_batch_continues_past_image_only_pdf(tmp_path, monkeypatch, capsys, no_tesseract):
    import redact
    _write_pdf(tmp_path / "a_scan.pdf", [None])
    _write_pdf(tmp_path / "b_scan.pdf", [None])
    monkeypatch.chdir(tmp_path)
    assert redact.main(["--all", "-o", "out"]) == 1
    captured = capsys.readouterr()
    assert "Batch complete: 0 succeeded, 2 failed" in captured.out
    assert "a_scan.pdf" in captured.err and "b_scan.pdf" in captured.err


# ---------------------------------------------------------------- OCR

def test_normalize_digits_repairs_letters_inside_numbers():
    from src.ocr import normalize_digits
    assert normalize_digits("4111 1111 1111 1l11") == "4111 1111 1111 1111"
    assert normalize_digits("S12O4567D") == "S1204567D"
    assert normalize_digits("acct 12|45 and 9OO1") == "acct 12145 and 9001"


def test_normalize_digits_leaves_words_and_nric_suffix_alone():
    from src.ocr import normalize_digits
    # The NRIC check letter has no digit after it, so it must not become a digit.
    for text in ("S1234567I", "Oct 2024", "Il Lido", "lOl", "10 Oct", "GRAB l0"):
        assert normalize_digits(text) == text


def test_parse_tsv_builds_lines_and_confidence():
    from src.ocr import parse_tsv
    header = "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext"
    rows = [
        # level 5 words: block, par, line, left, width, conf, text
        (1, 1, 1, 10, 40, 95, "12"), (1, 1, 1, 55, 40, 96, "Mar"),
        (1, 1, 1, 400, 120, 90, "NTUC"),      # big gap -> column break
        (1, 1, 2, 10, 60, 40, "Card"), (1, 1, 2, 75, 200, 85, "4111-1l11-1111-1111"),
        (1, 1, 2, 300, 5, 25, "|"),           # low-confidence speck: dropped
    ]
    lines = [header, "1\t1\t0\t0\t0\t0\t0\t0\t2480\t3508\t-1\t"]
    for b, pa, ln, left, w, conf, text in rows:
        lines.append(f"5\t1\t{b}\t{pa}\t{ln}\t1\t{left}\t100\t{w}\t30\t{conf}\t{text}")
    page = parse_tsv("\n".join(lines))
    assert page.text == "12 Mar  NTUC\nCard 4111-1111-1111-1111"
    assert page.confidence == round((95 + 96 + 90 + 40 + 85) / 5, 1)
    assert page.low_confidence_words == 1


def test_strict_second_pass_redacts_card_that_fails_luhn():
    from src.redactor import _regex_second_pass
    misread = "Card 4532 0151 1283 0367"  # one digit off: fails Luhn
    assert "4532" in _regex_second_pass(misread)[0]
    out, counts = _regex_second_pass(misread, strict=True)
    assert "4532" not in out and counts["CREDIT_CARD"] == 1


def test_strict_second_pass_keeps_dates_and_amounts():
    from src.redactor import _regex_second_pass
    row = "12 03 2024 15 03 2024 NTUC FAIRPRICE 1,042.50"
    assert _regex_second_pass(row, strict=True)[0] == row


def test_extract_pdf_ocrs_image_pages(tmp_path, fake_tesseract):
    fake_tesseract["text"] = "12 Mar  NTUC FAIRPRICE     42.50"
    pdf = tmp_path / "mixed.pdf"
    _write_pdf(pdf, ["Statement page one", None])
    extracted = extract_file(pdf, ocr_lang="eng+chi_sim")
    assert fake_tesseract["calls"] == [(2, "eng+chi_sim")]  # only the page with no text layer
    assert extracted.ocr_pages == [2]
    assert extracted.empty_pages == []
    assert extracted.ocr_confidence == {2: 91.5}
    assert extracted.pages[1].ocr and not extracted.pages[0].ocr
    assert [t.description for t in extracted.transactions] == ["NTUC FAIRPRICE"]


def test_extract_pdf_all_image_pages_ocr_finds_nothing(tmp_path, fake_tesseract):
    from src.extract import NoExtractableText
    pdf = tmp_path / "blank.pdf"
    _write_pdf(pdf, [None])
    with pytest.raises(NoExtractableText, match="OCR ran but found no readable text"):
        extract_file(pdf)


def test_extract_pdf_no_ocr_flag_skips_ocr(tmp_path, fake_tesseract):
    from src.extract import NoExtractableText
    pdf = tmp_path / "scan.pdf"
    _write_pdf(pdf, [None])
    fake_tesseract["text"] = "should not be used"
    with pytest.raises(NoExtractableText, match="--no-ocr"):
        extract_file(pdf, ocr=False)
    assert fake_tesseract["calls"] == []


def test_extract_pdf_rejects_bad_ocr_language(tmp_path, fake_tesseract):
    pdf = tmp_path / "scan.pdf"
    _write_pdf(pdf, [None])
    with pytest.raises(ValueError, match="Invalid OCR language"):
        extract_file(pdf, ocr_lang="eng; rm -rf")


def test_render_page_png_caps_huge_pages(tmp_path):
    import io
    from PIL import Image
    from src import ocr
    pdf = tmp_path / "huge.pdf"
    _write_pdf(pdf, [None])
    # Swap in a 200 x 200 inch page box.
    pdf.write_bytes(pdf.read_bytes().replace(b"[0 0 612 792]", b"[0 0 14400 14400]"))
    with Image.open(io.BytesIO(ocr.render_page_png(pdf, 1))) as img:
        assert img.width * img.height <= ocr._MAX_PIXELS * 1.01
        assert img.mode == "L"


def test_cli_redacts_ocr_page_strictly(tmp_path, fake_tesseract, redactor, monkeypatch, capsys):
    import json
    import redact
    monkeypatch.setattr(redact, "Redactor", lambda: redactor)
    fake_tesseract["text"] = "Card 4532 0151 1283 0367\nEmail jane.lim@example.com"
    fake_tesseract["confidence"] = 62.0
    pdf = tmp_path / "scan.pdf"
    _write_pdf(pdf, [None])
    outdir = tmp_path / "out"
    assert redact.main([str(pdf), "-o", str(outdir)]) == 0
    md = (outdir / "scan.redacted.md").read_text(encoding="utf-8")
    assert "## Page 1 (OCR)" in md
    assert "4532" not in md and "jane.lim" not in md
    report = json.loads((outdir / "scan.report.json").read_text(encoding="utf-8"))
    assert report["pages_ocr"] == [1] and report["ocr_confidence"] == {"1": 62.0}
    err = capsys.readouterr().err
    assert "read with local OCR" in err and "confidence is low" in err


def _image_only_pdf(path, lines):
    """Build a real scanned-style PDF: render a text PDF to a bitmap, then save the bitmap as a PDF."""
    import pypdfium2 as pdfium
    text_pdf = path.with_suffix(".text.pdf")
    objs_text = ") Tj 0 -24 Td (".join(lines)
    _write_pdf(text_pdf, [objs_text])
    doc = pdfium.PdfDocument(str(text_pdf))
    image = doc[0].render(scale=300 / 72).to_pil().convert("RGB")
    doc.close()
    image.save(path, "PDF", resolution=300)


@pytest.mark.skipif(
    __import__("src.ocr", fromlist=["find_tesseract"]).find_tesseract() is None,
    reason="Tesseract is not installed",
)
def test_real_tesseract_reads_image_only_pdf(tmp_path):
    pdf = tmp_path / "scan.pdf"
    _image_only_pdf(pdf, ["STATEMENT OF ACCOUNT", "12 Mar NTUC FAIRPRICE 42.50"])
    extracted = extract_file(pdf)
    assert extracted.ocr_pages == [1]
    text = extracted.pages[0].text.upper()
    assert "STATEMENT" in text and "FAIRPRICE" in text


# ---------------------------------------------------------------- overlapping detections / card boundaries

def test_merge_overlaps_takes_union_and_longest_type():
    from types import SimpleNamespace as R
    from src.redactor import _merge_overlaps
    spans = _merge_overlaps([
        R(start=16, end=27, entity_type="URL", score=0.5),
        R(start=7, end=27, entity_type="EMAIL_ADDRESS", score=1.0),
        R(start=7, end=14, entity_type="URL", score=0.5),
        R(start=40, end=50, entity_type="PERSON", score=0.8),
        R(start=45, end=60, entity_type="LOCATION", score=0.6),  # partial overlap: union kept
        R(start=70, end=75, entity_type="PERSON", score=0.9),
    ])
    assert [(s.start, s.end, s.entity_type) for s in spans] == [
        (7, 27, "EMAIL_ADDRESS"), (40, 60, "LOCATION"), (70, 75, "PERSON"),
    ]


@pytest.mark.parametrize("text, expected", [
    ("Email: jane.lim@example.com", r"Email: <EMAIL_ADDRESS_[0-9a-f]{16}>"),
    ("Cardholder: Jane Lim Mei Ling", r"Cardholder: <PERSON_[0-9a-f]{16}>"),
])
def test_overlapping_detections_give_one_clean_placeholder(redactor, text, expected):
    import re
    assert re.fullmatch(expected, redactor.redact(text).text)


@pytest.mark.parametrize("text", [
    "12 4111 1111 1111 1111 x",
    "Ref 12 4532015112830366",
    "07 03 4532-0151-1283-0366",
])
def test_card_after_other_digits_is_redacted_and_audited(redactor, text):
    from src.redactor import _regex_second_pass
    assert any(l.kind == "CREDIT_CARD" for l in audit(text))
    out = redactor.redact(text).text
    assert "CREDIT_CARD" in out and not any(l.kind == "CREDIT_CARD" for l in audit(out))
    assert "CREDIT_CARD" in _regex_second_pass(text)[0]


def test_card_layout_check_leaves_dates_and_non_luhn_numbers(redactor):
    from src.redactor import _regex_second_pass
    for text in ("12 03 2024 15 03 2024 NTUC 1,042.50", "Ref 4532 0151 1283 0367"):
        assert audit(text) == []
        assert _regex_second_pass(text)[0] == text
