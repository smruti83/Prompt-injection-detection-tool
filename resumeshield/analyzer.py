"""PDF forensic analyser. Never executes JavaScript or document actions."""
from __future__ import annotations

import json
import re
from io import BytesIO
from pathlib import Path
from typing import Any

import pymupdf
from PIL import Image, ExifTags

from .detection import find_prompt_injection, score_findings
from .ml_classifier import ml_model_status, predict_suspicion

MAX_PDF_BYTES = 50 * 1024 * 1024
MAX_PDF_PAGES = 500
MAX_IMAGE_PIXELS = 60_000_000

ACTIVE_CONTENT_PATTERNS = {
    "/JavaScript": re.compile(r"/JavaScript\b", re.I),
    "/JS": re.compile(r"(?<![A-Za-z])/JS\b", re.I),
    "/OpenAction": re.compile(r"/OpenAction\b", re.I),
    "/AA": re.compile(r"(?<![A-Za-z])/AA\b", re.I),
    "/Launch": re.compile(r"/Launch\b", re.I),
    "/RichMedia": re.compile(r"/RichMedia\b", re.I),
    "/SubmitForm": re.compile(r"/SubmitForm\b", re.I),
}


def _finding(category: str, rule_id: str, severity: str, description: str,
             location: str, evidence: str = "", **extra: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "category": category,
        "rule_id": rule_id,
        "severity": severity,
        "description": description,
        "location": location,
        "evidence": str(evidence)[:500],
    }
    record.update(extra)
    return record


def _optional_ml_finding(text: str, category: str, location: str) -> dict[str, Any] | None:
    """Apply an installed local classifier when explicit pattern rules do not match."""
    prediction = predict_suspicion(text)
    if not prediction:
        return None
    label = str(prediction.get("label", "")).lower()
    confidence = float(prediction.get("confidence", 0.0) or 0.0)
    if label in {"suspicious", "prompt_injection", "prompt-injection", "malicious"} and confidence >= 0.80:
        return _finding(
            category, "ML-TEXT-001", "high",
            f"Optional supervised text classifier flagged this segment (confidence {confidence:.0%}). Review manually.",
            location, text[:350], ml_confidence=round(confidence, 4),
        )
    return None


def _suspicious_visibility(span: dict[str, Any], page_rect: Any) -> list[str]:
    reasons: list[str] = []
    try:
        size = float(span.get("size", 99))
        if size < 4.0:
            reasons.append(f"very small text ({size:.1f} pt)")
        color = int(span.get("color", 0))
        if color >= 0xF8F8F8:
            reasons.append("near-white text (may blend into a light background)")
        bbox = span.get("bbox")
        if bbox and (bbox[0] < -2 or bbox[1] < -2 or bbox[2] > page_rect.width + 2 or bbox[3] > page_rect.height + 2):
            reasons.append("text extends beyond page bounds")
    except (TypeError, ValueError, IndexError):
        pass
    return reasons


def _exif_details(image_bytes: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    details: dict[str, Any] = {"format": None, "dimensions": None, "exif": {}, "info_keys": []}
    findings: list[dict[str, Any]] = []
    try:
        with Image.open(BytesIO(image_bytes)) as image:
            details["format"] = image.format
            details["dimensions"] = list(image.size)
            details["info_keys"] = sorted(str(key) for key in image.info.keys())
            # Very large declared dimensions can cause excessive CPU/RAM use when
            # decoded. Metadata analysis does not need to decode image pixels.
            width, height = image.size
            if width <= 0 or height <= 0 or width * height > MAX_IMAGE_PIXELS:
                details["read_error"] = "Image exceeds the 60-megapixel metadata-inspection limit."
                return details, findings
            for key, value in image.getexif().items():
                tag = ExifTags.TAGS.get(key, str(key))
                if isinstance(value, bytes):
                    rendered = value.decode("utf-8", errors="replace")[:1000]
                elif isinstance(value, str):
                    rendered = value[:1000]
                elif isinstance(value, (int, float, bool)):
                    rendered = value
                else:
                    rendered = repr(value)[:300]
                details["exif"][tag] = rendered
                if isinstance(rendered, str):
                    text_matches = find_prompt_injection(rendered)
                    for match in text_matches:
                        findings.append(_finding(
                            "Image EXIF metadata", match["rule_id"], match["severity"],
                            match["description"], f"Image EXIF / {tag}", match["excerpt"],
                        ))
                    if not text_matches:
                        ml_finding = _optional_ml_finding(rendered, "Image EXIF metadata (ML)", f"Image EXIF / {tag}")
                        if ml_finding:
                            findings.append(ml_finding)
            # PNG text chunks and other image metadata can also carry strings.
            for key, value in image.info.items():
                if isinstance(value, str):
                    value = value[:2000]
                    value_matches = find_prompt_injection(value)
                    for match in value_matches:
                        findings.append(_finding(
                            "Image metadata", match["rule_id"], match["severity"],
                            match["description"], f"Image metadata / {key}", match["excerpt"],
                        ))
                    if not value_matches:
                        ml_finding = _optional_ml_finding(value, "Image metadata (ML)", f"Image metadata / {key}")
                        if ml_finding:
                            findings.append(ml_finding)
    except Exception as exc:
        details["read_error"] = f"Could not parse image metadata: {type(exc).__name__}"
    return details, findings


def analyze_pdf(file_path: str | Path) -> dict[str, Any]:
    """Scan a PDF and return findings, image inventory, and a transparent score."""
    path = Path(file_path)
    findings: list[dict[str, Any]] = []
    pages: list[dict[str, Any]] = []
    images: list[dict[str, Any]] = []
    warnings: list[str] = []

    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"PDF file does not exist: {path}")
    if path.stat().st_size == 0:
        raise ValueError("The uploaded PDF is empty.")
    if path.stat().st_size > MAX_PDF_BYTES:
        raise ValueError("PDF is larger than the 50 MB safety limit.")

    try:
        doc = pymupdf.open(path)
    except Exception as exc:
        raise ValueError(f"Could not open PDF: {exc}") from exc

    try:
        if not doc.is_pdf:
            raise ValueError("The uploaded file is not a PDF.")
        if doc.needs_pass:
            raise ValueError("This PDF is password-protected. Upload an unlocked copy to scan it.")
        if doc.page_count > MAX_PDF_PAGES:
            raise ValueError("PDF exceeds the 500-page safety limit.")

        metadata = doc.metadata or {}
        for field, value in metadata.items():
            if not value:
                continue
            matches = find_prompt_injection(str(value))
            for match in matches:
                findings.append(_finding(
                    "PDF document metadata", match["rule_id"], match["severity"],
                    match["description"], f"PDF metadata / {field}", match["excerpt"],
                ))
            if not matches:
                ml_finding = _optional_ml_finding(str(value), "PDF document metadata (ML)", f"PDF metadata / {field}")
                if ml_finding:
                    findings.append(ml_finding)

        # Inspect XMP metadata as inert text only.
        try:
            xmp = doc.get_xml_metadata() or ""
            xmp_matches = find_prompt_injection(xmp)
            for match in xmp_matches:
                findings.append(_finding(
                    "PDF XMP metadata", match["rule_id"], match["severity"],
                    match["description"], "PDF XMP metadata", match["excerpt"],
                ))
            if xmp and not xmp_matches:
                ml_finding = _optional_ml_finding(xmp, "PDF XMP metadata (ML)", "PDF XMP metadata")
                if ml_finding:
                    findings.append(ml_finding)
        except Exception as exc:
            warnings.append(f"XMP metadata could not be read ({type(exc).__name__}).")

        seen_image_xrefs: set[int] = set()
        for page_index, page in enumerate(doc):
            page_number = page_index + 1
            page_info: dict[str, Any] = {"page": page_number, "text_chars": 0, "suspicious_hidden_text_spans": 0}
            try:
                page_text = page.get_text("text") or ""
                page_info["text_chars"] = len(page_text)
                # Scan extracted page text. This identifies the words, not whether they were hidden.
                page_matches = find_prompt_injection(page_text)
                for match in page_matches:
                    findings.append(_finding(
                        "Page text", match["rule_id"], "high", match["description"],
                        f"Page {page_number} visible/extracted text", match["excerpt"],
                    ))
                if page_text and not page_matches:
                    ml_finding = _optional_ml_finding(page_text, "Page text (ML)", f"Page {page_number} extracted text")
                    if ml_finding:
                        findings.append(ml_finding)

                text_dict = page.get_text("dict")
                for block in text_dict.get("blocks", []):
                    for line in block.get("lines", []):
                        for span in line.get("spans", []):
                            text = str(span.get("text", ""))
                            matches = find_prompt_injection(text)
                            if not matches:
                                ml_finding = _optional_ml_finding(text, "Page text span (ML)", f"Page {page_number} text span")
                                if ml_finding:
                                    findings.append(ml_finding)
                                continue
                            visibility_reasons = _suspicious_visibility(span, page.rect)
                            if visibility_reasons:
                                page_info["suspicious_hidden_text_spans"] += 1
                                for match in matches:
                                    findings.append(_finding(
                                        "Potentially hidden page text", match["rule_id"], "critical",
                                        match["description"], f"Page {page_number} text span", match["excerpt"],
                                        visibility_indicators=visibility_reasons,
                                        bbox=[round(float(v), 2) for v in span.get("bbox", [])],
                                    ))
            except Exception as exc:
                warnings.append(f"Page {page_number} text inspection was incomplete ({type(exc).__name__}).")

            # Comments and annotations may contain instructions that are not regular page text.
            try:
                annots = page.annots()
                if annots:
                    for annot in annots:
                        info = annot.info or {}
                        content = " ".join(str(info.get(k, "")) for k in ("content", "title", "subject"))
                        for match in find_prompt_injection(content):
                            findings.append(_finding(
                                "PDF annotation", match["rule_id"], match["severity"],
                                match["description"], f"Page {page_number} annotation", match["excerpt"],
                            ))
            except Exception:
                pass

            try:
                for image_info in page.get_images(full=True):
                    xref = int(image_info[0])
                    if xref <= 0 or xref in seen_image_xrefs:
                        continue
                    seen_image_xrefs.add(xref)
                    try:
                        extracted = doc.extract_image(xref)
                        details, image_findings = _exif_details(extracted["image"])
                        image_record = {
                            "xref": xref,
                            "first_seen_page": page_number,
                            "extension": extracted.get("ext", "unknown"),
                            **details,
                        }
                        images.append(image_record)
                        for item in image_findings:
                            item["location"] = f"Page {page_number}, XREF {xref}: {item['location']}"
                            findings.append(item)
                    except Exception as exc:
                        warnings.append(f"Image XREF {xref} metadata could not be parsed ({type(exc).__name__}).")
            except Exception as exc:
                warnings.append(f"Images on page {page_number} could not be fully inspected ({type(exc).__name__}).")
            pages.append(page_info)

        # Search inert PDF object dictionaries for active-action markers; never run them.
        active_markers: set[str] = set()
        try:
            for xref in range(1, doc.xref_length()):
                try:
                    obj = doc.xref_object(xref, compressed=False)
                except Exception:
                    continue
                for marker, pattern in ACTIVE_CONTENT_PATTERNS.items():
                    if pattern.search(obj):
                        active_markers.add(marker)
            for marker in sorted(active_markers):
                findings.append(_finding(
                    "PDF active-content indicator", f"PDF-ACTIVE-{marker.strip('/').upper()}", "medium",
                    f"The PDF object structure contains the {marker} marker. This can be legitimate in some PDFs; review it.",
                    "PDF object structure", marker,
                ))
        except Exception as exc:
            warnings.append(f"PDF active-content inspection was incomplete ({type(exc).__name__}).")

        try:
            embedded_names = list(doc.embfile_names())
        except Exception:
            embedded_names = []
        if embedded_names:
            findings.append(_finding(
                "Embedded file", "PDF-EMBEDDED-FILE", "medium",
                "The PDF contains embedded files. Review them before sharing or relying on the resume.",
                "PDF attachments", ", ".join(embedded_names[:20]),
            ))

        score, label = score_findings(findings)
        return {
            "file_name": path.name,
            "file_size_bytes": path.stat().st_size,
            "page_count": doc.page_count,
            "pdf_metadata": metadata,
            "findings": findings,
            "images": images,
            "pages": pages,
            "active_content_markers": sorted(active_markers),
            "embedded_files": embedded_names,
            "risk_score": score,
            "risk_label": label,
            "ml_model": ml_model_status(),
            "warnings": warnings,
            "disclaimer": "Automated indicators are not proof of cheating or intent. Review the specific evidence and use a fair, human-led hiring process.",
        }
    finally:
        doc.close()


def report_as_json(report: dict[str, Any]) -> str:
    """Serialize an analysis report for download."""
    return json.dumps(report, ensure_ascii=False, indent=2, default=str)
