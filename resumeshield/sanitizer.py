"""Create a separate, safer copy of a PDF resume without changing the original."""
from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

import pymupdf
from PIL import Image, ImageOps

from .detection import find_prompt_injection

MAX_PDF_BYTES = 50 * 1024 * 1024
MAX_PDF_PAGES = 500
MAX_IMAGE_PIXELS = 60_000_000


def _span_is_hidden_candidate(span: dict[str, Any], page_rect: Any) -> bool:
    """Only redact prompt-like spans with a strong hidden-text indicator."""
    try:
        size = float(span.get("size", 99))
        color = int(span.get("color", 0))
        bbox = span.get("bbox") or []
        off_page = bool(bbox) and (bbox[0] < -2 or bbox[1] < -2 or bbox[2] > page_rect.width + 2 or bbox[3] > page_rect.height + 2)
        return size < 4.0 or color >= 0xF8F8F8 or off_page
    except (TypeError, ValueError, IndexError):
        return False


def sanitize_pdf(input_path: str | Path, output_path: str | Path) -> dict[str, Any]:
    """Strip document/image metadata and suspicious hidden prompt text.

    The original file is not overwritten. Re-encoding images can alter image compression,
    and removing annotations/attachments/document actions may remove non-resume features.
    Always inspect the output before sending it anywhere.
    """
    src = Path(input_path)
    dst = Path(output_path)
    if not src.exists() or not src.is_file():
        raise FileNotFoundError(src)
    if src.stat().st_size == 0:
        raise ValueError("The input PDF is empty.")
    if src.stat().st_size > MAX_PDF_BYTES:
        raise ValueError("PDF is larger than the 50 MB safety limit.")
    if src.resolve() == dst.resolve():
        raise ValueError("The output path must differ from the original path.")

    stats: dict[str, Any] = {
        "output_file": dst.name,
        "redacted_hidden_prompt_spans": 0,
        "images_reencoded": 0,
        "annotations_removed": 0,
        "attachments_removed": 0,
        "document_actions_neutralized": 0,
        "notes": [],
    }

    dst.parent.mkdir(parents=True, exist_ok=True)
    doc = pymupdf.open(src)
    try:
        if not doc.is_pdf or doc.needs_pass:
            raise ValueError("Please provide a valid, unlocked PDF.")
        if doc.page_count > MAX_PDF_PAGES:
            raise ValueError("PDF exceeds the 500-page safety limit.")

        # Redact only spans that match known prompt-injection patterns and have a strong
        # visual indicator of being hidden (tiny, near-white, or off-page).
        for page in doc:
            redaction_count = 0
            try:
                blocks = page.get_text("dict").get("blocks", [])
                for block in blocks:
                    for line in block.get("lines", []):
                        for span in line.get("spans", []):
                            text = str(span.get("text", ""))
                            if find_prompt_injection(text) and _span_is_hidden_candidate(span, page.rect):
                                bbox = span.get("bbox")
                                if bbox and len(bbox) == 4:
                                    page.add_redact_annot(pymupdf.Rect(bbox), fill=(1, 1, 1), cross_out=False)
                                    redaction_count += 1
                if redaction_count:
                    page.apply_redactions()
                    stats["redacted_hidden_prompt_spans"] += redaction_count
            except Exception as exc:
                stats["notes"].append(f"Hidden-text redaction was incomplete on a page ({type(exc).__name__}).")

        # Neutralize document-level and page-level automatic actions where present.
        try:
            catalog = doc.pdf_catalog()
            for key in ("OpenAction", "AA"):
                try:
                    value_type, _ = doc.xref_get_key(catalog, key)
                    if value_type != "null":
                        doc.xref_set_key(catalog, key, "null")
                        stats["document_actions_neutralized"] += 1
                except Exception:
                    pass
            for page in doc:
                for key in ("AA",):
                    try:
                        value_type, _ = doc.xref_get_key(page.xref, key)
                        if value_type != "null":
                            doc.xref_set_key(page.xref, key, "null")
                            stats["document_actions_neutralized"] += 1
                    except Exception:
                        pass
        except Exception as exc:
            stats["notes"].append(f"Some automatic PDF actions could not be neutralized ({type(exc).__name__}).")

        # Remove annotations/comments after applying our own redactions.
        for page in doc:
            try:
                annotations = list(page.annots() or [])
                for annotation in annotations:
                    page.delete_annot(annotation)
                    stats["annotations_removed"] += 1
            except Exception:
                continue

        # Remove embedded files.
        try:
            for name in list(doc.embfile_names()):
                try:
                    doc.embfile_del(name)
                    stats["attachments_removed"] += 1
                except Exception:
                    stats["notes"].append(f"Could not remove embedded file: {name}")
        except Exception:
            pass

        # Remove document metadata and XMP metadata.
        try:
            doc.set_metadata({
                "title": "", "author": "", "subject": "", "keywords": "",
                "creator": "", "producer": "", "creationDate": "", "modDate": "", "trapped": "",
            })
        except Exception as exc:
            stats["notes"].append(f"PDF metadata could not be fully cleared ({type(exc).__name__}).")
        try:
            doc.set_xml_metadata("")
        except Exception:
            try:
                doc.del_xml_metadata()
            except Exception:
                stats["notes"].append("XMP metadata removal is not supported by this PyMuPDF version.")

        # Re-encode image streams without EXIF or image text metadata, preserving transparency.
        # Use one shared temp directory so the image files remain alive through replacement.
        with tempfile.TemporaryDirectory(prefix="resumeshield_") as temp_dir:
            # Remember a page that actually references each image. Calling
            # replace_image on page 0 fails when an image is only used on a later
            # page, leaving its original metadata in the output.
            image_pages: dict[int, int] = {}
            for page_index, page in enumerate(doc):
                try:
                    for image_info in page.get_images(full=True):
                        xref = int(image_info[0])
                        if xref > 0:
                            image_pages.setdefault(xref, page_index)
                except Exception:
                    pass

            for xref, page_index in sorted(image_pages.items()):
                try:
                    image_data = doc.extract_image(xref)
                    image_bytes = image_data["image"]
                    ext = str(image_data.get("ext", "png")).lower()
                    with Image.open(__import__("io").BytesIO(image_bytes)) as image:
                        width, height = image.size
                        if width <= 0 or height <= 0 or width * height > MAX_IMAGE_PIXELS:
                            stats["notes"].append(
                                f"Image XREF {xref} exceeded the 60-megapixel re-encoding limit; its image metadata may remain."
                            )
                            continue
                        image = ImageOps.exif_transpose(image)
                        if ext in {"jpg", "jpeg"} or image.format == "JPEG":
                            if image.mode not in ("RGB", "L"):
                                image = image.convert("RGB")
                            clean_ext = "jpg"
                            save_format = "JPEG"
                            save_options = {"quality": 95, "optimize": True}
                        else:
                            clean_ext = "png"
                            save_format = "PNG"
                            save_options = {"optimize": True}
                        clean_path = Path(temp_dir) / f"image_{xref}.{clean_ext}"
                        image.save(clean_path, format=save_format, **save_options)
                    # Replaces all uses of this xref in the document.
                    doc[page_index].replace_image(xref, filename=str(clean_path))
                    stats["images_reencoded"] += 1
                except Exception as exc:
                    stats["notes"].append(f"Image XREF {xref} could not be re-encoded ({type(exc).__name__}).")

            # Save to a distinct file, compacting garbage and rebuilding the xref table.
            doc.save(dst, garbage=4, deflate=True, clean=True)

    finally:
        doc.close()

    if not dst.exists() or dst.stat().st_size == 0:
        raise RuntimeError("Sanitized output could not be written.")
    stats["output_size_bytes"] = dst.stat().st_size
    stats["notes"].append("The original file was not overwritten. Open and visually inspect the cleaned PDF before using it.")
    return stats
