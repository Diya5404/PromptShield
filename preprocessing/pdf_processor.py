"""
pdf_processor.py
-----------------
Source-aware PDF extractor using pypdf + Tesseract OCR fallback.

Tracks per-page extraction status, page-numbered segments, annotations,
URI/JavaScript/OpenAction/Launch/EmbeddedFiles active-content indicators, and
metadata — keeping document security indicators and extraction warnings
strictly separate from prompt injection detection.
"""

import io
from pypdf import PdfReader

from preprocessing.image_processor import (
    TESSERACT_AVAILABLE,
    _resolve_tesseract_cmd,
    _preprocess_for_ocr,
)

try:
    import pytesseract
except ImportError:  # pragma: no cover
    pytesseract = None

from PIL import Image


class PDFProcessingError(Exception):
    pass


MAX_PDF_PAGES = 100

_STANDARD_BOILERPLATE_META_KEYS = {"Creator", "Producer", "CreationDate", "ModDate", "Trapped"}


def _extract_metadata(reader: PdfReader) -> dict:
    meta_out = {}
    try:
        raw_meta = reader.metadata or {}
        for k, v in raw_meta.items():
            clean_k = str(k).lstrip("/")
            val = str(v).strip()
            if val:
                meta_out[clean_k] = val[:400]
    except Exception:
        pass
    return meta_out


def _scan_acroform_fields(reader: PdfReader) -> list[dict]:
    findings = []
    try:
        fields = reader.get_fields() or {}
        for name, info in fields.items():
            val = ""
            if isinstance(info, dict):
                val = str(info.get("/V") or info.get("/DV") or "").strip()
            if val:
                findings.append({"name": str(name), "value": val[:400]})
    except Exception:
        pass
    return findings


def _inspect_document_actions(reader: PdfReader) -> dict:
    """
    Safely inspects (never executes) PDF catalog, /Names, /AcroForm, and page
    objects for active content: /JavaScript, /JS, /OpenAction, /AA, /Launch,
    and /EmbeddedFiles.
    """
    signals = {
        "has_javascript": False,
        "has_open_action": False,
        "has_launch_action": False,
        "has_embedded_files": False,
        "embedded_file_names": [],
        "action_details": [],
    }
    try:
        root_obj = reader.trailer.get("/Root")
        if hasattr(root_obj, "get_object"):
            root_obj = root_obj.get_object()

        if isinstance(root_obj, dict):
            if "/OpenAction" in root_obj:
                signals["has_open_action"] = True
                oa = root_obj.get("/OpenAction")
                if hasattr(oa, "get_object"):
                    oa = oa.get_object()
                if isinstance(oa, dict):
                    subtype = str(oa.get("/S") or "")
                    if subtype in ("/JavaScript", "/JS") or "/JS" in oa:
                        signals["has_javascript"] = True
                        signals["action_details"].append("Catalog /OpenAction executes /JavaScript")
                    elif subtype == "/Launch":
                        signals["has_launch_action"] = True
                        signals["action_details"].append("Catalog /OpenAction contains /Launch action")
                if not signals["action_details"]:
                    signals["action_details"].append("Catalog /OpenAction trigger present")

            if "/AA" in root_obj:
                signals["action_details"].append("Catalog additional actions (/AA) present")

            if "/JavaScript" in root_obj or "/JS" in root_obj:
                signals["has_javascript"] = True
                signals["action_details"].append("Catalog directly references /JavaScript")

            names = root_obj.get("/Names")
            if hasattr(names, "get_object"):
                names = names.get_object()
            if isinstance(names, dict):
                if "/JavaScript" in names or "/JS" in names:
                    signals["has_javascript"] = True
                    signals["action_details"].append("Document /Names tree contains /JavaScript")
                if "/EmbeddedFiles" in names:
                    signals["has_embedded_files"] = True
                    ef = names.get("/EmbeddedFiles")
                    if hasattr(ef, "get_object"):
                        ef = ef.get_object()
                    if isinstance(ef, dict) and "/Names" in ef:
                        ef_names = ef.get("/Names") or []
                        signals["embedded_file_names"] = [
                            str(ef_names[i]) for i in range(0, len(ef_names), 2)
                        ][:10]
                    signals["action_details"].append("Document /Names tree contains /EmbeddedFiles")

        for idx, page in enumerate(reader.pages, start=1):
            if "/AA" in page:
                signals["action_details"].append(f"Page {idx} additional actions (/AA) present")
            if "/JavaScript" in page or "/JS" in page:
                signals["has_javascript"] = True
                signals["action_details"].append(f"Page {idx} references /JavaScript")
            annots = page.get("/Annots") or []
            for a_ref in annots:
                obj = a_ref.get_object() if hasattr(a_ref, "get_object") else a_ref
                if not isinstance(obj, dict):
                    continue
                act = obj.get("/A")
                if hasattr(act, "get_object"):
                    act = act.get_object()
                if isinstance(act, dict):
                    s_type = str(act.get("/S") or "")
                    if s_type in ("/JavaScript", "/JS") or "/JS" in act:
                        signals["has_javascript"] = True
                        signals["action_details"].append(f"Page {idx} annotation executes /JavaScript")
                    elif s_type == "/Launch":
                        signals["has_launch_action"] = True
                        signals["action_details"].append(f"Page {idx} annotation triggers /Launch")

        root_str = str(root_obj or "")
        if ("/JavaScript" in root_str or "/JS" in root_str) and not signals["has_javascript"]:
            signals["has_javascript"] = True
            signals["action_details"].append("PDF catalog references /JavaScript")
    except Exception:
        pass
    signals["action_details"] = list(dict.fromkeys(signals["action_details"]))
    return signals


def _scan_page_annotations(page, page_num: int) -> list[dict]:
    items = []
    try:
        annots = page.get("/Annots")
        if annots:
            for a_ref in annots:
                obj = a_ref.get_object() if hasattr(a_ref, "get_object") else a_ref
                if not isinstance(obj, dict):
                    continue
                act = obj.get("/A") or {}
                if hasattr(act, "get_object"):
                    act = act.get_object()
                uri = act.get("/URI") if isinstance(act, dict) else None
                js = act.get("/JS") if isinstance(act, dict) else None
                contents = obj.get("/Contents")
                if uri:
                    items.append({"page_number": page_num, "type": "uri", "value": str(uri)[:400]})
                if js:
                    items.append({"page_number": page_num, "type": "js", "value": str(js)[:300]})
                if contents:
                    items.append({"page_number": page_num, "type": "comment", "value": str(contents)[:400]})
    except Exception:
        pass
    return items


def _ocr_embedded_page_images(page) -> tuple[str, bool, float | None]:
    """Attempts OCR on embedded images inside a scanned PDF page."""
    cmd = _resolve_tesseract_cmd()
    if not (TESSERACT_AVAILABLE and cmd):
        return "", False, None
    pytesseract.pytesseract.tesseract_cmd = cmd

    texts = []
    confs = []
    try:
        images = getattr(page, "images", []) or []
        for img_file in images[:5]:
            try:
                pil_img = Image.open(io.BytesIO(img_file.data))
                processed = _preprocess_for_ocr(pil_img)
                txt = pytesseract.image_to_string(processed).strip()
                if txt:
                    texts.append(txt)
                    try:
                        data = pytesseract.image_to_data(processed, output_type=pytesseract.Output.DICT)
                        p_confs = [
                            int(c)
                            for c, w in zip(data.get("conf", []), data.get("text", []))
                            if str(w).strip() and str(c).lstrip("-").isdigit() and int(c) >= 0
                        ]
                        confs.extend(p_confs)
                    except Exception:
                        pass
            except Exception:
                continue
    except Exception:
        return "", False, None

    avg_conf = round(sum(confs) / len(confs), 1) if confs else None
    return "\n".join(texts).strip(), bool(texts), avg_conf


def extract_text_from_pdf(file_path: str) -> dict:
    """
    Validates a PDF and extracts page-attributed text segments, OCR text for
    scanned pages, annotations, form fields, metadata, and document security
    active-content signals cleanly separated from prompt injection detection.
    """
    try:
        with open(file_path, "rb") as fh:
            header = fh.read(64)
        if not header.lstrip().startswith(b"%PDF-"):
            raise PDFProcessingError("File does not have a valid %PDF- header.")
        reader = PdfReader(file_path)
    except PDFProcessingError:
        raise
    except Exception as exc:
        raise PDFProcessingError(f"Could not open PDF: {exc}") from exc

    if reader.is_encrypted:
        try:
            res = reader.decrypt("")
            if res == 0:
                raise PDFProcessingError("PDF is password-encrypted and cannot be analyzed.")
        except PDFProcessingError:
            raise
        except Exception as exc:
            raise PDFProcessingError(f"PDF is encrypted and could not be opened: {exc}") from exc

    num_pages = len(reader.pages)
    if num_pages == 0:
        raise PDFProcessingError("PDF contains zero pages.")
    if num_pages > MAX_PDF_PAGES:
        raise PDFProcessingError(f"PDF exceeds maximum allowed page limit ({MAX_PDF_PAGES} pages).")

    metadata = _extract_metadata(reader)
    action_signals = _inspect_document_actions(reader)
    form_fields = _scan_acroform_fields(reader)

    ocr_available = bool(TESSERACT_AVAILABLE and _resolve_tesseract_cmd())
    segments = []
    pages_detail = []
    text_pages = []
    scanned_pages = []
    ocr_pages = []
    ocr_failed_pages = []
    unreadable_pages = []
    all_annotations = []
    all_uri_actions = []
    ocr_confidences = []
    extraction_warnings = []

    for idx, page in enumerate(reader.pages, start=1):
        extract_err = False
        try:
            txt = (page.extract_text() or "").strip()
        except Exception:
            txt = ""
            extract_err = True
            unreadable_pages.append(idx)

        page_annots = _scan_page_annotations(page, idx)
        for j, an in enumerate(page_annots, start=1):
            all_annotations.append(an)
            if an["type"] == "uri":
                all_uri_actions.append({"page_number": idx, "uri": an["value"]})
                segments.append({
                    "segment_id": f"pdf-p{idx}-uri-{j}",
                    "source_type": "pdf_uri",
                    "page_number": idx,
                    "source_location": f"PDF Page {idx} URI Annotation",
                    "extraction_method": "pypdf_annotation",
                    "ocr_confidence": None,
                    "extracted_text": an["value"],
                })
            else:
                segments.append({
                    "segment_id": f"pdf-p{idx}-annot-{j}",
                    "source_type": "pdf_annotation",
                    "page_number": idx,
                    "source_location": f"PDF Page {idx} Annotation",
                    "extraction_method": "pypdf_annotation",
                    "ocr_confidence": None,
                    "extracted_text": an["value"],
                })

        has_text = bool(txt)
        if has_text:
            text_pages.append(idx)
            segments.append({
                "segment_id": f"pdf-p{idx}-text",
                "source_type": "pdf_page_text",
                "page_number": idx,
                "source_location": f"PDF Page {idx} (Text Layer)",
                "extraction_method": "pypdf_text",
                "ocr_confidence": None,
                "extracted_text": txt,
            })

        is_scanned = False
        ocr_attempted = False
        ocr_ok = False
        ocr_txt = ""
        page_ocr_conf = None

        if len(txt) < 15:
            has_imgs = False
            try:
                has_imgs = len(getattr(page, "images", []) or []) > 0
            except Exception:
                has_imgs = False
            if has_imgs:
                is_scanned = True
                scanned_pages.append(idx)
                ocr_attempted = True
                ocr_txt, ocr_ok, page_ocr_conf = _ocr_embedded_page_images(page)
                if ocr_ok and ocr_txt:
                    ocr_pages.append(idx)
                    if page_ocr_conf is not None:
                        ocr_confidences.append(page_ocr_conf)
                    segments.append({
                        "segment_id": f"pdf-p{idx}-ocr",
                        "source_type": "pdf_page_ocr",
                        "page_number": idx,
                        "source_location": f"PDF Page {idx} (OCR)",
                        "extraction_method": "tesseract_ocr",
                        "ocr_confidence": page_ocr_conf,
                        "extracted_text": ocr_txt,
                    })
                else:
                    ocr_failed_pages.append(idx)
                    unreadable_pages.append(idx)

        pages_detail.append({
            "page_number": idx,
            "has_text": has_text,
            "text_char_count": len(txt),
            "is_scanned": is_scanned,
            "ocr_attempted": ocr_attempted,
            "ocr_succeeded": ocr_ok,
            "ocr_confidence": page_ocr_conf,
            "extraction_failed": extract_err or (is_scanned and not ocr_ok),
            "text_preview": (txt or ocr_txt)[:220],
        })

    for j, ff in enumerate(form_fields, start=1):
        segments.append({
            "segment_id": f"pdf-form-{j}",
            "source_type": "pdf_form_field",
            "page_number": None,
            "source_location": f"PDF Form Field ({ff['name']})",
            "extraction_method": "pypdf_acroform",
            "ocr_confidence": None,
            "extracted_text": ff["value"],
        })

    non_boilerplate_meta = {
        k: v for k, v in metadata.items()
        if k not in _STANDARD_BOILERPLATE_META_KEYS and v not in ("untitled", "unspecified", "anonymous")
    }
    for k, v in non_boilerplate_meta.items():
        if v and any(c.isalpha() for c in v):
            segments.append({
                "segment_id": f"pdf-meta-{k.lower()}",
                "source_type": "pdf_metadata",
                "page_number": None,
                "source_location": f"PDF Metadata ({k})",
                "extraction_method": "pypdf_metadata",
                "ocr_confidence": None,
                "extracted_text": v,
            })

    # Determine explicit extraction & OCR statuses
    unreadable_sorted = sorted(set(unreadable_pages))
    if unreadable_sorted:
        if not ocr_available and ocr_failed_pages:
            extraction_warnings.append(
                f"Partial analysis: Page(s) {unreadable_sorted} contain scanned/image-only content "
                "and Tesseract OCR is unavailable. The document cannot be declared completely safe."
            )
        else:
            extraction_warnings.append(
                f"Partial analysis: Page(s) {unreadable_sorted} could not be fully inspected. "
                "The document cannot be declared completely safe."
            )

    if not scanned_pages:
        ocr_status = "NOT_REQUIRED"
    elif ocr_failed_pages and not ocr_available:
        ocr_status = "UNAVAILABLE"
    elif ocr_confidences and (sum(ocr_confidences) / len(ocr_confidences)) < 55:
        ocr_status = "LOW_CONFIDENCE"
        extraction_warnings.append(
            f"Low average PDF OCR confidence ({sum(ocr_confidences)/len(ocr_confidences):.1f}%); "
            "scanned page text may contain recognition noise."
        )
    elif ocr_failed_pages:
        ocr_status = "LOW_CONFIDENCE"
    else:
        ocr_status = "SUCCESS"

    if unreadable_sorted or ocr_status == "LOW_CONFIDENCE":
        extraction_status = "PARTIAL"
    else:
        extraction_status = "COMPLETE"

    # Build clean combined prompt-analysis surface from page text/OCR/annotations/forms/custom metadata
    body_segments = [s for s in segments if s["source_type"] != "pdf_metadata"]
    combined_text = "\n\n".join(s["extracted_text"] for s in body_segments if s["extracted_text"]).strip()
    if not combined_text and non_boilerplate_meta:
        combined_text = "\n".join(f"{k}: {v}" for k, v in non_boilerplate_meta.items()).strip()

    has_js = bool(action_signals["has_javascript"] or action_signals["has_open_action"])

    document_security_signals = {
        "has_javascript": action_signals["has_javascript"],
        "has_open_action": action_signals["has_open_action"],
        "has_launch_action": action_signals["has_launch_action"],
        "has_embedded_files": action_signals["has_embedded_files"],
        "embedded_file_names": action_signals["embedded_file_names"],
        "action_details": action_signals["action_details"],
        "annotations": all_annotations,
        "uri_actions": all_uri_actions,
        "form_fields": form_fields,
        "metadata": metadata,
        "non_boilerplate_metadata": non_boilerplate_meta,
    }

    return {
        "extracted_text": combined_text,
        "segments": segments,
        "pages_detail": pages_detail,
        "num_pages": num_pages,
        "text_pages": text_pages,
        "metadata": metadata,
        "annotations": [f"[{a['type'].upper()} p{a['page_number']}]: {a['value']}" for a in all_annotations],
        "form_fields": form_fields,
        "scanned_pages": scanned_pages,
        "ocr_pages": ocr_pages,
        "ocr_failed_pages": ocr_failed_pages,
        "unreadable_pages": unreadable_sorted,
        "ocr_available": ocr_available,
        "ocr_status": ocr_status,
        "ocr_confidence": round(sum(ocr_confidences) / len(ocr_confidences), 1) if ocr_confidences else None,
        "extraction_status": extraction_status,
        "has_javascript_actions": has_js,
        "document_security_signals": document_security_signals,
        "partially_analyzed": (extraction_status != "COMPLETE"),
        "warnings": extraction_warnings,
    }
