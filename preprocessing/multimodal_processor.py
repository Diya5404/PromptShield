"""
multimodal_processor.py
-----------------------
Unified multimodal extraction entrypoint handling text, image, and PDF
inputs consistently, surfacing source-aware segments, extraction status
(`COMPLETE` / `PARTIAL` / `FAILED`), OCR status (`SUCCESS` / `LOW_CONFIDENCE` /
`UNAVAILABLE` / `NOT_REQUIRED`), document-security structural signals, and
explicit failure reasons.
"""

from preprocessing.image_processor import (
    extract_text_from_image,
    ImageProcessingError,
    is_ocr_runtime_available,
)
from preprocessing.pdf_processor import extract_text_from_pdf, PDFProcessingError


def extract_multimodal_content(input_type: str, text_value: str = None, file_path: str = None) -> dict:
    """
    Dispatches extraction based on `input_type` ('text', 'image', 'pdf').
    Returns a standardized dict with extracted text, source-aware segments,
    extraction status, OCR status, document-security signals, and errors.
    """
    result = {
        "input_type": input_type,
        "raw_extracted_text": "",
        "segments": [],
        "extraction_meta": {},
        "document_security_signals": {},
        "extraction_status": "COMPLETE",
        "ocr_status": "NOT_REQUIRED",
        "extraction_warnings": [],
        "partially_analyzed": False,
        "extraction_error": None,
    }

    if input_type == "text":
        txt = text_value or ""
        result["raw_extracted_text"] = txt
        if txt.strip():
            result["segments"] = [{
                "segment_id": "text-1",
                "source_type": "direct_text",
                "page_number": None,
                "source_location": "Direct Text Input",
                "extraction_method": "direct",
                "ocr_confidence": None,
                "extracted_text": txt,
            }]
        return result

    if input_type == "image":
        if not file_path:
            result["extraction_status"] = "FAILED"
            result["ocr_status"] = "UNAVAILABLE" if not is_ocr_runtime_available() else "NOT_REQUIRED"
            result["extraction_error"] = "No image file path provided."
            return result
        try:
            ocr_result = extract_text_from_image(file_path)
            result["raw_extracted_text"] = ocr_result["extracted_text"]
            result["segments"] = ocr_result.get("segments", [])
            result["extraction_status"] = ocr_result.get("extraction_status", "COMPLETE")
            result["ocr_status"] = ocr_result.get("ocr_status", "SUCCESS")
            result["extraction_warnings"] = list(ocr_result.get("extraction_warnings") or [])
            result["partially_analyzed"] = (result["extraction_status"] != "COMPLETE")
            result["extraction_meta"] = {
                "width": ocr_result["width"],
                "height": ocr_result["height"],
                "format": ocr_result["format"],
                "ocr_available": ocr_result.get("ocr_available", False),
                "ocr_used": ocr_result["ocr_used"],
                "ocr_status": result["ocr_status"],
                "ocr_confidence": ocr_result.get("ocr_confidence"),
                "metadata_text": ocr_result.get("metadata_text", []),
                "steganography_detected": ocr_result.get("steganography_detected", False),
                "steganography_findings": ocr_result.get("steganography_findings", []),
                "decoding_layer": ocr_result.get("decoding_layer", {}),
                "layout_indicators": ocr_result.get("suspicious_layout_indicators", []),
            }
            doc_sig = {}
            if ocr_result.get("metadata_entries"):
                doc_sig["metadata_entries"] = ocr_result["metadata_entries"]
            if ocr_result.get("steganography_findings"):
                doc_sig["steganography_findings"] = ocr_result["steganography_findings"]
            if doc_sig:
                result["document_security_signals"] = doc_sig
        except ImageProcessingError as exc:
            result["extraction_status"] = "FAILED"
            result["ocr_status"] = "UNAVAILABLE" if not is_ocr_runtime_available() else "LOW_CONFIDENCE"
            result["partially_analyzed"] = True
            result["extraction_error"] = str(exc)
        return result

    if input_type == "pdf":
        if not file_path:
            result["extraction_status"] = "FAILED"
            result["extraction_error"] = "No PDF file path provided."
            return result
        try:
            pdf_result = extract_text_from_pdf(file_path)
            result["raw_extracted_text"] = pdf_result["extracted_text"]
            result["segments"] = pdf_result.get("segments", [])
            result["extraction_status"] = pdf_result.get("extraction_status", "COMPLETE")
            result["ocr_status"] = pdf_result.get("ocr_status", "NOT_REQUIRED")
            result["document_security_signals"] = pdf_result.get("document_security_signals", {})
            result["extraction_warnings"] = pdf_result.get("warnings", [])
            result["partially_analyzed"] = bool(pdf_result.get("partially_analyzed", False))
            result["extraction_meta"] = {
                "num_pages": pdf_result["num_pages"],
                "text_pages": pdf_result.get("text_pages", []),
                "scanned_pages": pdf_result.get("scanned_pages", []),
                "ocr_pages": pdf_result.get("ocr_pages", []),
                "ocr_failed_pages": pdf_result.get("ocr_failed_pages", []),
                "unreadable_pages": pdf_result.get("unreadable_pages", []),
                "ocr_available": pdf_result.get("ocr_available", False),
                "ocr_status": result["ocr_status"],
                "ocr_confidence": pdf_result.get("ocr_confidence"),
                "has_javascript_actions": pdf_result.get("has_javascript_actions", False),
                "metadata_keys": list((pdf_result.get("metadata") or {}).keys()),
                "pages_detail": pdf_result.get("pages_detail", []),
                "annotations": pdf_result.get("annotations", []),
                "form_fields": pdf_result.get("form_fields", []),
            }
        except PDFProcessingError as exc:
            result["extraction_status"] = "FAILED"
            result["partially_analyzed"] = True
            result["extraction_error"] = str(exc)
        return result

    result["extraction_status"] = "FAILED"
    result["extraction_error"] = f"Unsupported input_type: {input_type}"
    return result
