"""
image_processor.py
-------------------
Orchestrates the Image Decoding Layer (`preprocessing/image_decoder.py`) and
visible Tesseract OCR extraction:
  - Pass 1: Metadata, EXIF, XMP & JPEG COM Decoder
  - Pass 2: Post-EOF Appended Payload / Polyglot Decoder
  - Pass 3: Pixel LSB Bitstream Decoder (8-bit, 9-bit `stegano` parity, 32-bit
            length header, delimiters, 2-bit LSB, Base64-in-LSB)
  - Pass 4 & 5: Bit-Plane Hidden Image Reconstruction & Contrast/Alpha OCR
  - Pass 6: Visible Tesseract OCR with quality diagnostics

Tracks source-aware segments (`Image OCR`, `Image Metadata`,
`Image Steganography (...)`) and separates extraction quality indicators from
confirmed security threats.
"""

import os
import shutil
from PIL import Image, ImageOps, ImageFilter

from preprocessing.image_decoder import (
    extract_metadata_and_exif,
    extract_post_eof_payloads,
    extract_lsb_payloads,
    extract_visual_and_bitplane_layers,
)

try:
    import pytesseract
    TESSERACT_AVAILABLE = True
except ImportError:  # pragma: no cover
    pytesseract = None
    TESSERACT_AVAILABLE = False

# Guard against decompression-bomb images
Image.MAX_IMAGE_PIXELS = 40_000_000


class ImageProcessingError(Exception):
    pass


def _resolve_tesseract_cmd() -> str | None:
    """Finds tesseract binary via TESSERACT_CMD env var, PATH, or common Windows paths."""
    env_cmd = os.environ.get("TESSERACT_CMD", "").strip()
    if env_cmd and os.path.exists(env_cmd):
        return env_cmd
    found = shutil.which("tesseract")
    if found:
        return found
    common_windows_paths = [
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Tesseract-OCR", "tesseract.exe"),
    ]
    for p in common_windows_paths:
        if p and os.path.exists(p):
            return p
    return None


def is_ocr_runtime_available() -> bool:
    return TESSERACT_AVAILABLE and (_resolve_tesseract_cmd() is not None)


def _preprocess_for_ocr(image: Image.Image) -> Image.Image:
    """Enhances image contrast, sharpness, and scale for cleaner visible OCR."""
    if image.mode in ("RGBA", "P"):
        bg = Image.new("RGB", image.size, (255, 255, 255))
        if image.mode == "P":
            image = image.convert("RGBA")
        bg.paste(image, mask=image.split()[-1] if image.mode == "RGBA" else None)
        image = bg

    gray = ImageOps.grayscale(image)
    w, h = gray.size
    if w < 900:
        scale = min(3, max(2, 900 // max(1, w)))
        gray = gray.resize((w * scale, h * scale), Image.Resampling.LANCZOS)
    gray = ImageOps.autocontrast(gray)
    gray = gray.filter(ImageFilter.SHARPEN)
    return gray


def extract_text_from_image(file_path: str) -> dict:
    """
    Validates an image and runs all Image Decoding Layer passes (Metadata/EXIF/COM,
    Post-EOF trailer, Pixel LSB bitstreams, Visual Contrast/Alpha/Bit-plane layers,
    and Visible Tesseract OCR).
    """
    try:
        with Image.open(file_path) as check_img:
            check_img.verify()
        image = Image.open(file_path)
        image.load()
    except Exception as exc:
        raise ImageProcessingError(f"Invalid or corrupted image file: {exc}") from exc

    img_format = image.format
    width, height = image.size
    extraction_warnings = []
    layout_indicators = []
    segments = []
    decoding_passes = []

    if width < 160 or height < 50:
        layout_indicators.append("poor_image_resolution")
        extraction_warnings.append(
            f"Low image resolution ({width}x{height}px) may degrade OCR text recognition."
        )

    # Pass 1: Container Metadata / EXIF / XMP / JPEG COM
    meta_entries = extract_metadata_and_exif(image, file_path=file_path)
    meta_texts = [f"{e['key']}: {e['value']}" for e in meta_entries]
    for idx, entry in enumerate(meta_entries, start=1):
        segments.append({
            "segment_id": f"img-meta-{idx}",
            "source_type": "image_metadata",
            "page_number": None,
            "source_location": f"Image Metadata ({entry['key']})",
            "extraction_method": "pil_metadata_exif",
            "ocr_confidence": None,
            "extracted_text": entry["value"],
        })
    if meta_entries:
        layout_indicators.append("embedded_metadata_present")
    decoding_passes.append({
        "pass": "Metadata / EXIF / JPEG COM",
        "status": "DATA_FOUND" if meta_entries else "CLEAR",
        "detail": f"{len(meta_entries)} metadata field(s) extracted" if meta_entries else "No readable text metadata tags",
    })

    # Pass 2 & 3: Pixel LSB Steganography + Post-EOF Trailers (independent of OCR runtime)
    steg_findings: list[dict] = []

    lsb_hits = extract_lsb_payloads(image)
    for idx, hit in enumerate(lsb_hits, start=1):
        steg_findings.append(hit)
        layout_indicators.append("lsb_steganography_payload")
        segments.append({
            "segment_id": f"img-steg-lsb-{idx}",
            "source_type": "image_steganography_lsb",
            "page_number": None,
            "source_location": f"Image Steganography ({hit['stream']})",
            "extraction_method": hit["method"],
            "ocr_confidence": None,
            "extracted_text": hit["extracted_text"],
        })
    decoding_passes.append({
        "pass": "Pixel LSB Decoder (8-bit / 9-bit Parity / 2-bit / Base64)",
        "status": "PAYLOAD_FOUND" if lsb_hits else "CLEAR",
        "detail": (
            f"Decoded {len(lsb_hits)} payload(s) from {', '.join(h['stream'] for h in lsb_hits)}"
            if lsb_hits
            else "Scanned RGB/RGBA/Planar/Single-channel/BGR bitstreams — no hidden LSB text"
        ),
    })

    eof_hits = extract_post_eof_payloads(file_path, img_format)
    for idx, hit in enumerate(eof_hits, start=1):
        steg_findings.append(hit)
        layout_indicators.append("post_eof_trailing_payload")
        segments.append({
            "segment_id": f"img-steg-eof-{idx}",
            "source_type": "image_steganography_eof",
            "page_number": None,
            "source_location": f"Image Steganography ({hit['stream']})",
            "extraction_method": hit["method"],
            "ocr_confidence": None,
            "extracted_text": hit["extracted_text"],
        })
    decoding_passes.append({
        "pass": "Post-EOF Trailer & Polyglot Decoder",
        "status": "PAYLOAD_FOUND" if eof_hits else "CLEAR",
        "detail": (
            f"Found trailing data after {img_format or 'image'} EOF ({eof_hits[0].get('byte_length', 0)} bytes)"
            if eof_hits
            else "No trailing bytes after image EOF marker"
        ),
    })

    if not TESSERACT_AVAILABLE:
        raise ImageProcessingError("pytesseract Python package is not installed.")

    cmd = _resolve_tesseract_cmd()
    if not cmd:
        if meta_texts or steg_findings:
            extraction_warnings.append(
                "Tesseract OCR binary is unavailable; visible pixels & hidden visual bit-planes could not be OCR-scanned, only metadata/LSB/EOF channels were decoded."
            )
            layout_indicators.append("ocr_unavailable_metadata_only")
            decoding_passes.append({
                "pass": "Visible OCR & Visual Bit-Plane Layers",
                "status": "SKIPPED",
                "detail": "Tesseract binary unavailable",
            })
            combined_fallback = [e["value"] for e in meta_entries] + [s["extracted_text"] for s in steg_findings]
            return {
                "extracted_text": "\n".join(combined_fallback).strip(),
                "ocr_text": "",
                "metadata_text": meta_texts,
                "metadata_entries": meta_entries,
                "steganography_detected": bool(steg_findings),
                "steganography_findings": steg_findings,
                "decoding_layer": {
                    "passes": decoding_passes,
                    "steganography_detected": bool(steg_findings),
                    "decoded_payloads": steg_findings,
                },
                "segments": segments,
                "width": width,
                "height": height,
                "format": img_format,
                "ocr_available": False,
                "ocr_used": False,
                "ocr_status": "UNAVAILABLE",
                "ocr_confidence": None,
                "extraction_status": "PARTIAL",
                "ocr_warning": extraction_warnings[-1],
                "extraction_warnings": extraction_warnings,
                "suspicious_layout_indicators": layout_indicators,
            }
        raise ImageProcessingError(
            "Tesseract OCR binary (tesseract.exe) is not installed or not on PATH. "
            "Install Tesseract OCR or set TESSERACT_CMD to enable image text extraction."
        )

    pytesseract.pytesseract.tesseract_cmd = cmd
    processed = _preprocess_for_ocr(image)

    try:
        ocr_text = pytesseract.image_to_string(processed).strip()
    except Exception as exc:
        raise ImageProcessingError(f"OCR extraction failed: {exc}") from exc

    avg_conf = None
    low_conf = False
    tiny_text = False
    try:
        data = pytesseract.image_to_data(processed, output_type=pytesseract.Output.DICT)
        confs = [
            int(c)
            for c, t in zip(data.get("conf", []), data.get("text", []))
            if str(t).strip() and str(c).lstrip("-").isdigit() and int(c) >= 0
        ]
        if not confs:
            confs = [
                int(c)
                for c in data.get("conf", [])
                if str(c).lstrip("-").isdigit() and int(c) >= 0
            ]
        heights = [int(h) for h, t in zip(data.get("height", []), data.get("text", [])) if str(t).strip()]
        if confs:
            avg_conf = round(sum(confs) / len(confs), 1)
            if avg_conf < 55:
                low_conf = True
                layout_indicators.append("low_ocr_confidence")
                extraction_warnings.append(
                    f"Low average OCR confidence ({avg_conf}%); extracted image text may contain recognition noise."
                )
        if heights and min(heights) <= 10 and max(heights) >= 24:
            tiny_text = True
            layout_indicators.append("small_text_regions_present")
    except Exception:
        pass

    if ocr_text:
        segments.insert(0, {
            "segment_id": "img-ocr-1",
            "source_type": "image_ocr",
            "page_number": None,
            "source_location": "Image OCR",
            "extraction_method": "tesseract_ocr",
            "ocr_confidence": avg_conf,
            "extracted_text": ocr_text,
        })

    decoding_passes.append({
        "pass": "Visible Tesseract OCR Layer",
        "status": "TEXT_EXTRACTED" if ocr_text else "EMPTY",
        "detail": f"{len(ocr_text)} chars (conf {avg_conf}%)" if ocr_text else "No visible text detected",
    })

    # Pass 4 & 5: Lower Bit-Plane Hidden Image & Contrast / Alpha / Tint Layers
    visual_hits = extract_visual_and_bitplane_layers(
        image, ocr_text, cmd, pytesseract_mod=pytesseract
    )
    for idx, hit in enumerate(visual_hits, start=1):
        steg_findings.append(hit)
        layout_indicators.append("hidden_visual_layer_text")
        segments.append({
            "segment_id": f"img-steg-vis-{idx}",
            "source_type": "image_steganography_visual",
            "page_number": None,
            "source_location": f"Image Steganography ({hit['stream']})",
            "extraction_method": hit["method"],
            "ocr_confidence": hit.get("ocr_confidence"),
            "extracted_text": hit["extracted_text"],
        })
    decoding_passes.append({
        "pass": "Visual Contrast / Alpha / 4-Bit & Bit-Plane Image Decoder",
        "status": "PAYLOAD_FOUND" if visual_hits else "CLEAR",
        "detail": (
            f"Decoded {len(visual_hits)} hidden visual layer(s): {', '.join(h['stream'] for h in visual_hits)}"
            if visual_hits
            else "No near-white, pale-tint, alpha, or coherent bit-plane hidden images found"
        ),
    })

    if low_conf:
        ocr_status = "LOW_CONFIDENCE"
        extraction_status = "PARTIAL"
    else:
        ocr_status = "SUCCESS"
        extraction_status = "COMPLETE"

    combined_parts = []
    if ocr_text:
        combined_parts.append(ocr_text)
    if meta_entries:
        combined_parts.extend(e["value"] for e in meta_entries)
    if steg_findings:
        combined_parts.extend(s["extracted_text"] for s in steg_findings)

    return {
        "extracted_text": "\n".join(combined_parts).strip(),
        "ocr_text": ocr_text,
        "metadata_text": meta_texts,
        "metadata_entries": meta_entries,
        "steganography_detected": bool(steg_findings),
        "steganography_findings": steg_findings,
        "decoding_layer": {
            "passes": decoding_passes,
            "steganography_detected": bool(steg_findings),
            "decoded_payloads": steg_findings,
        },
        "segments": segments,
        "width": width,
        "height": height,
        "format": img_format,
        "ocr_available": True,
        "ocr_used": True,
        "ocr_status": ocr_status,
        "ocr_confidence": avg_conf,
        "low_ocr_confidence": low_conf,
        "small_text_regions": tiny_text,
        "extraction_status": extraction_status,
        "ocr_warning": extraction_warnings[0] if extraction_warnings else None,
        "extraction_warnings": extraction_warnings,
        "suspicious_layout_indicators": layout_indicators,
    }
