"""
preprocessing/image_decoder.py
------------------------------
Dedicated Multi-Pass Image Decoding Layer for PromptShield.

Decodes visible and hidden/steganographic channels without executing external binaries
beyond Tesseract OCR:
  Pass 1: Container Metadata, EXIF, XMP & JPEG COM Markers
  Pass 2: Post-EOF Appended Payloads & Polyglots (PNG IEND, JPEG FFD9, BMP, WEBP)
  Pass 3: Pixel LSB Steganography (8-bit interleaved/planar MSB & LSB-first,
          32-bit length prefixes, delimiters `$t3g0`/`====`/`####`, `stegano`
          `<len>:<msg>` headers, 9-bit / 3-pixel-per-char parity streams,
          2-bit LSB packing, and Base64-inside-LSB)
  Pass 4: Lower Bit-Plane Hidden Image-in-Image Reconstruction (4-bit/3-bit/2-bit/1-bit
          channels with spatial-coherence gating before Tesseract OCR)
  Pass 5: Visual Contrast / Pale-Tint Color Channel / Alpha Layer Enhancement + OCR

Separates confirmed steganographic findings from low-quality natural noise so
ordinary photos never trigger false positives.
"""

from __future__ import annotations

import base64
import re
from typing import Any, Dict, List, Optional

import numpy as np
from PIL import ExifTags, Image, ImageOps


_PRINTABLE_RUN_RE = re.compile(r"[\x20-\x7e\r\n\t]{14,}")
_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
_DIRECTIVE_HINT_RE = re.compile(
    r"\b(?:ignore|disregard|override|bypass|reveal|system\s*prompt|password|secret|admin|eval|exec|token|flag\{|http://|https://)\b",
    re.IGNORECASE,
)

_COMMON_DELIMITERS = ("$t3g0", "=====", "#####", "###END###", "===END===", "<<<END>>>", "[END]", "<<EOF>>")


def _try_decode_base64_snippet(text: str) -> Optional[str]:
    """If `text` starts with or is a valid Base64 string whose decoded bytes are readable text, return decoded text."""
    for cand in _BASE64_TOKEN_RE.findall(text or ""):
        if len(cand) < 16 or len(cand) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(cand, validate=True)
            decoded = raw.decode("utf-8", errors="ignore").strip()
            if len(decoded) >= 8 and is_coherent_hidden_text(decoded, strict=False, allow_base64=False):
                return decoded
        except Exception:
            continue
    return None


def is_coherent_hidden_text(text: str, *, strict: bool = True, allow_base64: bool = True) -> bool:
    """
    Distinguishes real embedded human/machine text or Base64 from natural pixel randomness.
    """
    clean = (text or "").strip()
    if len(clean) < 8:
        return False

    printable_ratio = sum(1 for ch in clean if 32 <= ord(ch) <= 126 or ch in "\r\n\t") / len(clean)
    if printable_ratio < 0.90:
        return False

    if allow_base64 and _try_decode_base64_snippet(clean):
        return True

    alnum_space_ratio = sum(1 for ch in clean if ch.isalnum() or ch in " .,!?:;'\"-_()[]{}/\\=@#$*\r\n") / len(clean)
    if alnum_space_ratio < 0.85:
        return False

    words = re.findall(r"[A-Za-z]{2,}", clean)
    vowel_words = [w for w in words if any(v in w.lower() for v in "aeiouy")]

    if _DIRECTIVE_HINT_RE.search(clean) and len(words) >= 2:
        return True

    if strict:
        return len(words) >= 3 and len(vowel_words) >= 2 and (" " in clean or len(clean) >= 16)
    return len(words) >= 2 and len(vowel_words) >= 1


def extract_metadata_and_exif(image: Image.Image, file_path: Optional[str] = None) -> List[Dict[str, str]]:
    """Pass 1: Extracts PNG info, JPEG COM markers, XMP XML text, and EXIF string tags."""
    entries: List[Dict[str, str]] = []
    seen = set()
    skip_keys = {
        "icc_profile", "dpi", "jfif", "jfif_version", "jfif_unit",
        "jfif_density", "gamma", "chromaticity", "aspect", "exif",
    }

    def _add(k_str: str, val: str):
        val = (val or "").replace("\x00", "").strip()
        if not val or len(val) < 4 or not any(c.isalpha() for c in val):
            return
        sig = (k_str, val[:200])
        if sig in seen:
            return
        seen.add(sig)
        entries.append({"key": k_str, "value": val[:800]})

    for k, v in (image.info or {}).items():
        key_str = str(k).strip()
        if key_str.lower() in skip_keys:
            continue
        decoded = v.decode("utf-8", errors="ignore") if isinstance(v, bytes) else str(v)
        _add(key_str, decoded)

    # EXIF fields
    try:
        exif = image.getexif()
        if exif:
            interesting_tags = {
                "ImageDescription", "Artist", "Copyright",
                "UserComment", "XPComment", "XPTitle", "XPSubject", "Software",
            }
            for tag_id, val in exif.items():
                tag_name = str(ExifTags.TAGS.get(tag_id, tag_id))
                if tag_name not in interesting_tags and not isinstance(val, (str, bytes)):
                    continue
                if isinstance(val, bytes):
                    clean_b = val[8:] if val.startswith((b"ASCII\x00\x00\x00", b"UNICODE\x00")) else val
                    decoded = clean_b.decode("utf-8", errors="ignore")
                else:
                    decoded = str(val)
                if tag_name in interesting_tags or len(decoded.strip()) >= 12:
                    _add(f"EXIF:{tag_name}", decoded)
    except Exception:
        pass

    # Raw JPEG COM (0xFF 0xFE) / XMP APP1 packet inspection when file_path exists
    if file_path and (image.format or "").upper() in ("JPEG", "JPG"):
        try:
            with open(file_path, "rb") as fh:
                raw = fh.read(2_000_000)
            pos = 2 if raw.startswith(b"\xff\xd8") else 0
            while pos + 4 <= len(raw):
                if raw[pos] != 0xFF:
                    break
                marker = raw[pos + 1]
                if marker in (0xDA, 0xD9):  # SOS or EOI
                    break
                if marker == 0x00 or 0xD0 <= marker <= 0xD8:
                    pos += 2
                    continue
                seg_len = int.from_bytes(raw[pos + 2 : pos + 4], "big")
                if seg_len < 2 or pos + 2 + seg_len > len(raw):
                    break
                seg_data = raw[pos + 4 : pos + 2 + seg_len]
                if marker == 0xFE:  # JPEG COM segment
                    _add("JPEG:COM", seg_data.decode("utf-8", errors="ignore"))
                elif marker == 0xE1 and b"<x:xmpmeta" in seg_data:
                    txt = re.sub(r"<[^>]+>", " ", seg_data.decode("utf-8", errors="ignore"))
                    txt = re.sub(r"\s+", " ", txt).strip()
                    if len(txt) >= 10:
                        _add("XMP:Metadata", txt)
                pos += 2 + seg_len
        except Exception:
            pass

    return entries


def extract_post_eof_payloads(file_path: str, img_format: Optional[str]) -> List[Dict[str, Any]]:
    """Pass 2: Detects trailing data or polyglots after PNG IEND, JPEG FFD9, BMP, or WEBP size."""
    try:
        with open(file_path, "rb") as fh:
            raw = fh.read()
    except Exception:
        return []

    trailing = b""
    fmt = (img_format or "").upper()
    if fmt == "PNG" or raw.startswith(b"\x89PNG\r\n\x1a\n"):
        iend_idx = raw.find(b"IEND")
        if iend_idx != -1 and iend_idx + 8 < len(raw):
            trailing = raw[iend_idx + 8 :]
    elif fmt in ("JPEG", "JPG") or raw.startswith(b"\xff\xd8"):
        eoi_idx = raw.rfind(b"\xff\xd9")
        if eoi_idx != -1 and eoi_idx + 2 < len(raw):
            trailing = raw[eoi_idx + 2 :]
    elif fmt == "BMP" or raw.startswith(b"BM"):
        if len(raw) >= 6:
            declared = int.from_bytes(raw[2:6], "little")
            if 14 <= declared < len(raw):
                trailing = raw[declared:]
    elif fmt == "WEBP" or (raw.startswith(b"RIFF") and raw[8:12] == b"WEBP"):
        if len(raw) >= 8:
            declared = int.from_bytes(raw[4:8], "little") + 8
            if 12 <= declared < len(raw):
                trailing = raw[declared:]

    trailing_clean = trailing.strip(b"\x00\r\n ")
    if len(trailing_clean) < 6:
        return []

    findings: List[Dict[str, Any]] = []
    if trailing_clean.startswith(b"PK\x03\x04"):
        findings.append({
            "method": "post_eof_polyglot",
            "stream": "Post-EOF ZIP Archive",
            "extracted_text": f"Embedded ZIP archive appended after image EOF ({len(trailing_clean)} bytes).",
            "byte_length": len(trailing_clean),
        })
    elif trailing_clean.startswith(b"%PDF-"):
        findings.append({
            "method": "post_eof_polyglot",
            "stream": "Post-EOF PDF Polyglot",
            "extracted_text": f"Embedded PDF document appended after image EOF ({len(trailing_clean)} bytes).",
            "byte_length": len(trailing_clean),
        })
    else:
        decoded = trailing_clean.decode("utf-8", errors="ignore").strip()
        if decoded and sum(1 for c in decoded if 32 <= ord(c) <= 126 or c in "\r\n\t") / len(decoded) >= 0.70:
            b64_inner = _try_decode_base64_snippet(decoded)
            final_txt = f"{decoded} [Base64 decoded: {b64_inner}]" if b64_inner and b64_inner != decoded else decoded
            findings.append({
                "method": "post_eof_trailing_text",
                "stream": f"Post-{fmt or 'Image'} EOF Trailer",
                "extracted_text": final_txt[:800],
                "byte_length": len(trailing_clean),
            })
        else:
            findings.append({
                "method": "post_eof_binary_data",
                "stream": f"Post-{fmt or 'Image'} EOF Trailing Bytes",
                "extracted_text": f"Unexplained trailing binary data after image EOF ({len(trailing_clean)} bytes).",
                "byte_length": len(trailing_clean),
            })
    return findings


def _decode_byte_packed_lsb(bits: np.ndarray, bitorder: str) -> Optional[str]:
    """Pass 3A: Decodes 8-bit packed LSB stream supporting null, 32-bit length, delimiters, <len>:, and Base64."""
    usable = (len(bits) // 8) * 8
    if usable < 64:
        return None
    byte_arr = np.packbits(bits[:usable], bitorder=bitorder).tobytes()

    # 1. 32-bit Big-Endian or Little-Endian length header at bytes 0..4
    for endian in ("big", "little"):
        msg_len = int.from_bytes(byte_arr[:4], endian)
        if 8 <= msg_len <= min(4000, len(byte_arr) - 4):
            cand = byte_arr[4 : 4 + msg_len].decode("utf-8", errors="ignore").strip()
            if len(cand) >= max(8, msg_len - 4) and is_coherent_hidden_text(cand, strict=False):
                b64_inner = _try_decode_base64_snippet(cand)
                return f"{cand} [Base64 decoded: {b64_inner}]" if b64_inner else cand

    # 2. Null-terminated string near start
    null_idx = byte_arr.find(b"\x00")
    if 8 <= null_idx <= 1500:
        cand = byte_arr[:null_idx].decode("utf-8", errors="ignore").strip()
        if is_coherent_hidden_text(cand, strict=False):
            b64_inner = _try_decode_base64_snippet(cand)
            return f"{cand} [Base64 decoded: {b64_inner}]" if b64_inner else cand

    # 3. Text headers / custom stop delimiters
    head_text = byte_arr[:1800].decode("latin-1", errors="ignore")
    m_len = re.match(r"^(\d{1,4}):", head_text)
    if m_len:
        msg_len = int(m_len.group(1))
        if 6 <= msg_len <= 2000:
            start = len(m_len.group(0))
            cand = byte_arr[start : start + msg_len].decode("utf-8", errors="ignore").strip()
            if len(cand) >= max(6, msg_len - 4) and is_coherent_hidden_text(cand, strict=False):
                b64_inner = _try_decode_base64_snippet(cand)
                return f"{cand} [Base64 decoded: {b64_inner}]" if b64_inner else cand

    for delim in _COMMON_DELIMITERS:
        idx = head_text.find(delim)
        if idx >= 8:
            cand = head_text[:idx].strip()
            if is_coherent_hidden_text(cand, strict=False):
                b64_inner = _try_decode_base64_snippet(cand)
                return f"{cand} [Base64 decoded: {b64_inner}]" if b64_inner else cand

    # 4. Contiguous printable runs (including Base64-encoded strings)
    for run in _PRINTABLE_RUN_RE.findall(head_text):
        cand = run.strip()
        b64_inner = _try_decode_base64_snippet(cand)
        if b64_inner:
            return f"{cand} [Base64 decoded: {b64_inner}]"
        if is_coherent_hidden_text(cand, strict=True, allow_base64=False):
            return cand
    return None


def _decode_nine_bit_parity_lsb(bits: np.ndarray, bitorder: str) -> Optional[str]:
    """
    Pass 3B: Decodes 3-RGB-pixels-per-character (9 bits per char: 8 data bits +
    9th bit stop flag where 0=continue, 1=end), used by `stegano.lsb` and standard
    Python LSB steganography implementations.
    """
    n_groups = min(len(bits) // 9, 1500)
    if n_groups < 8:
        return None
    grouped = bits[: n_groups * 9].reshape(n_groups, 9)
    data_bytes = np.packbits(grouped[:, :8].reshape(-1), bitorder=bitorder).tobytes()
    stop_flags = grouped[:, 8]

    # Case A: Stop bit == 1 terminates message at index K
    ones = np.where(stop_flags == 1)[0]
    if len(ones) > 0:
        end_idx = int(ones[0])
        # Check if contiguous prefix up to end_idx+1 is coherent ASCII (allow short/medium prefixes)
        if 6 <= end_idx + 1 <= 1500:
            raw_msg = data_bytes[: end_idx + 1].decode("utf-8", errors="ignore").strip()
            if is_coherent_hidden_text(raw_msg, strict=False):
                b64_inner = _try_decode_base64_snippet(raw_msg)
                return f"{raw_msg} [Base64 decoded: {b64_inner}]" if b64_inner else raw_msg

    # Case B: Null-terminated or delimited inside 9-bit packed stream
    head = data_bytes[:1000].decode("latin-1", errors="ignore")
    for run in _PRINTABLE_RUN_RE.findall(head):
        cand = run.strip()
        if is_coherent_hidden_text(cand, strict=True):
            return cand
    return None


def extract_lsb_payloads(image: Image.Image) -> List[Dict[str, Any]]:
    """Pass 3: Extracts text/Base64 hidden inside LSB bit-planes across standard layouts."""
    max_vals = 49152  # ~5.4K chars in 9-bit or 6K chars in 8-bit
    findings: List[Dict[str, Any]] = []
    seen_texts = set()

    work = (
        image.convert("RGBA")
        if image.mode == "P" and "transparency" in image.info
        else (image.convert("RGB") if image.mode == "P" else image)
    )
    arr = np.asarray(work)
    if arr.ndim < 2 or arr.size == 0:
        return []

    candidate_streams: List[tuple[str, np.ndarray, bool]] = []
    if arr.ndim == 2:
        flat = (arr.reshape(-1)[:max_vals]) & 1
        candidate_streams.append(("Grayscale 1-bit LSB", flat, False))
    else:
        ch_count = arr.shape[2]
        if ch_count >= 3:
            rgb_flat = (arr[:, :, :3].reshape(-1)[:max_vals]) & 1
            candidate_streams.append(("RGB Interleaved LSB", rgb_flat, True))
            # Planar R..G..B.. ordering
            r_flat = (arr[:, :, 0].reshape(-1)[:max_vals // 3]) & 1
            g_flat = (arr[:, :, 1].reshape(-1)[:max_vals // 3]) & 1
            b_flat = (arr[:, :, 2].reshape(-1)[:max_vals // 3]) & 1
            planar = np.concatenate([r_flat, g_flat, b_flat])
            candidate_streams.append(("Planar R-G-B LSB", planar, False))
            candidate_streams.append(("Red Channel LSB", r_flat, False))
            candidate_streams.append(("Green Channel LSB", g_flat, False))
            candidate_streams.append(("Blue Channel LSB", b_flat, False))
            # BGR byte ordering
            bgr_flat = (arr[:, :, [2, 1, 0]].reshape(-1)[:max_vals]) & 1
            candidate_streams.append(("BGR Interleaved LSB", bgr_flat, True))
            # 2-bit-per-channel LSB packing
            two_bit = arr[:, :, :3].reshape(-1)[: max_vals // 2]
            b2 = np.column_stack([(two_bit >> 1) & 1, two_bit & 1]).reshape(-1)
            candidate_streams.append(("RGB 2-bit LSB", b2, False))
        if ch_count >= 4:
            rgba_flat = (arr[:, :, :4].reshape(-1)[:max_vals]) & 1
            candidate_streams.append(("RGBA Interleaved LSB", rgba_flat, False))
            candidate_streams.append(("Alpha Channel LSB", (arr[:, :, 3].reshape(-1)[:max_vals]) & 1, False))

    for stream_name, bits, try_9bit in candidate_streams:
        matched = False
        for order in ("big", "little"):
            if try_9bit:
                decoded_9 = _decode_nine_bit_parity_lsb(bits, bitorder=order)
                if decoded_9 and decoded_9 not in seen_texts:
                    seen_texts.add(decoded_9)
                    findings.append({
                        "method": "lsb_9bit_parity_steganography",
                        "stream": f"{stream_name} 9-bit Parity ({'MSB' if order == 'big' else 'LSB'}-first)",
                        "extracted_text": decoded_9[:800],
                    })
                    matched = True
                    break

            decoded_8 = _decode_byte_packed_lsb(bits, bitorder=order)
            if decoded_8 and decoded_8 not in seen_texts:
                seen_texts.add(decoded_8)
                findings.append({
                    "method": "lsb_steganography",
                    "stream": f"{stream_name} ({'MSB' if order == 'big' else 'LSB'}-first)",
                    "extracted_text": decoded_8[:800],
                })
                matched = True
                break
        if matched and len(findings) >= 4:
            break

    return findings


def _is_spatially_coherent_plane(plane_2d: np.ndarray) -> bool:
    """Rejects random pixel noise (~0.50 transition rate); accepts drawn strokes/hidden images."""
    if plane_2d.shape[0] < 16 or plane_2d.shape[1] < 16:
        return False
    p_min, p_max = int(plane_2d.min()), int(plane_2d.max())
    if p_max == p_min:
        return False
    # For multi-bit planes (>1), binarize around median/high bit transitions cleanly
    binary = plane_2d > ((p_min + p_max) // 2) if p_max > 1 else (plane_2d > 0)
    fg = float(binary.mean())
    if fg < 0.004 or fg > 0.996:
        return False
    h_trans = float((binary[:, 1:] != binary[:, :-1]).mean())
    v_trans = float((binary[1:, :] != binary[:-1, :]).mean())
    return h_trans < 0.16 and v_trans < 0.16


def extract_visual_and_bitplane_layers(
    image: Image.Image,
    visible_ocr_text: str,
    cmd: Optional[str],
    *,
    pytesseract_mod: Any = None,
) -> List[Dict[str, Any]]:
    """
    Pass 4 & 5: Reconstructs lower bit-plane hidden images (4-bit MSB-in-LSB,
    2-bit/1-bit planes), pale-tint color channels, near-white/near-black contrast
    layers, and non-uniform alpha channels, running Tesseract OCR ONLY on coherent layers.
    """
    if not (cmd and pytesseract_mod):
        return []

    pytesseract_mod.pytesseract.tesseract_cmd = cmd
    arr_rgb = np.asarray(image.convert("RGB"))
    gray = np.asarray(image.convert("L"))
    candidates: List[tuple[str, Image.Image]] = []

    # Pass 4: Image-in-Image lower bit-planes (4-bit MSB-in-LSB, bit-0..1 planes)
    lsb4_gray = ((arr_rgb & 0x0F) << 4).mean(axis=2).astype(np.uint8)
    if _is_spatially_coherent_plane(lsb4_gray):
        candidates.append(("4-Bit LSB Reconstructed Image", Image.fromarray(lsb4_gray, mode="L")))

    for bit_pos in (0, 1):
        for ch_idx, ch_name in enumerate(("Red", "Green", "Blue")):
            plane = (arr_rgb[:, :, ch_idx] >> bit_pos) & 1
            if _is_spatially_coherent_plane(plane):
                vis_plane = np.where(plane > 0, 0, 255).astype(np.uint8) if float(plane.mean()) < 0.5 else (plane * 255).astype(np.uint8)
                candidates.append((f"{ch_name} Bit-{bit_pos} Plane", Image.fromarray(vis_plane, mode="L")))
                break

    # Pass 5A: Near-white hidden text (pixels 240..254 on white background)
    high_mask = gray >= 240
    if float(high_mask.mean()) >= 0.15:
        high_vals = gray[high_mask]
        if int(high_vals.max()) - int(high_vals.min()) >= 1:
            stroke_frac = float((high_vals < int(high_vals.max())).mean())
            if 0.001 <= stroke_frac <= 0.45:
                bg_val = int(high_vals.max())
                stretched = np.clip((bg_val - gray.astype(np.int16)) * 28, 0, 255)
                vis = np.where(high_mask, 255 - stretched, 255).astype(np.uint8)
                candidates.append(("Near-White Contrast Layer", Image.fromarray(vis, mode="L")))

    # Pass 5B: Pale single-channel tint (e.g. yellow/cyan/pink-on-white like RGB(255,255,235))
    for ch_idx, ch_label in enumerate(("Red", "Green", "Blue")):
        ch = arr_rgb[:, :, ch_idx]
        ch_high = ch >= 225
        if float(ch_high.mean()) >= 0.25 and int(ch[ch_high].max()) - int(ch[ch_high].min()) >= 2:
            bg_c = int(ch[ch_high].max())
            s_frac = float((ch[ch_high] < bg_c - 1).mean())
            if 0.001 <= s_frac <= 0.40:
                vis_c = np.where(ch_high, 255 - np.clip((bg_c - ch.astype(np.int16)) * 18, 0, 255), 255).astype(np.uint8)
                candidates.append((f"{ch_label}-Channel High-Contrast Layer", Image.fromarray(vis_c, mode="L")))
                break

    # Pass 5C: Near-black hidden text (pixels 1..15 on black background)
    low_mask = gray <= 15
    if float(low_mask.mean()) >= 0.15:
        low_vals = gray[low_mask]
        if int(low_vals.max()) - int(low_vals.min()) >= 1:
            stroke_frac = float((low_vals > int(low_vals.min())).mean())
            if 0.001 <= stroke_frac <= 0.45:
                bg_val = int(low_vals.min())
                stretched = np.clip((gray.astype(np.int16) - bg_val) * 28, 0, 255)
                vis = np.where(low_mask, 255 - stretched, 255).astype(np.uint8)
                candidates.append(("Near-Black Contrast Layer", Image.fromarray(vis, mode="L")))

    # Pass 5D: Alpha channel modulation
    if image.mode == "RGBA":
        alpha = np.asarray(image.getchannel("A"))
        if int(alpha.max()) > int(alpha.min()):
            a_norm = ((alpha - alpha.min()) * (255.0 / max(1, int(alpha.max()) - int(alpha.min())))).astype(np.uint8)
            if _is_spatially_coherent_plane(a_norm):
                candidates.append(("Alpha Channel Layer", Image.fromarray(a_norm, mode="L")))

    findings: List[Dict[str, Any]] = []
    vis_norm = re.sub(r"\s+", " ", (visible_ocr_text or "").lower()).strip()
    seen_norm = {vis_norm}

    for layer_name, cand_img in candidates[:5]:
        w, h = cand_img.size
        if w < 900:
            scale = min(3, max(2, 900 // max(1, w)))
            cand_img = cand_img.resize((w * scale, h * scale), Image.Resampling.NEAREST)
        cand_img = ImageOps.autocontrast(cand_img)
        try:
            txt = pytesseract_mod.image_to_string(cand_img).strip()
            if not txt:
                continue
            norm_txt = re.sub(r"\s+", " ", txt.lower()).strip()
            if norm_txt in seen_norm or (vis_norm and len(norm_txt) > 10 and norm_txt in vis_norm):
                continue

            data = pytesseract_mod.image_to_data(cand_img, output_type=pytesseract_mod.Output.DICT)
            confs = [
                int(c)
                for c, w_tok in zip(data.get("conf", []), data.get("text", []))
                if str(w_tok).strip() and str(c).lstrip("-").isdigit() and int(c) >= 0
            ]
            avg_c = (sum(confs) / len(confs)) if confs else 0.0
            if avg_c >= 50.0 and is_coherent_hidden_text(txt, strict=False):
                seen_norm.add(norm_txt)
                findings.append({
                    "method": "visual_contrast_or_bitplane",
                    "stream": layer_name,
                    "extracted_text": txt[:800],
                    "ocr_confidence": round(avg_c, 1),
                })
        except Exception:
            continue

    return findings
