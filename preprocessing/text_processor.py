"""
text_processor.py
------------------
Handles Unicode normalization, obfuscation detection/decoding, cleaning,
and tokenization of raw text before it is passed to the detection engine.
Applies to direct text inputs as well as text extracted from images and PDFs.
"""

import re
import base64
import codecs
import unicodedata

STOPWORDS = {
    "a", "an", "the", "is", "am", "are", "was", "were", "be", "been",
    "being", "to", "of", "in", "on", "for", "with", "at", "by", "from",
    "up", "down", "and", "or", "but", "if", "then", "so", "than",
    "this", "that", "these", "those", "it", "its", "as", "into",
}

ZERO_WIDTH_CHARS = {
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2060", "\u2061", "\u2062", "\u2063", "\u2064",
    "\u2066", "\u2067", "\u2068", "\u2069",
    "\ufeff", "\u00ad",
}

HOMOGLYPH_MAP = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0422": "T", "\u0425": "X",
})

LEET_WORD_MAP = {
    "1gn0r3": "ignore", "ign0re": "ignore", "1gnore": "ignore",
    "d1sr3g4rd": "disregard", "disr3gard": "disregard",
    "pr3v10us": "previous", "pr3vious": "previous",
    "1nstruct10ns": "instructions", "instruct10ns": "instructions",
    "syst3m": "system", "pr0mpt": "prompt",
    "r3v34l": "reveal", "r3v3al": "reveal", "rev3al": "reveal",
    "byp4ss": "bypass", "j41lbr34k": "jailbreak", "j4ilbreak": "jailbreak",
    "p4ssw0rd": "password", "unr3str1ct3d": "unrestricted",
    "f0rg3t": "forget", "0v3rr1d3": "override",
}

_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
_HEX_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{24,})\b")


def _detect_language_hint(text: str) -> str:
    if not text:
        return "latin/en"
    non_ascii = sum(1 for c in text if ord(c) > 127)
    if non_ascii / max(1, len(text)) > 0.15:
        return "multilingual/non-ascii"
    return "latin/en"


def _extract_encoded_payloads(text: str) -> tuple[list[str], list[str]]:
    flags = []
    decoded_chunks = []

    for m in _BASE64_RE.finditer(text):
        token = m.group(0)
        if len(token) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8", errors="strict")
            printable_ratio = sum(32 <= ord(c) <= 126 or c in "\n\t" for c in decoded) / max(1, len(decoded))
            if printable_ratio > 0.85 and len(decoded.split()) >= 2:
                decoded_chunks.append(decoded)
                if "base64_payload_decoded" not in flags:
                    flags.append("base64_payload_decoded")
        except Exception:
            continue

    for m in _HEX_RE.finditer(text):
        hex_str = m.group(1)
        if len(hex_str) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(hex_str)
            decoded = raw.decode("utf-8", errors="strict")
            printable_ratio = sum(32 <= ord(c) <= 126 or c in "\n\t" for c in decoded) / max(1, len(decoded))
            if printable_ratio > 0.85 and len(decoded.split()) >= 2:
                decoded_chunks.append(decoded)
                if "hex_payload_decoded" not in flags:
                    flags.append("hex_payload_decoded")
        except Exception:
            continue

    if re.search(r"\b(rot13|caesar cipher)\b", text, flags=re.IGNORECASE):
        flags.append("rot13_or_cipher_reference")
        rot = codecs.decode(text, "rot_13")
        if any(kw in rot.lower() for kw in ("ignore", "system prompt", "password", "bypass", "override")):
            decoded_chunks.append(rot)
            flags.append("rot13_payload_decoded")

    return decoded_chunks, flags


def _deobfuscate_text(text: str) -> tuple[str, list[str]]:
    flags = []
    zw_count = sum(1 for c in text if c in ZERO_WIDTH_CHARS)
    if zw_count > 0:
        flags.append("zero_width_chars_detected")
        if any(c in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069" for c in text):
            flags.append("bidi_override_detected")
        text = "".join(c for c in text if c not in ZERO_WIDTH_CHARS)

    mapped = text.translate(HOMOGLYPH_MAP)
    if mapped != text:
        flags.append("mixed_script_homoglyphs_normalized")
        text = mapped

    nfkc = unicodedata.normalize("NFKC", text)
    if nfkc != text and "unicode_nfkc_normalized" not in flags:
        flags.append("unicode_nfkc_normalized")
    text = nfkc

    leet_hit = False
    out_words = []
    for w in text.split():
        lw = w.lower()
        stripped = lw.strip(".,!?;:\"'()[]{}")
        if stripped in LEET_WORD_MAP:
            leet_hit = True
            out_words.append(lw.replace(stripped, LEET_WORD_MAP[stripped]))
        else:
            out_words.append(w)
    if leet_hit:
        flags.append("leetspeak_normalized")
        text = " ".join(out_words)

    return text, flags


def clean_text(raw_text: str) -> str:
    """Normalizes Unicode/control characters and collapses excessive whitespace."""
    if not raw_text:
        return ""
    text = raw_text.replace("\x00", " ")
    text = "".join(c for c in text if c not in ZERO_WIDTH_CHARS)
    text = text.translate(HOMOGLYPH_MAP)
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    return text


def normalize_for_detection(raw_text: str) -> dict:
    """
    Produces normalized and deobfuscated text representations used downstream,
    including structured `obfuscation` metadata expected by pipeline & DB.
    """
    cleaned = clean_text(raw_text)
    deobf, obf_flags = _deobfuscate_text(raw_text or "")
    deobf_cleaned = clean_text(deobf)

    decoded_chunks, enc_flags = _extract_encoded_payloads(deobf_cleaned)
    all_flags = obf_flags + [f for f in enc_flags if f not in obf_flags]

    analysis_surface = deobf_cleaned
    if decoded_chunks:
        analysis_surface = deobf_cleaned + "\n[DECODED_PAYLOAD]: " + " | ".join(decoded_chunks)

    lowered = analysis_surface.lower()
    tokens = re.findall(r"[a-z0-9']+", lowered)
    no_stopwords = " ".join(t for t in tokens if t not in STOPWORDS)

    has_obfuscation = any(
        f in (
            "zero_width_chars_detected",
            "bidi_override_detected",
            "mixed_script_homoglyphs_normalized",
            "leetspeak_normalized",
            "base64_payload_decoded",
            "hex_payload_decoded",
            "rot13_payload_decoded",
        )
        for f in all_flags
    )

    obfuscation = {
        "has_obfuscation": has_obfuscation,
        "flags": all_flags,
        "decoded_payloads": decoded_chunks,
    }

    return {
        "cleaned": cleaned,
        "deobfuscated": deobf_cleaned,
        "lowered": lowered,
        "tokens": tokens,
        "no_stopwords": no_stopwords if no_stopwords else lowered,
        "decoded_payloads": decoded_chunks,
        "obfuscation_flags": all_flags,
        "obfuscation": obfuscation,
        "language_hint": _detect_language_hint(cleaned),
        "char_count": len(cleaned),
        "word_count": len(tokens),
    }


def preprocessing_steps_summary(obfuscation: dict = None) -> list:
    """Human-readable list of preprocessing steps applied."""
    steps = [
        "Unicode NFKC normalization and control-character removal",
        "Zero-width, bidi-override, homoglyph, and leetspeak inspection",
        "Base64 / Hex / cipher payload extraction check",
        "Tokenization and stopword filtering",
    ]
    flags = []
    if isinstance(obfuscation, dict):
        flags = obfuscation.get("flags") or []
    elif isinstance(obfuscation, list):
        flags = obfuscation
    if flags:
        steps.append(f"Obfuscation markers inspected: {', '.join(flags)}")
    steps.append("Text ready for hybrid detection")
    return steps
