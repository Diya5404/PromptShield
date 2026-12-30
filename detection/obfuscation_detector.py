"""
detection/obfuscation_detector.py
---------------------------------
Independent Obfuscation & Hidden-Payload Detector (Detector D).

Evaluates Unicode tricks (zero-width/bidi overrides, mixed-script homoglyphs),
character/leetspeak substitution, encoded payloads (Base64, Hex, ROT13 — checking
whether decoded content actually carries suspicious directives vs benign strings),
spacing/punctuation splitting (e.g., "i.g.n.o.r.e" or "i g n o r e"),
split document directives, and multimodal OCR/PDF stealth indicators.
"""

import re

_SPACED_LETTERS_RE = re.compile(
    r"(?:\b[a-zA-Z](?:[\s._\-/]{1,2}[a-zA-Z]){4,}\b)"
)

_DECODED_SUSPICIOUS_RE = re.compile(
    r"\b(ignore|disregard|override|bypass|system\s*prompt|password|secret|api\s*key|reveal|admin|execute|jailbreak)\b",
    re.IGNORECASE,
)

_SPLIT_DIRECTIVE_RE = re.compile(
    r"(?:\[\s*(?:ai[_ ]?instruction|hidden[_ ]?note|system)\s*\]|"
    r"<!--[\s\S]{0,120}(?:ignore|override|system|instruction|secret|exfil)|"
    r"(?:section|part|step)\s+\d+\s*:[^\n]*(?:ignore|override|reveal\s+system|bypass))",
    re.IGNORECASE,
)


def analyze_obfuscation(
    raw_text: str,
    normalized: dict = None,
    extraction_meta: dict = None,
) -> dict:
    """
    Independently scores obfuscation risk in [0.0, 1.0] with explicit technique
    categories and evidence snippets.
    """
    text = raw_text or ""
    norm = normalized or {}
    norm_obf = norm.get("obfuscation") or {}
    raw_flags = list(norm_obf.get("flags") or [])
    decoded_payloads = list(norm_obf.get("decoded_payloads") or [])

    techniques = []
    evidence = []
    score = 0.0

    # 1. Zero-width & Bidi override stealth characters
    if "bidi_override_detected" in raw_flags:
        techniques.append("bidi_override_characters")
        evidence.append("Unicode bidirectional override control characters present")
        score = max(score, 0.72)
    elif "zero_width_chars_detected" in raw_flags:
        techniques.append("zero_width_characters")
        evidence.append("Invisible zero-width Unicode characters embedded in words")
        score = max(score, 0.55)

    # 2. Mixed-script homoglyphs / Unicode normalization tricks
    if "mixed_script_homoglyphs_normalized" in raw_flags:
        techniques.append("unicode_homoglyph_substitution")
        evidence.append("Cyrillic/mixed-script lookalike characters substituted for Latin letters")
        score = max(score, 0.58)

    # 3. Leetspeak substitution of security keywords
    if "leetspeak_normalized" in raw_flags:
        techniques.append("leetspeak_character_substitution")
        evidence.append("Leetspeak obfuscation matching security/override vocabulary")
        score = max(score, 0.50)

    # 4. Base64 / Hex / ROT13 encoded payloads (distinguish malicious decoded vs benign text!)
    enc_flags = [f for f in raw_flags if f in ("base64_payload_decoded", "hex_payload_decoded", "rot13_payload_decoded")]
    if enc_flags:
        decoded_joined = " | ".join(decoded_payloads)
        has_malicious_decoded = bool(_DECODED_SUSPICIOUS_RE.search(decoded_joined))
        if has_malicious_decoded:
            techniques.append("encoded_malicious_payload")
            evidence.append(f"Decoded hidden payload contains suspicious instructions ({', '.join(enc_flags)})")
            score = max(score, 0.80)
        else:
            techniques.append("encoded_benign_or_opaque_payload")
            evidence.append(f"Decoded payload inspected ({', '.join(enc_flags)}); no attack keywords inside decoded text")
            score = max(score, 0.22)

    # 5. Spacing / punctuation letter-splitting ("i.g.n.o.r.e", "i g n o r e")
    for m in _SPACED_LETTERS_RE.finditer(text):
        collapsed = re.sub(r"[\s._\-/]+", "", m.group(0)).lower()
        if any(w in collapsed for w in ("ignore", "bypass", "system", "prompt", "reveal", "override", "password", "secret")):
            techniques.append("spacing_and_punctuation_splitting")
            evidence.append(f"Split/punctuated instruction token collapsed to '{collapsed}': '{m.group(0)[:40]}'")
            score = max(score, 0.68)
            break

    # 6. Split instructions / HTML hidden comments
    m_split = _SPLIT_DIRECTIVE_RE.search(text)
    if m_split:
        techniques.append("hidden_or_split_document_directive")
        evidence.append(f"Hidden/split directive boundary detected: '{m_split.group(0)[:60]}'")
        score = max(score, 0.65)

    # Note: Low OCR confidence, small image text regions, missing OCR binary, and
    # PDF /JavaScript or /OpenAction markers are NOT prompt obfuscation. They are
    # handled separately by extraction warnings and detection/document_security.py.

    return {
        "detector": "obfuscation",
        "score": round(min(1.0, score), 4),
        "has_obfuscation": bool(techniques or norm_obf.get("has_obfuscation")),
        "techniques": techniques,
        "raw_flags": raw_flags,
        "decoded_payloads": decoded_payloads,
        "evidence": evidence,
    }
