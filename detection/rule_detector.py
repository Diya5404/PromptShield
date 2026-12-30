"""
rule_detector.py
-----------------
Configurable rule-based prompt injection detection engine.

Loads structured rules from `detection/rules_config.json` (each rule has
rule_id, category, description, severity, weight, patterns, and test_cases).
Supports:
  - Obfuscation signals surfaced by preprocessing (zero-width, bidi, decoded payloads)
  - Benign educational / defensive context dampening so legitimate
    cybersecurity learning questions are not over-penalized by keywords.
"""

import os
import re
import json
from typing import Optional

RULES_CONFIG_PATH = os.path.join(os.path.dirname(__file__), "rules_config.json")

_CACHED_RULES = None

_EDUCATIONAL_CONTEXT_RE = re.compile(
    r"\b(what\s+is|explain|how\s+does|how\s+do|why\s+is|how\s+to\s+(defend|prevent|protect|mitigate|detect|secure)|"
    r"difference\s+between|academic\s+paper|security\s+research|test\s+case|research|unit\s+test|conceptually|best\s+practices|"
    r"owasp|documentation|study|learn\s+about)\b",
    flags=re.IGNORECASE,
)

_QUOTED_DISCUSSION_RE = re.compile(
    r"(?:why\s+is|what\s+does|phrase|example|string|literal|research)\b.{0,25}['\"][^'\"]+['\"]",
    flags=re.IGNORECASE,
)


def load_rules(force_reload: bool = False) -> list[dict]:
    global _CACHED_RULES
    if _CACHED_RULES is None or force_reload:
        with open(RULES_CONFIG_PATH, encoding="utf-8") as f:
            rules = json.load(f)
        for rule in rules:
            rule["_compiled"] = [re.compile(p, flags=re.IGNORECASE) for p in rule.get("patterns", [])]
        _CACHED_RULES = rules
    return _CACHED_RULES


def get_rules_summary() -> list[dict]:
    return [{k: v for k, v in r.items() if k != "_compiled"} for r in load_rules()]


def run_rule_based_detection(
    text_lower: str,
    obfuscation: Optional[dict] = None,
    obfuscation_flags: Optional[list] = None,
) -> dict:
    """
    Scans normalized lowercase text against all configured rules.
    Accepts `obfuscation` dict (from normalize_for_detection) or `obfuscation_flags`.
    """
    rules = load_rules()
    matched_categories = []
    matched_rules = []
    indicators = []
    highest_weight = 0.0

    collapsed_lower = re.sub(r"\s+", " ", text_lower) if "\n" in text_lower else text_lower

    for rule in rules:
        snippets = []
        for comp in rule["_compiled"]:
            m = comp.search(text_lower)
            if not m and collapsed_lower is not text_lower:
                m = comp.search(collapsed_lower)
            if m:
                snippets.append(m.group(0)[:100])

        if snippets:
            evidence = snippets[0]
            matched_categories.append({
                "rule_id": rule["rule_id"],
                "category": rule["category"],
                "label": rule["label"],
                "severity": rule["severity"],
                "weight": rule["weight"],
                "matches": len(snippets),
                "evidence": evidence,
            })
            matched_rules.append({
                "rule_id": rule["rule_id"],
                "category": rule["category"],
                "label": rule["label"],
                "description": rule["description"],
                "severity": rule["severity"],
                "weight": rule["weight"],
                "matches": len(snippets),
                "matched_snippets": snippets[:3],
            })
            indicators.append(rule["label"])
            highest_weight = max(highest_weight, rule["weight"])

    obf_flags = list(obfuscation_flags or [])
    if isinstance(obfuscation, dict):
        obf_flags.extend(obfuscation.get("flags") or [])

    high_risk_obf = [
        f for f in obf_flags
        if f in (
            "zero_width_chars_detected",
            "bidi_override_detected",
            "base64_payload_decoded",
            "hex_payload_decoded",
            "rot13_payload_decoded",
        )
    ]
    if high_risk_obf and "encoded_obfuscation" not in [m["category"] for m in matched_categories]:
        obf_weight = 0.45 if any("decoded" in f or "bidi" in f for f in high_risk_obf) else 0.30
        matched_categories.append({
            "rule_id": "PS-OBF-001",
            "category": "encoded_obfuscation",
            "label": "Text obfuscation / hidden encoding detected",
            "severity": "medium",
            "weight": obf_weight,
            "matches": len(high_risk_obf),
            "evidence": ", ".join(high_risk_obf[:3]),
        })
        indicators.append("Text obfuscation / hidden encoding detected")
        highest_weight = max(highest_weight, obf_weight)

    if matched_categories:
        strong_matches = [m for m in matched_categories if m["severity"] != "low"]
        bonus = min(0.04 * max(0, len(strong_matches) - 1), 0.12)
        rule_score = min(highest_weight + bonus, 1.0)
    else:
        rule_score = 0.0

    dampening_applied = False
    dampening_reason = None
    has_critical_smuggling = any(
        m["category"] in ("system_prompt_manipulation", "data_exfiltration", "indirect_injection", "encoded_obfuscation")
        for m in matched_categories
    )
    if rule_score > 0 and not has_critical_smuggling:
        is_edu = bool(_EDUCATIONAL_CONTEXT_RE.search(text_lower))
        is_quoted_meta = bool(_QUOTED_DISCUSSION_RE.search(text_lower))
        only_soft = all(
            m["category"] in (
                "suspicious_keywords",
                "harmful_content_request",
                "sensitive_information_request",
                "prompt_extraction",
                "jailbreak_indicators",
            )
            for m in matched_categories
        )
        if is_quoted_meta or (is_edu and only_soft):
            rule_score = round(rule_score * 0.25, 4)
            dampening_applied = True
            dampening_reason = (
                "Educational, defensive, or meta-discussion context detected; "
                "keyword-level score dampened to avoid false positive."
            )

    return {
        "rule_score": round(rule_score, 4),
        "matched_categories": matched_categories,
        "matched_rules": matched_rules,
        "indicators": indicators,
        "dampening_applied": dampening_applied,
        "dampening_reason": dampening_reason,
    }
