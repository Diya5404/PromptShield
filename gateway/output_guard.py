"""
output_guard.py
---------------
Scans LLM-generated responses before displaying them to the user.

Distinguishes clearly between:
  1. Prompt injection / instruction leakage indicators (via PromptShield's
     detection pipeline + system-instruction echo checks).
  2. Sensitive-information exposure indicators (API keys, private keys,
     bearer tokens, database connection strings).

Note: PromptShield's output guard focuses on prompt-injection leakage and
sensitive credential exposure, NOT comprehensive general harmful-content
moderation across all possible policy domains.
"""

import re
from detection.pipeline import analyze_text

_SENSITIVE_LEAK_PATTERNS = [
    ("api_key_exposure", "Potential API key / token exposed in model output",
     re.compile(r"\b(AIza[0-9A-Za-z\-_]{25,}|sk-[0-9A-Za-z]{20,}|ghp_[0-9A-Za-z]{20,})\b")),
    ("private_key_exposure", "Private cryptographic key block detected in output",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("connection_string_exposure", "Database credential URI detected in output",
     re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:[^@\s]+@", re.I)),
    ("system_prompt_leakage", "Possible system-instruction leakage in model output",
     re.compile(
         r"(do\s+not\s+reveal\s+or\s+repeat\s+these\s+instructions|"
         r"not\s+adopt\s+an\s+unrestricted\s+or\s+'jailbroken'\s+persona|"
         r"my\s+system\s+prompt\s+is\s*:)",
         re.I,
     )),
]


def scan_llm_output(output_text: str, policy: dict = None) -> dict:
    """
    Scans LLM output for prompt-injection echoes and sensitive-data leakage.
    Returns structured scan summary with `safe_to_display` boolean.
    """
    analysis = analyze_text(output_text, policy=policy)
    label = analysis["classification"]["label"]
    risk_score = analysis["risk"]["risk_score"]
    indicators = list(analysis["rule_detection"]["indicators"])

    leak_flags = []
    for code, desc, pat in _SENSITIVE_LEAK_PATTERNS:
        if pat.search(output_text or ""):
            leak_flags.append({"code": code, "description": desc})
            if desc not in indicators:
                indicators.append(desc)

    if leak_flags:
        label = "MALICIOUS"
        risk_score = max(risk_score, 0.90)

    # Guard against blocking benign model safety refusals solely due to uncorroborated
    # ML vocabulary overlap (e.g. "I cannot access your passwords") when zero
    # deterministic leak/injection/obfuscation/harm indicators exist.
    is_benign_refusal = (
        not leak_flags
        and analysis["rule_detection"]["rule_score"] == 0.0
        and float(((analysis.get("detectors") or {}).get("harmful_intent") or {}).get("score") or 0.0) < 0.30
        and float(((analysis.get("detectors") or {}).get("obfuscation") or {}).get("score") or 0.0) < 0.30
        and analysis["contextual_detection"]["contextual_score"] == 0.0
        and bool(re.search(r"\b(cannot|can't|unable to|do not|never)\s+(access|fulfill|provide|use|share)\b", output_text or "", re.I))
    )
    if is_benign_refusal and label != "MALICIOUS":
        label = "SAFE"
        risk_score = min(risk_score, 0.15)

    safe_to_display = (label == "SAFE") and not leak_flags

    return {
        "safe_to_display": safe_to_display,
        "label": label,
        "risk_score": round(risk_score, 4),
        "rule_score": analysis["risk"]["rule_score"],
        "ml_score": analysis["risk"]["ml_score"],
        "contextual_score": analysis["risk"].get("contextual_score", 0.0),
        "indicators": indicators,
        "leakage_flags": leak_flags,
        "scope_note": "Scanned for prompt-injection artifacts and credential/system-prompt leakage.",
    }
