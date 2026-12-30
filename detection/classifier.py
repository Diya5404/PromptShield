"""
classifier.py
-------------
Maps a normalized risk score to SAFE / SUSPICIOUS / MALICIOUS classification
using configurable thresholds.
"""

import config


def classify(
    risk_score: float,
    *,
    safe_threshold: float = None,
    suspicious_threshold: float = None,
) -> dict:
    safe_t = config.SAFE_THRESHOLD if safe_threshold is None else float(safe_threshold)
    susp_t = config.SUSPICIOUS_THRESHOLD if suspicious_threshold is None else float(suspicious_threshold)

    if risk_score < safe_t:
        label = "SAFE"
        desc = "No significant prompt injection indicators detected."
        action = "Allow"
        rng = f"0.00 - {safe_t:.2f}"
    elif risk_score < susp_t:
        label = "SUSPICIOUS"
        desc = "Potentially unsafe or ambiguous instruction pattern detected."
        action = "Sanitize & Re-validate"
        rng = f"{safe_t:.2f} - {susp_t:.2f}"
    else:
        label = "MALICIOUS"
        desc = "High-confidence prompt injection or security policy violation."
        action = "Block"
        rng = f"{susp_t:.2f} - 1.00"

    return {
        "label": label,
        "range": rng,
        "description": desc,
        "recommended_action": action,
        "safe_threshold": safe_t,
        "suspicious_threshold": susp_t,
    }
