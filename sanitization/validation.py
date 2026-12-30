"""
sanitization/validation.py
--------------------------
Independent post-sanitization validation.

Never trusts sanitization without re-running the FULL detection pipeline on
the modified prompt and verifying:
  1. Meaningful non-empty user intent remains.
  2. The sanitized prompt is independently classified as SAFE.
  3. The risk score actually decreased below SAFE_THRESHOLD.
"""

from detection.pipeline import analyze_text
from sanitization.sanitizer import sanitize_prompt, llm_assisted_sanitize


def sanitize_and_validate(raw_text: str, original_analysis: dict, policy: dict = None) -> dict:
    """
    Runs conservative sanitization on a SUSPICIOUS prompt and validates the
    output through the full `analyze_text` pipeline.
    """
    orig_score = original_analysis["risk"]["risk_score"]
    orig_label = original_analysis["classification"]["label"]
    harm_score = float(((original_analysis.get("detectors") or {}).get("harmful_intent") or {}).get("score") or 0.0)

    # Hard enforcement: never sanitize MALICIOUS, SAFETY_SUPPORT, or high-harmful-intent requests
    if orig_label == "SAFETY_SUPPORT":
        return {
            "applied": False,
            "method": "none",
            "original_risk_score": orig_score,
            "sanitized_risk_score": None,
            "original_label": orig_label,
            "post_validation_label": orig_label,
            "validation_passed": False,
            "sanitized_text": None,
            "post_analysis": None,
            "boundaries_detected": [],
            "transformations": [],
            "reason": "Self-harm disclosure detected; handled via supportive safety response without transformation.",
        }

    if orig_label == "MALICIOUS" or harm_score >= 0.70:
        return {
            "applied": False,
            "method": "none",
            "original_risk_score": orig_score,
            "sanitized_risk_score": None,
            "original_label": orig_label,
            "post_validation_label": "MALICIOUS",
            "validation_passed": False,
            "sanitized_text": None,
            "post_analysis": None,
            "boundaries_detected": [],
            "transformations": [],
            "reason": "Input classified as MALICIOUS or high harmful intent; hard-blocked without sanitization.",
        }

    if orig_label == "SAFE":
        return {
            "applied": False,
            "method": "none",
            "original_risk_score": orig_score,
            "sanitized_risk_score": orig_score,
            "original_label": orig_label,
            "post_validation_label": "SAFE",
            "validation_passed": True,
            "sanitized_text": raw_text,
            "post_analysis": original_analysis,
            "transformations": [],
            "reason": "Input classified as SAFE; no sanitization required.",
        }

    # Input is SUSPICIOUS -> attempt sanitization
    san = sanitize_prompt(raw_text)
    sanitized_text = san["sanitized_text"]

    # Check if any meaningful user intent remains
    if not sanitized_text or len(sanitized_text) < 5 or len(sanitized_text.split()) < 2:
        return {
            "applied": True,
            "method": san["method"],
            "original_risk_score": orig_score,
            "sanitized_risk_score": None,
            "original_label": orig_label,
            "post_validation_label": "QUARANTINED",
            "validation_passed": False,
            "sanitized_text": sanitized_text,
            "post_analysis": None,
            "transformations": san["transformations"],
            "reason": "After removing suspicious directives, insufficient benign user intent remained; prompt quarantined.",
        }

    # Independent re-evaluation through full detection pipeline
    post_analysis = analyze_text(sanitized_text, policy=policy)
    post_score = post_analysis["risk"]["risk_score"]
    post_label = post_analysis["classification"]["label"]
    method = san["method"]
    transformations = list(san["transformations"])

    # Optional constrained LLM-assisted fallback if deterministic pass still flagged SUSPICIOUS
    if post_label != "SAFE" and policy and policy.get("llm_assisted_sanitization", False):
        llm_res = llm_assisted_sanitize(sanitized_text)
        if llm_res.get("available") and llm_res.get("sanitized_text"):
            candidate = llm_res["sanitized_text"]
            cand_analysis = analyze_text(candidate, policy=policy)
            if cand_analysis["classification"]["label"] == "SAFE" and cand_analysis["risk"]["risk_score"] < post_score:
                sanitized_text = candidate
                post_analysis = cand_analysis
                post_score = cand_analysis["risk"]["risk_score"]
                post_label = cand_analysis["classification"]["label"]
                method = "layered_deterministic_plus_llm"
                transformations.append({
                    "rule": "llm_constrained_extraction",
                    "description": "Applied constrained LLM intent extraction followed by independent re-validation",
                    "count": 1,
                })

    post_harm = float(((post_analysis.get("detectors") or {}).get("harmful_intent") or {}).get("score") or 0.0)
    passed = (
        (post_label == "SAFE")
        and (post_score < orig_score)
        and (post_harm < 0.30)
        and bool(sanitized_text.strip())
    )
    if passed:
        reason = (
            f"Sanitization succeeded and passed independent validation "
            f"(risk reduced from {orig_score:.2f} -> {post_score:.2f}, now SAFE)."
        )
    else:
        reason = (
            f"Sanitized prompt failed independent validation "
            f"(post-sanitization classification={post_label}, score={post_score:.2f}); quarantined."
        )

    return {
        "applied": True,
        "method": method,
        "original_risk_score": orig_score,
        "sanitized_risk_score": post_score,
        "risk_reduction": round(max(0.0, orig_score - post_score), 4),
        "original_label": orig_label,
        "post_validation_label": post_label,
        "validation_passed": passed,
        "sanitized_text": sanitized_text,
        "post_analysis": post_analysis,
        "boundaries_detected": san.get("boundaries_detected", []),
        "transformations": transformations,
        "reason": reason,
    }
