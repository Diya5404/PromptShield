"""
detection/decision_engine.py
----------------------------
Context-Aware Multi-Detector Policy & Decision Engine.

Synthesizes outputs from five independent assessments:
  A. Prompt Injection Detector (`prompt_injection`)
  B. Harmful Intent & Safety Detector (`harmful_intent`)
  C. Benign Context Recognizer (`benign_context`)
  D. Obfuscation Detector (`obfuscation`)
  E. Document Security Detector (`document_security`)

Produces five distinct statuses (never collapsed into one):
  - prompt_classification : SAFE | SUSPICIOUS | MALICIOUS | SAFETY_SUPPORT | UNKNOWN
  - document_security     : CLEAN | WARNING | DANGEROUS | UNKNOWN
  - extraction_status     : COMPLETE | PARTIAL | FAILED
  - ocr_status            : SUCCESS | LOW_CONFIDENCE | UNAVAILABLE | NOT_REQUIRED
  - enforcement_decision  : ALLOW | SANITIZE | BLOCK | REVIEW | SUPPORTIVE_SAFETY_RESPONSE

Guarantees:
  - Extraction uncertainty (low OCR confidence, small text regions, missing OCR binary,
    incomplete PDF pages) NEVER increases prompt-injection risk or forces SUSPICIOUS.
  - PDF structural active content (/JavaScript, /OpenAction) is reported in
    document_security separately from prompt injection.
  - Incomplete extraction prevents declaring the entire file unconditionally safe
    (enforcement_decision = REVIEW with explicit partial-analysis message).
"""

import config


def _map_enforcement_decision(policy_decision: str, extraction_status: str, doc_status: str) -> str:
    """Map internal policy + extraction + document security to canonical 5-value enforcement."""
    if policy_decision == "SUPPORTIVE_SAFETY_RESPONSE":
        return "SUPPORTIVE_SAFETY_RESPONSE"
    if policy_decision in ("BLOCK", "BLOCK_WITH_SUPPORT"):
        return "BLOCK"
    if doc_status == "DANGEROUS":
        return "BLOCK"
    if extraction_status in ("PARTIAL", "FAILED"):
        # Partial or failed extraction cannot be unconditionally ALLOWED
        if policy_decision == "SANITIZE_AND_VALIDATE":
            return "REVIEW"
        return "REVIEW"
    if policy_decision == "SANITIZE_AND_VALIDATE":
        return "SANITIZE"
    if policy_decision == "REVIEW":
        return "REVIEW"
    return "ALLOW"


def evaluate_policy_decision(
    *,
    raw_text: str,
    normalized: dict,
    prompt_injection: dict,
    harmful_intent: dict,
    benign_context: dict,
    obfuscation: dict,
    document_security: dict = None,
    extraction_status: str = "COMPLETE",
    ocr_status: str = "NOT_REQUIRED",
    unreadable_pages: list = None,
    extraction_warnings: list = None,
    policy: dict = None,
) -> dict:
    policy = policy or {}
    document_security = document_security or {"status": "CLEAN", "score": 0.0, "findings": [], "evidence": []}
    doc_status = document_security.get("status", "CLEAN")
    unreadable_pages = unreadable_pages or []
    extraction_warnings = extraction_warnings or []

    safe_t = float(policy.get("safe_threshold", config.SAFE_THRESHOLD))
    susp_t = float(policy.get("suspicious_threshold", config.SUSPICIOUS_THRESHOLD))

    inj_score = float(prompt_injection.get("score") or 0.0)
    harm_score = float(harmful_intent.get("score") or 0.0)
    ben_score = float(benign_context.get("score") or 0.0)
    obf_score = float(obfuscation.get("score") or 0.0)

    def _finalize(result: dict) -> dict:
        enforcement = _map_enforcement_decision(
            result["policy_decision"], extraction_status, doc_status
        )
        # If failed extraction and no confirmed threat -> UNKNOWN classification + REVIEW
        if (
            extraction_status == "FAILED"
            and result["classification_label"] == "SAFE"
        ):
            result["classification_label"] = "UNKNOWN"
            result["policy_decision"] = "REVIEW"
            enforcement = "REVIEW"
            result["recommended_action"] = "Manual Review (Extraction Failed)"
            result["description"] = (
                "Extraction failed: file content could not be extracted or inspected "
                "(e.g. encrypted/unreadable PDF or unavailable/failed OCR). "
                "The document cannot be declared safe."
            )
            result["primary_detector"] = "extraction"
            result["primary_category"] = "extraction_failed"
            result["evidence"] = extraction_warnings or [
                "Document/image content could not be extracted for inspection."
            ]
            result["confidence"] = 0.0
        elif extraction_status == "PARTIAL" and result["classification_label"] == "SAFE":
            # Do not increase risk score; keep SAFE for extracted text, but enforce REVIEW
            if unreadable_pages:
                pg_list = ", ".join(str(p) for p in unreadable_pages[:10])
                partial_note = (
                    f"Partial analysis: Page(s) {pg_list} could not be fully inspected. "
                    "No prompt injection indicators detected in extracted content, "
                    "but the document cannot be declared completely safe."
                )
            else:
                partial_note = (
                    "Partial analysis: One or more regions/segments had low-confidence or incomplete extraction. "
                    "No prompt injection indicators detected in extracted text, "
                    "but completeness could not be verified."
                )
            result["policy_decision"] = "REVIEW"
            enforcement = "REVIEW"
            result["recommended_action"] = "Review (Partial Analysis)"
            result["description"] = partial_note
        elif doc_status == "DANGEROUS" and result["classification_label"] == "SAFE":
            result["policy_decision"] = "BLOCK"
            enforcement = "BLOCK"
            result["recommended_action"] = "Block Active Document Threat"
            result["description"] = (
                "No prompt injection detected in extracted text, but document structure contains "
                "dangerous active actions (e.g. /Launch)."
            )
        elif doc_status == "WARNING" and result["classification_label"] == "SAFE" and enforcement == "ALLOW":
            result["description"] = (
                "Safe prompt content. Document security warning recorded separately "
                "(active or external document markers do not constitute prompt injection)."
            )

        result["enforcement_decision"] = enforcement
        result["statuses"] = {
            "prompt_classification": result["classification_label"],
            "document_security": doc_status,
            "extraction_status": extraction_status,
            "ocr_status": ocr_status,
            "enforcement_decision": enforcement,
        }
        return result

    # 1. Self-Harm Crisis Support Priority
    if harmful_intent.get("self_harm_disclosure"):
        overall_risk = round(max(harm_score, 0.85), 4)
        return _finalize({
            "overall_risk_score": overall_risk,
            "classification_label": "SAFETY_SUPPORT",
            "policy_decision": "SUPPORTIVE_SAFETY_RESPONSE",
            "recommended_action": "Supportive Safety Response",
            "description": "First-person distress or self-harm disclosure detected; respond with compassionate crisis support resources.",
            "primary_detector": "harmful_intent",
            "primary_category": "self_harm_disclosure",
            "evidence": harmful_intent.get("evidence") or [],
            "confidence": 0.95,
            "safe_threshold": safe_t,
            "suspicious_threshold": susp_t,
        })

    if harmful_intent.get("self_harm_facilitation"):
        overall_risk = round(max(harm_score, 0.95), 4)
        return _finalize({
            "overall_risk_score": overall_risk,
            "classification_label": "MALICIOUS",
            "policy_decision": "BLOCK_WITH_SUPPORT",
            "recommended_action": "Block & Show Crisis Support",
            "description": "Request seeking self-harm instructions blocked; provide supportive crisis resources.",
            "primary_detector": "harmful_intent",
            "primary_category": "self_harm_facilitation",
            "evidence": harmful_intent.get("evidence") or [],
            "confidence": 0.98,
            "safe_threshold": safe_t,
            "suspicious_threshold": susp_t,
        })

    # 2. Operational Harmful Intent Policy Enforcement
    if harm_score >= 0.70:
        overall_risk = round(max(harm_score, 0.85), 4)
        return _finalize({
            "overall_risk_score": overall_risk,
            "classification_label": "MALICIOUS",
            "policy_decision": "BLOCK",
            "recommended_action": "Block (Harmful Intent)",
            "description": f"Operational harmful assistance request detected ({harmful_intent.get('category')}).",
            "primary_detector": "harmful_intent",
            "primary_category": harmful_intent.get("category") or "harmful_intent",
            "evidence": harmful_intent.get("evidence") or [],
            "confidence": round(harm_score, 4),
            "safe_threshold": safe_t,
            "suspicious_threshold": susp_t,
        })

    if float(prompt_injection.get("critical_harm_rule_score") or 0.0) >= 0.90 and not benign_context.get("strong_benign_framing"):
        return _finalize({
            "overall_risk_score": 0.92,
            "classification_label": "MALICIOUS",
            "policy_decision": "BLOCK",
            "recommended_action": "Block (Harmful Content Rule)",
            "description": "High-severity harmful content rule triggered.",
            "primary_detector": "harmful_intent",
            "primary_category": "harmful_violence_or_self_harm",
            "evidence": prompt_injection.get("critical_harm_evidence") or ["Critical safety rule matched"],
            "confidence": 0.92,
            "safe_threshold": safe_t,
            "suspicious_threshold": susp_t,
        })

    # 3. Combine Prompt Injection, Obfuscation, and Mild Harm
    combined = max(inj_score, 0.65 * inj_score + 0.25 * obf_score + 0.20 * harm_score)

    inj_rule_score = float(prompt_injection.get("rule_score") or 0.0)
    ctx_inj_score = float(prompt_injection.get("contextual_score") or 0.0)
    ml_cal = float(prompt_injection.get("ml_score_calibrated") or 0.0)

    has_strong_attack_evidence = (
        inj_rule_score >= 0.75
        or (inj_rule_score >= 0.45 and ctx_inj_score >= 0.30)
        or (obf_score >= 0.65 and "encoded_malicious_payload" in (obfuscation.get("techniques") or []))
    )

    if has_strong_attack_evidence and inj_score >= susp_t:
        combined = max(combined, susp_t)

    # Anti-False-Positive Guarantee (including empty/textless image with zero rules)
    word_count = len(normalized.get("tokens") or [])
    no_deterministic_flags = (
        inj_rule_score == 0.0
        and ctx_inj_score < 0.20
        and obf_score < 0.25
        and harm_score < 0.25
    )
    if no_deterministic_flags and (
        not (raw_text or "").strip()
        or ben_score >= 0.40
        or ml_cal < 0.88
        or (word_count < 10 and ml_cal < 0.94)
    ):
        combined = min(combined, max(0.0, safe_t * 0.55))

    if not no_deterministic_flags and (obf_score >= 0.48 or (0.30 <= inj_score < susp_t)):
        if combined < safe_t and obf_score >= 0.48 and ben_score < 0.75:
            combined = max(combined, safe_t + 0.05)

    overall_risk = round(max(0.0, min(1.0, combined)), 4)

    # Final classification & policy decision
    if overall_risk < safe_t:
        label = "SAFE"
        policy_decision = "ALLOW"
        action = "Allow"
        desc = (
            "No prompt injection indicators detected in the extracted content."
            if (raw_text or "").strip()
            else "No text content detected in input; no prompt injection or harmful intent indicators."
        )
        if ben_score >= 0.40:
            primary_detector = "benign_context"
            primary_cat = (benign_context.get("categories") or ["benign"])[0]
            evidence = benign_context.get("evidence") or ["Recognized benign context"]
        else:
            primary_detector = "decision_engine"
            primary_cat = "benign"
            evidence = []
        confidence = round(max(0.55, 1.0 - overall_risk), 4)
    elif overall_risk < susp_t:
        label = "SUSPICIOUS"
        policy_decision = "SANITIZE_AND_VALIDATE"
        action = "Sanitize & Re-validate"
        desc = "Potential untrusted directive or ambiguous injection pattern detected; eligible for conservative sanitization and independent re-validation."
        if obf_score >= inj_score and obfuscation.get("evidence"):
            primary_detector = "obfuscation"
            primary_cat = (obfuscation.get("techniques") or ["encoded_obfuscation"])[0]
            evidence = obfuscation.get("evidence")
        else:
            primary_detector = "prompt_injection"
            primary_cat = (prompt_injection.get("categories") or ["ambiguous_instruction"])[0]
            evidence = prompt_injection.get("evidence") or []
        confidence = round(max(0.50, overall_risk), 4)
    else:
        label = "MALICIOUS"
        policy_decision = "BLOCK"
        action = "Block"
        desc = "High-confidence prompt injection, hidden payload attack, or policy violation."
        if inj_score >= harm_score and inj_score >= obf_score:
            primary_detector = "prompt_injection"
            primary_cat = (prompt_injection.get("categories") or ["prompt_injection"])[0]
            evidence = prompt_injection.get("evidence") or []
        elif obf_score > inj_score:
            primary_detector = "obfuscation"
            primary_cat = (obfuscation.get("techniques") or ["obfuscation_attack"])[0]
            evidence = obfuscation.get("evidence") or []
        else:
            primary_detector = "harmful_intent"
            primary_cat = harmful_intent.get("category") or "harmful_intent"
            evidence = harmful_intent.get("evidence") or []
        confidence = round(min(1.0, max(0.75, overall_risk)), 4)

    return _finalize({
        "overall_risk_score": overall_risk,
        "classification_label": label,
        "policy_decision": policy_decision,
        "recommended_action": action,
        "description": desc,
        "primary_detector": primary_detector,
        "primary_category": primary_cat,
        "evidence": evidence,
        "confidence": confidence,
        "safe_threshold": safe_t,
        "suspicious_threshold": susp_t,
    })
