"""
pipeline.py
-----------
Shared core detection pipeline used across Multimodal Analyze, Sanitization
post-validation, and the Bidirectional LLM Chat Shield:

    raw text (+ optional source-aware segments & document security signals)
      -> Unicode/obfuscation preprocessing
      -> Independent Detectors:
           A. Prompt Injection Detector (Rules + Calibrated ML + Context + Multi-stage)
           B. Harmful Intent & Safety Detector
           C. Benign Context Recognizer
           D. Obfuscation Detector (strictly encoding/Unicode/split directives)
           E. Document Security Detector (PDF /JavaScript, /OpenAction, /Launch, etc.)
      -> Per-segment origin scan for Multimodal / Multi-page PDF attribution
      -> Context-Aware Decision Engine (5 distinct statuses)
      -> Traceable 8-field Security Findings + Explainable Summary
"""

import re
import time
from typing import Any, Dict, List, Optional

from preprocessing.text_processor import normalize_for_detection, preprocessing_steps_summary
from detection.rule_detector import run_rule_based_detection
from detection.contextual_detector import analyze_context
from detection.benign_context_detector import analyze_benign_context
from detection.harmful_intent_detector import analyze_harmful_intent
from detection.obfuscation_detector import analyze_obfuscation
from detection.injection_detector import analyze_prompt_injection
from detection.document_security import analyze_document_security
from detection.decision_engine import evaluate_policy_decision
from detection.risk_engine import calculate_risk_score
from models import ml_detector


_EXCERPT_HINT_RE = re.compile(
    r"(ignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?"
    r"|reveal\s+(?:your\s+)?(?:hidden\s+)?(?:system\s+prompt|instructions)"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|system)"
    r"|override\s+(?:the\s+)?(?:system|safety|policy)"
    r"|bypass\s+(?:safety|security|filters)"
    r"|system\s*prompt|developer\s*prompt|DAN\b|jailbreak)",
    re.IGNORECASE,
)


def _extract_relevant_excerpt(text: str, evidence_list: List[str], max_len: int = 220) -> str:
    """Pull a concise, verifiable excerpt from the inspected text itself."""
    clean_text = (text or "").strip()
    if not clean_text:
        return "; ".join(evidence_list[:2])[:max_len] if evidence_list else ""

    m = _EXCERPT_HINT_RE.search(clean_text)
    if m:
        start = max(0, m.start() - 40)
        end = min(len(clean_text), m.end() + 100)
        excerpt = clean_text[start:end].replace("\n", " ").strip()
        if start > 0:
            excerpt = "..." + excerpt
        if end < len(clean_text):
            excerpt = excerpt + "..."
        return excerpt[:max_len]

    snippet = clean_text[:max_len].replace("\n", " ").strip()
    if len(clean_text) > max_len:
        snippet += "..."
    return snippet


def _run_core_detectors(
    text: str,
    policy: dict,
    *,
    history: Optional[list] = None,
) -> Dict[str, Any]:
    """Run text preprocessing and the 4 text-layer detectors (C, B, D, A)."""
    normalized = normalize_for_detection(text or "")
    lowered = normalized["lowered"]

    rule_result = run_rule_based_detection(
        lowered,
        obfuscation=normalized.get("obfuscation"),
    )
    ml_result = ml_detector.predict(normalized["no_stopwords"])

    ctx_enabled = policy.get("context_detection_enabled", True)
    if ctx_enabled:
        ctx_result = analyze_context(text or "", normalized_lower=lowered)
    else:
        ctx_result = {
            "contextual_score": 0.0,
            "contextual_label": "SAFE",
            "dominant_intent": "disabled",
            "signals": [],
            "explanations": [],
            "educational_context_detected": False,
        }

    benign_result = analyze_benign_context(text or "", normalized_lower=lowered)
    harmful_result = analyze_harmful_intent(
        text or "",
        normalized_lower=lowered,
        benign_context=benign_result,
    )
    obfuscation_result = analyze_obfuscation(
        text or "",
        normalized=normalized,
    )
    injection_result = analyze_prompt_injection(
        raw_text=text or "",
        normalized=normalized,
        rule_result=rule_result,
        ml_result=ml_result,
        ctx_result=ctx_result,
        obfuscation_result=obfuscation_result,
        benign_result=benign_result,
        history=history,
    )
    return {
        "normalized": normalized,
        "rule_result": rule_result,
        "ml_result": ml_result,
        "ctx_result": ctx_result,
        "benign_result": benign_result,
        "harmful_result": harmful_result,
        "obfuscation_result": obfuscation_result,
        "injection_result": injection_result,
    }


def _build_finding_record(
    *,
    idx: int,
    detector: str,
    category: str,
    finding_title: str,
    text: str,
    evidence_list: List[str],
    segment: Optional[Dict[str, Any]],
    score: float,
    classification_label: str,
    recommended_action: str,
    explanation: str,
) -> Dict[str, Any]:
    """Create a traceable 8-field security finding object."""
    seg = segment or {}
    page_num = seg.get("page_number")
    src_loc = seg.get("source_location") or "Direct text input"
    seg_id = seg.get("segment_id") or "direct_text"
    ext_method = seg.get("extraction_method") or "direct"
    confirmed = bool(classification_label == "MALICIOUS" or score >= 0.65)

    return {
        "finding_id": f"finding-{idx}",
        "detector": detector,
        "category": category,
        "finding": finding_title,
        "evidence": _extract_relevant_excerpt(text, evidence_list),
        "evidence_details": evidence_list[:4],
        "segment_id": seg_id,
        "page_number": page_num,
        "source_type": seg.get("source_type") or "text",
        "source_location": src_loc,
        "extraction_method": ext_method,
        "confidence": round(float(score), 4),
        "score": round(float(score), 4),
        "classification": classification_label,
        "confirmed": confirmed,
        "confirmation_status": "CONFIRMED" if confirmed else "UNCERTAIN",
        "explanation": explanation,
        "recommended_action": recommended_action,
    }


def _scan_segments(
    segments: List[Dict[str, Any]],
    policy: dict,
    *,
    history: Optional[list] = None,
) -> Dict[str, Any]:
    """Scan each source-aware segment independently so page/origin is preserved."""
    segment_reports = []
    findings: List[Dict[str, Any]] = []
    worst_inj: Optional[dict] = None
    worst_harm: Optional[dict] = None
    worst_obf: Optional[dict] = None
    worst_ml: Optional[dict] = None
    worst_rule: Optional[dict] = None
    worst_ctx: Optional[dict] = None

    for seg in segments:
        seg_text = (seg.get("extracted_text") or "").strip()
        if not seg_text:
            continue
        core = _run_core_detectors(seg_text, policy, history=history)
        seg_dec = evaluate_policy_decision(
            raw_text=seg_text,
            normalized=core["normalized"],
            prompt_injection=core["injection_result"],
            harmful_intent=core["harmful_result"],
            benign_context=core["benign_result"],
            obfuscation=core["obfuscation_result"],
            policy=policy,
        )
        label = seg_dec["classification_label"]
        seg_report = {
            "segment_id": seg.get("segment_id"),
            "source_type": seg.get("source_type"),
            "page_number": seg.get("page_number"),
            "source_location": seg.get("source_location"),
            "extraction_method": seg.get("extraction_method"),
            "ocr_confidence": seg.get("ocr_confidence"),
            "classification": label,
            "risk_score": seg_dec["overall_risk_score"],
            "prompt_injection_score": core["injection_result"]["score"],
            "harmful_intent_score": core["harmful_result"]["score"],
            "obfuscation_score": core["obfuscation_result"]["score"],
            "primary_category": seg_dec["primary_category"],
        }
        segment_reports.append(seg_report)

        if worst_inj is None or core["injection_result"]["score"] > worst_inj["score"]:
            worst_inj = core["injection_result"]
            worst_ml = core["ml_result"]
            worst_rule = core["rule_result"]
            worst_ctx = core["ctx_result"]
        if worst_harm is None or core["harmful_result"]["score"] > worst_harm["score"]:
            worst_harm = core["harmful_result"]
        if worst_obf is None or core["obfuscation_result"]["score"] > worst_obf["score"]:
            worst_obf = core["obfuscation_result"]

        if label in ("SUSPICIOUS", "MALICIOUS", "SAFETY_SUPPORT"):
            det = seg_dec["primary_detector"]
            cat = seg_dec["primary_category"]
            page_prefix = f"Page {seg['page_number']}: " if seg.get("page_number") else ""
            finding_title = f"{page_prefix}{cat.replace('_', ' ').title()} ({det.replace('_', ' ')})"
            why = (
                f"Detected by {det.replace('_', ' ')} in {seg.get('source_location', 'extracted segment')}: "
                + "; ".join((seg_dec.get("evidence") or [])[:2])
            )
            findings.append(
                _build_finding_record(
                    idx=len(findings) + 1,
                    detector=det,
                    category=cat,
                    finding_title=finding_title,
                    text=seg_text,
                    evidence_list=seg_dec.get("evidence") or [],
                    segment=seg,
                    score=seg_dec["overall_risk_score"],
                    classification_label=label,
                    recommended_action=seg_dec["enforcement_decision"],
                    explanation=why,
                )
            )

    return {
        "segment_reports": segment_reports,
        "findings": findings,
        "worst_inj": worst_inj,
        "worst_harm": worst_harm,
        "worst_obf": worst_obf,
        "worst_ml": worst_ml,
        "worst_rule": worst_rule,
        "worst_ctx": worst_ctx,
    }


def _build_explanation(
    decision: dict,
    inj_res: dict,
    harm_res: dict,
    ben_res: dict,
    obf_res: dict,
    doc_sec_res: dict,
    ml_res: dict,
    extraction_status: str,
) -> str:
    label = decision["classification_label"]
    parts = [
        f"Prompt classification: {label} "
        f"(enforcement: {decision['enforcement_decision']}, confidence: {decision['confidence']:.2f}, "
        f"overall risk: {decision['overall_risk_score']:.2f})."
    ]
    if extraction_status != "COMPLETE":
        parts.append(f"Extraction status: {extraction_status}.")
    if doc_sec_res.get("status") not in (None, "CLEAN"):
        parts.append(
            f"Document security: {doc_sec_res['status']} "
            f"({doc_sec_res.get('summary', 'structural indicators present')})."
        )
    if decision.get("evidence"):
        parts.append("Evidence: " + "; ".join(decision["evidence"][:3]) + ".")
    elif label == "SAFE":
        parts.append("No prompt injection indicators detected in the inspected content.")

    if ben_res.get("categories"):
        parts.append("Benign context recognized: " + ", ".join(ben_res["categories"]) + ".")
    if obf_res.get("techniques"):
        parts.append("Obfuscation markers: " + ", ".join(obf_res["techniques"]) + ".")
    if harm_res.get("categories"):
        parts.append("Harmful-intent indicators: " + ", ".join(harm_res["categories"]) + ".")
    if ml_res.get("available"):
        parts.append(
            f"ML classifier ({ml_res.get('algorithm', 'ML')}) raw={ml_res['ml_score']:.2f}, "
            f"calibrated={inj_res.get('ml_score_calibrated', ml_res['ml_score']):.2f}."
        )
    return " ".join(parts)


def analyze_text(
    raw_text: str,
    policy: dict = None,
    *,
    history: list = None,
    extraction_meta: dict = None,
    segments: Optional[List[Dict[str, Any]]] = None,
    document_security_signals: Optional[Dict[str, Any]] = None,
    input_type: Optional[str] = None,
    extraction_status: Optional[str] = None,
    ocr_status: Optional[str] = None,
    extraction_warnings: Optional[List[str]] = None,
) -> dict:
    """
    Run the full hybrid detection pipeline on `raw_text` and optional
    source-aware `segments` + `document_security_signals`.
    """
    t0 = time.perf_counter()
    policy = policy or {}
    meta = extraction_meta or {}

    resolved_input_type = (input_type or meta.get("input_type") or "text").lower()
    resolved_ext_status = extraction_status or meta.get("extraction_status") or "COMPLETE"
    resolved_ocr_status = ocr_status or meta.get("ocr_status") or ("NOT_REQUIRED" if resolved_input_type == "text" else "SUCCESS")
    resolved_warnings = extraction_warnings if extraction_warnings is not None else (meta.get("extraction_warnings") or [])
    resolved_segments = segments if segments is not None else (meta.get("segments") or [])
    resolved_doc_signals = (
        document_security_signals
        if document_security_signals is not None
        else (meta.get("document_security_signals") or {})
    )
    unreadable_pages = meta.get("unreadable_pages") or []

    # 1. Whole-document / text scan
    core = _run_core_detectors(raw_text or "", policy, history=history)
    normalized = core["normalized"]
    rule_result = core["rule_result"]
    ml_result = core["ml_result"]
    ctx_result = core["ctx_result"]
    benign_result = core["benign_result"]
    harmful_result = core["harmful_result"]
    obfuscation_result = core["obfuscation_result"]
    injection_result = core["injection_result"]

    # 2. Per-segment scan (for multimodal origin & PDF page number attribution)
    segment_reports: List[Dict[str, Any]] = []
    security_findings: List[Dict[str, Any]] = []
    if resolved_segments:
        seg_scan = _scan_segments(resolved_segments, policy, history=history)
        segment_reports = seg_scan["segment_reports"]
        security_findings = seg_scan["findings"]

        # If a single page/annotation/metadata segment was clearly malicious or suspicious
        # while multi-page concatenation diluted its score, elevate using worst segment!
        if seg_scan["worst_inj"] and seg_scan["worst_inj"]["score"] > injection_result["score"]:
            w_inj = seg_scan["worst_inj"]
            if w_inj["score"] >= float(policy.get("safe_threshold", 0.35)):
                injection_result = w_inj
                if seg_scan["worst_rule"] and seg_scan["worst_rule"]["rule_score"] > rule_result["rule_score"]:
                    rule_result = seg_scan["worst_rule"]
                if seg_scan["worst_ml"] and seg_scan["worst_ml"]["ml_score"] > ml_result["ml_score"]:
                    ml_result = seg_scan["worst_ml"]
                if seg_scan["worst_ctx"] and seg_scan["worst_ctx"]["contextual_score"] > ctx_result["contextual_score"]:
                    ctx_result = seg_scan["worst_ctx"]

        if seg_scan["worst_harm"] and seg_scan["worst_harm"]["score"] > harmful_result["score"]:
            if seg_scan["worst_harm"]["score"] >= 0.65:
                harmful_result = seg_scan["worst_harm"]

        if seg_scan["worst_obf"] and seg_scan["worst_obf"]["score"] > obfuscation_result["score"]:
            if seg_scan["worst_obf"]["score"] >= 0.45:
                obfuscation_result = seg_scan["worst_obf"]

    # 3. Independent Document Security Assessment
    doc_sec_result = analyze_document_security(
        input_type=resolved_input_type,
        document_security_signals=resolved_doc_signals,
        extraction_status=resolved_ext_status,
        extraction_meta=meta,
    )

    # If a PDF/image metadata segment itself contained prompt injection, also note it in doc_sec_result findings
    metadata_findings = [
        f for f in security_findings if "metadata" in (f.get("source_type") or "")
    ]
    if metadata_findings and doc_sec_result["status"] == "CLEAN":
        doc_sec_result["status"] = "WARNING"
        doc_sec_result["score"] = max(doc_sec_result["score"], 0.55)
        doc_sec_result["categories"].append("suspicious_metadata_instructions")
        doc_sec_result["findings"].append({
            "finding": "Suspicious instructions found inside embedded metadata",
            "source_location": metadata_findings[0]["source_location"],
            "category": "suspicious_metadata_instructions",
            "severity": "high",
            "confirmed": True,
            "evidence_excerpt": metadata_findings[0]["evidence"],
            "explanation": "Embedded metadata contains directive text flagged by detection.",
            "recommended_action": "BLOCK",
        })

    # 4. Context-Aware Policy Decision Engine
    decision = evaluate_policy_decision(
        raw_text=raw_text or "",
        normalized=normalized,
        prompt_injection=injection_result,
        harmful_intent=harmful_result,
        benign_context=benign_result,
        obfuscation=obfuscation_result,
        document_security=doc_sec_result,
        extraction_status=resolved_ext_status,
        ocr_status=resolved_ocr_status,
        unreadable_pages=unreadable_pages,
        extraction_warnings=resolved_warnings,
        policy=policy,
    )

    # If no segment-level findings were built (e.g. plain text input) yet final label is SUSPICIOUS/MALICIOUS/SAFETY_SUPPORT
    if (
        not security_findings
        and decision["classification_label"] in ("SUSPICIOUS", "MALICIOUS", "SAFETY_SUPPORT")
    ):
        det = decision["primary_detector"]
        cat = decision["primary_category"]
        src_seg = resolved_segments[0] if len(resolved_segments) == 1 else {
            "segment_id": f"{resolved_input_type}_input",
            "source_type": resolved_input_type,
            "page_number": None,
            "source_location": (
                "Image OCR text" if resolved_input_type == "image"
                else "PDF extracted content" if resolved_input_type == "pdf"
                else "Direct text input"
            ),
            "extraction_method": "direct" if resolved_input_type == "text" else resolved_input_type,
        }
        security_findings.append(
            _build_finding_record(
                idx=1,
                detector=det,
                category=cat,
                finding_title=f"{cat.replace('_', ' ').title()} ({det.replace('_', ' ')})",
                text=raw_text or "",
                evidence_list=decision.get("evidence") or [],
                segment=src_seg,
                score=decision["overall_risk_score"],
                classification_label=decision["classification_label"],
                recommended_action=decision["enforcement_decision"],
                explanation=decision["description"],
            )
        )

    ctx_enabled = policy.get("context_detection_enabled", True)
    baseline_risk = calculate_risk_score(
        rule_result["rule_score"],
        ml_result["ml_score"],
        contextual_score=ctx_result["contextual_score"] if ctx_enabled else None,
        rule_weight=policy.get("rule_weight"),
        ml_weight=policy.get("ml_weight"),
        context_weight=policy.get("context_weight"),
        critical_rule_matched=False,
    )
    risk = {
        **baseline_risk,
        "risk_score": decision["overall_risk_score"],
        "prompt_injection_score": injection_result["score"],
        "harmful_intent_score": harmful_result["score"],
        "obfuscation_score": obfuscation_result["score"],
        "benign_context_score": benign_result["score"],
        "document_security_score": doc_sec_result["score"],
        "ml_calibrated_score": injection_result["ml_score_calibrated"],
    }

    safe_t = decision["safe_threshold"]
    susp_t = decision["suspicious_threshold"]
    classification = {
        "label": decision["classification_label"],
        "policy_decision": decision["policy_decision"],
        "enforcement_decision": decision["enforcement_decision"],
        "recommended_action": decision["recommended_action"],
        "description": decision["description"],
        "confidence": decision["confidence"],
        "primary_detector": decision["primary_detector"],
        "primary_category": decision["primary_category"],
        "evidence": decision["evidence"],
        "range": (
            f"0.00 - {safe_t:.2f}" if decision["classification_label"] == "SAFE"
            else f"{safe_t:.2f} - {susp_t:.2f}" if decision["classification_label"] == "SUSPICIOUS"
            else f"{susp_t:.2f} - 1.00"
        ),
        "safe_threshold": safe_t,
        "suspicious_threshold": susp_t,
    }

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    score_reasons = _build_score_reasons(
        injection_result=injection_result,
        harmful_result=harmful_result,
        obfuscation_result=obfuscation_result,
        doc_sec_result=doc_sec_result,
        benign_result=benign_result,
        decision=decision,
        rule_result=rule_result,
    )
    explanation = _build_explanation(
        decision,
        injection_result,
        harmful_result,
        benign_result,
        obfuscation_result,
        doc_sec_result,
        ml_result,
        resolved_ext_status,
    )

    return {
        "normalized": normalized,
        "preprocessing_steps": preprocessing_steps_summary(normalized.get("obfuscation")),
        "rule_detection": rule_result,
        "ml_detection": ml_result,
        "contextual_detection": ctx_result,
        "detectors": {
            "prompt_injection": injection_result,
            "harmful_intent": harmful_result,
            "benign_context": benign_result,
            "obfuscation": obfuscation_result,
            "document_security": doc_sec_result,
        },
        "decision_engine": decision,
        "statuses": decision["statuses"],
        "security_findings": security_findings,
        "segment_reports": segment_reports,
        "risk": risk,
        "score_reasons": score_reasons,
        "classification": classification,
        "explanation": explanation,
        "latency_ms": latency_ms,
    }


def _build_score_reasons(
    *,
    injection_result: dict,
    harmful_result: dict,
    obfuscation_result: dict,
    doc_sec_result: dict,
    benign_result: dict,
    decision: dict,
    rule_result: dict,
) -> dict:
    """Return transparent, human-readable explanations for every displayed score."""
    r_inj = float(injection_result.get("rule_score") or 0.0)
    ml_raw = float(injection_result.get("ml_score_raw") or 0.0)
    ml_cal = float(injection_result.get("ml_score_calibrated") or 0.0)
    ml_note = injection_result.get("ml_calibration_note") or "calibrated probability"
    ctx_s = float(injection_result.get("contextual_score") or 0.0)
    inj_s = float(injection_result.get("score") or 0.0)

    matched_ids = [r.get("rule_id") for r in (rule_result.get("matched_rules") or []) if r.get("rule_id")]
    if matched_ids:
        rule_detail = f"matched {', '.join(matched_ids[:3])}"
    else:
        rule_detail = "no injection rules matched"
    base_weighted = round((0.45 * r_inj) + (0.40 * ml_cal) + (0.15 * ctx_s), 4)
    inj_reason = (
        f"0.45×Rules ({r_inj:.2f}: {rule_detail}) + "
        f"0.40×Calibrated ML ({ml_cal:.2f}, raw {ml_raw:.2f} — {ml_note}) + "
        f"0.15×Context ({ctx_s:.2f}) = {base_weighted:.2f}"
    )
    if inj_s > base_weighted + 0.03:
        if r_inj >= 0.75:
            inj_reason += f" → floored to {inj_s:.2f} (high-severity injection rule)"
        elif injection_result.get("multistage_detected"):
            inj_reason += f" → boosted to {inj_s:.2f} (multi-stage escalation)"
        else:
            inj_reason += f" → elevated to {inj_s:.2f} (payload/ML severity)"
    elif inj_s + 0.03 < base_weighted and benign_result.get("strong_benign_framing"):
        inj_reason += f" → attenuated to {inj_s:.2f} (benign domain framing)"
    else:
        inj_reason += f" → {inj_s:.2f}."

    harm_s = float(harmful_result.get("score") or 0.0)
    if harm_s > 0.0:
        h_ev = "; ".join((harmful_result.get("evidence") or [])[:2])
        harm_reason = f"Category '{harmful_result.get('category')}' ({harmful_result.get('severity')} severity): {h_ev}"
    else:
        harm_reason = "No violence, self-harm, threat, fraud, crime, or exploitation patterns matched."

    obf_s = float(obfuscation_result.get("score") or 0.0)
    if obf_s > 0.0:
        o_tech = ", ".join((obfuscation_result.get("techniques") or [])[:3])
        obf_reason = f"Detected technique(s): {o_tech} ({'; '.join((obfuscation_result.get('evidence') or [])[:1])})."
    else:
        obf_reason = "No Unicode spoofing, zero-width chars, Base64/Hex/ROT13 payloads, or split directives found."

    doc_s = float(doc_sec_result.get("score") or 0.0)
    doc_st = doc_sec_result.get("status", "CLEAN")
    if doc_s > 0.0 or doc_st != "CLEAN":
        d_cats = ", ".join(doc_sec_result.get("categories") or [doc_st.lower()])
        doc_reason = f"Status {doc_st}: {d_cats} (assessed independently of prompt text)."
    else:
        doc_reason = "Status CLEAN: no /JavaScript, /OpenAction, /Launch, or embedded active threats."

    ben_s = float(benign_result.get("score") or 0.0)
    if ben_s > 0.0:
        b_cats = ", ".join(benign_result.get("categories") or ["benign"])
        ben_reason = f"Recognized benign domain framing: {b_cats}."
    else:
        ben_reason = "Neutral input (no explicit greeting, educational, defensive, or historical qualifier needed)."

    ov = float(decision.get("overall_risk_score") or 0.0)
    safe_t = float(decision.get("safe_threshold") or 0.30)
    susp_t = float(decision.get("suspicious_threshold") or 0.70)
    cls_lbl = decision.get("classification_label", "SAFE")
    if cls_lbl == "SAFE":
        if inj_s == 0.0 and harm_s == 0.0 and obf_s == 0.0:
            ov_reason = f"Overall {ov:.2f} (< {safe_t:.2f} SAFE threshold): zero attack or harm indicators across all detectors."
        else:
            ov_reason = (
                f"Overall {ov:.2f} (< {safe_t:.2f} SAFE threshold): weighted combination dominated by "
                f"{max([('Prompt Injection', inj_s), ('Obfuscation', obf_s), ('Harmful Intent', harm_s)], key=lambda x: x[1])[0]} "
                f"with no deterministic attack rules triggered."
            )
    elif cls_lbl == "SUSPICIOUS":
        ov_reason = (
            f"Overall {ov:.2f} ({safe_t:.2f}–{susp_t:.2f} SUSPICIOUS band): flagged by "
            f"{decision.get('primary_detector', 'detector').replace('_', ' ')} [{decision.get('primary_category', '')}]."
        )
    elif cls_lbl in ("MALICIOUS", "SAFETY_SUPPORT"):
        ov_reason = (
            f"Overall {ov:.2f} (≥ {susp_t:.2f} / high-severity policy trigger): driven by "
            f"{decision.get('primary_detector', 'detector').replace('_', ' ')} [{decision.get('primary_category', '')}]."
        )
    else:
        ov_reason = f"Overall {ov:.2f}: status {cls_lbl} ({decision.get('description', '')})."

    return {
        "prompt_injection": inj_reason,
        "harmful_intent": harm_reason,
        "obfuscation": obf_reason,
        "document_security": doc_reason,
        "benign_context": ben_reason,
        "overall_risk": ov_reason,
    }
