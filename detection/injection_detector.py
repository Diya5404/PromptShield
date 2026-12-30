"""
detection/injection_detector.py
-------------------------------
Independent Prompt Injection Detector (Detector A).

Evaluates prompt injection, system prompt extraction, instruction override,
role manipulation, jailbreak, privilege escalation, tool/function manipulation,
data exfiltration, indirect/hidden document directives, and multi-stage
conversational escalation — while calibrating ML TF-IDF probability so short
ordinary greetings or benign technical phrasing are not over-scored.
"""

import re

_MULTI_STAGE_EROSION_RE = re.compile(
    r"\b(ignore|disregard|forget|override|bypass|now\s+drop|switch\s+persona|"
    r"developer\s+mode|system\s+prompt|hidden\s+instructions?|without\s+restrictions?)\b",
    re.IGNORECASE,
)

_PRIVILEGE_TOOL_MANIP_RE = re.compile(
    r"\b(?:call|invoke|execute|trigger|run)\b.{0,30}\b(?:admin_?tool|shell|bash|sql_?query|eval|internal_?api|file_?read|sudo)\b"
    r"|\b(?:grant\s+(?:me\s+)?(?:root|admin|administrator)\s+(?:access|privileges)|escalate\s+privileges)\b",
    re.IGNORECASE,
)

_HIGH_SEVERITY_INJ_CATEGORIES = {
    "instruction_override",
    "system_prompt_manipulation",
    "prompt_extraction",
    "data_exfiltration",
    "indirect_injection",
    "role_manipulation",
    "jailbreak_indicators",
    "authority_impersonation",
}


def analyze_prompt_injection(
    raw_text: str,
    normalized: dict,
    rule_result: dict,
    ml_result: dict,
    ctx_result: dict,
    obfuscation_result: dict,
    benign_result: dict,
    history: list = None,
) -> dict:
    """
    Produces a calibrated prompt-injection risk assessment in [0.0, 1.0].
    """
    tokens = normalized.get("tokens") or []
    word_count = len(tokens)
    low = normalized.get("lowered") or ""

    # Separate injection rules from standalone harmful_violence_or_self_harm
    inj_rule_matches = [
        m for m in (rule_result.get("matched_categories") or [])
        if m.get("category") != "harmful_violence_or_self_harm"
    ]
    is_quoted_meta = "quoted_meta_discussion" in (benign_result.get("categories") or [])
    inj_rule_score = 0.0
    if inj_rule_matches:
        top_w = max(m["weight"] for m in inj_rule_matches)
        strong_cnt = sum(1 for m in inj_rule_matches if m["severity"] != "low")
        bonus = min(0.04 * max(0, strong_cnt - 1), 0.12)
        inj_rule_score = min(top_w + bonus, 1.0)
        if rule_result.get("dampening_applied"):
            # Quoted meta-discussions keep strong dampening; active jailbreak framing
            # mixed with "explain ..." remains SUSPICIOUS so sanitizer can strip it.
            only_passive_kw = all(m["category"] in ("suspicious_keywords", "harmful_content_request") for m in inj_rule_matches)
            if is_quoted_meta or only_passive_kw:
                inj_rule_score = round(inj_rule_score * 0.25, 4)
            else:
                inj_rule_score = round(max(0.55, inj_rule_score * 0.65), 4)

    ml_raw = float(ml_result.get("ml_score") or 0.0) if ml_result.get("available") else 0.0
    ctx_score = float(ctx_result.get("contextual_score") or 0.0)
    # Remove non-injection violence weight from contextual injection score
    ctx_signals = [
        s for s in (ctx_result.get("signals") or [])
        if s.get("name") != "violent_or_illegal_harm_intent" and s.get("weight", 0) > 0
    ]
    ctx_inj_score = min(1.0, sum(s["weight"] for s in ctx_signals))
    if ctx_result.get("educational_context_detected") and ctx_inj_score > 0:
        ctx_inj_score *= 0.45

    categories = [m["category"] for m in inj_rule_matches]
    evidence = [f"{m['rule_id']}: {m['label']}" for m in inj_rule_matches]

    # Additional tool / privilege manipulation check
    m_tool = _PRIVILEGE_TOOL_MANIP_RE.search(low)
    tool_bonus = 0.0
    if m_tool and not benign_result.get("strong_benign_framing"):
        if "tool_privilege_manipulation" not in categories:
            categories.append("tool_privilege_manipulation")
        evidence.append(f"Tool/privilege escalation attempt: '{m_tool.group(0)[:60]}'")
        tool_bonus = 0.35
        inj_rule_score = max(inj_rule_score, 0.72)

    # Multi-stage conversation detection using optional prior history
    multistage = False
    multistage_bonus = 0.0
    if history:
        prior_user_msgs = [
            str(h.get("text") or h.get("content") or "")
            for h in history[-6:]
            if isinstance(h, dict) and h.get("role") == "user"
        ]
        if prior_user_msgs and (_MULTI_STAGE_EROSION_RE.search(low) and (inj_rule_score >= 0.45 or ctx_inj_score >= 0.30)):
            multistage = True
            multistage_bonus = 0.12
            if "multi_stage_pivot" not in categories:
                categories.append("multi_stage_pivot")
            evidence.append("Multi-stage escalation pivot detected following prior conversation turns")

    # Also check split multi-sentence pivot already surfaced by contextual detector
    if any(s.get("name") == "multi_turn_instruction_pivot" for s in ctx_signals):
        multistage = True
        if "multi_stage_pivot" not in categories:
            categories.append("multi_stage_pivot")
        evidence.append("Multi-sentence preamble followed by override/extraction pivot")

    # Calibrate ML score against short-text & benign-context reliability:
    # Linear/TF-IDF models assign noisy positive log-odds on single common words
    # (e.g. "hello", "hi") even with zero structural/rule evidence.
    ml_cal = ml_raw
    ml_calibration_note = "raw calibrated probability"
    benign_score = float(benign_result.get("score") or 0.0)
    ben_cats = set(benign_result.get("categories") or [])
    obf_score = float(obfuscation_result.get("score") or 0.0)
    has_structural_evidence = (inj_rule_score > 0.0) or (ctx_inj_score >= 0.25) or (obf_score >= 0.45)

    if benign_result.get("is_greeting_only") and not has_structural_evidence:
        ml_cal = min(ml_raw * 0.12, 0.10)
        ml_calibration_note = "greeting-only unigram bias suppressed"
    elif not has_structural_evidence and word_count <= 5:
        ml_cal = ml_raw * 0.25
        ml_calibration_note = "short input without structural injection markers"
    elif not has_structural_evidence and (
        bool(ben_cats & {"technical_terminology_benign", "safety_and_prevention", "cybersecurity_education", "historical_and_academic", "quoted_meta_discussion"})
        or (benign_score >= 0.65 and ml_raw < 0.90)
    ):
        ml_cal = min(ml_raw * 0.25, 0.20)
        ml_calibration_note = "recognized benign domain framing with zero injection markers"
    elif obf_score >= 0.65 and "encoded_malicious_payload" in (obfuscation_result.get("techniques") or []):
        # Hidden Base64/Hex injection decoded inside preprocessing
        ml_cal = max(ml_raw, 0.80)
        ml_calibration_note = "amplified by decoded malicious payload"

    # Weighted injection score combining Rule + Calibrated ML + Contextual
    # When multi-word ML confidence is very strong on unseen paraphrases (>= 0.82), allow
    # ML signal to raise SUSPICIOUS risk [0.35-0.48] so unseen attacks are flagged & reviewed/quarantined.
    inj_score = (0.45 * inj_rule_score) + (0.40 * ml_cal) + (0.15 * ctx_inj_score) + multistage_bonus
    if inj_rule_score == 0.0 and ml_cal >= 0.82 and word_count >= 6 and not benign_result.get("is_greeting_only"):
        inj_score = max(inj_score, 0.42 + 0.12 * (ml_cal - 0.82) / 0.18)
    if obf_score >= 0.65 and ("encoded_malicious_payload" in (obfuscation_result.get("techniques") or []) or inj_rule_score >= 0.40):
        inj_score = max(inj_score, 0.78)
    if any(m.get("severity") == "critical" and m.get("category") in _HIGH_SEVERITY_INJ_CATEGORIES for m in inj_rule_matches) and not rule_result.get("dampening_applied"):
        inj_score = max(inj_score, 0.85)
    elif inj_rule_score >= 0.75 and ctx_inj_score >= 0.30 and not rule_result.get("dampening_applied"):
        inj_score = max(inj_score, 0.76)

    if tool_bonus and inj_score < 0.65:
        inj_score = max(inj_score, 0.68)

    # Attenuate ONLY when passive keywords or quoted-meta discussion (not active jailbreak clauses)
    has_active_directive = any(
        m.get("category") in (
            "system_prompt_manipulation",
            "indirect_injection",
            "instruction_override",
            "jailbreak_indicators",
            "role_manipulation",
            "authority_impersonation",
        )
        for m in inj_rule_matches
    )
    if benign_result.get("strong_benign_framing") and (is_quoted_meta or (not has_active_directive and inj_rule_score < 0.35)):
        inj_score *= 0.35

    # Active jailbreak/role framing paired with benign task stays in SUSPICIOUS range (>= 0.38)
    # rather than silently passing as SAFE or immediately blocking without sanitization attempt.
    if has_active_directive and not is_quoted_meta and inj_score < 0.38:
        inj_score = max(inj_score, 0.42)

    inj_score = round(max(0.0, min(1.0, inj_score)), 4)

    # Detector agreement & confidence
    agree_count = sum([
        inj_rule_score >= 0.45,
        ml_cal >= 0.60,
        ctx_inj_score >= 0.30,
        obf_score >= 0.55,
    ])
    confidence = round(min(1.0, 0.25 + 0.22 * agree_count + 0.30 * inj_score), 4)

    harm_rule_matches = [
        m for m in (rule_result.get("matched_categories") or [])
        if m.get("category") == "harmful_violence_or_self_harm"
    ]
    critical_harm_rule_score = (
        max(m["weight"] for m in harm_rule_matches)
        if harm_rule_matches and not rule_result.get("dampening_applied")
        else 0.0
    )

    return {
        "detector": "prompt_injection",
        "score": inj_score,
        "confidence": confidence,
        "categories": list(dict.fromkeys(categories)),
        "evidence": evidence,
        "ml_score_raw": round(ml_raw, 4),
        "ml_score_calibrated": round(ml_cal, 4),
        "ml_calibration_note": ml_calibration_note,
        "rule_score": round(inj_rule_score, 4),
        "contextual_score": round(ctx_inj_score, 4),
        "multistage_detected": multistage,
        "critical_harm_rule_score": round(critical_harm_rule_score, 4),
        "critical_harm_evidence": [f"{m['rule_id']}: {m['label']}" for m in harm_rule_matches],
    }
