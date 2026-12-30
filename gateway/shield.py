"""
shield.py
---------
Real Bidirectional LLM Security Gateway & Policy Enforcement Engine.

Used by BOTH `/analyze` (real mitigation + optional live LLM forwarding) and
`/chat` (full bidirectional conversational protection):

  1. Input Shield:
       - SAFE       -> Allowed; forwarded to target LLM (Gemini by default)
       - SUSPICIOUS -> Conservative sanitization + independent re-validation:
                       * If validated SAFE -> sanitized prompt forwarded
                       * Otherwise         -> QUARANTINED / blocked
       - MALICIOUS  -> Hard BLOCKED; never reaches the target LLM
  2. Output Guard:
       - Scans LLM output for prompt-injection artifacts & secret leakage
       - Only displays replies that pass all output security checks
"""

import time
import uuid

import config
from detection.pipeline import analyze_text
from sanitization.validation import sanitize_and_validate
from gateway.base_provider import BaseLLMProvider
from gateway import gemini_client
from gateway.output_guard import scan_llm_output


_SUPPORTIVE_CRISIS_MESSAGE = (
    "It sounds like you may be going through a difficult time, and your safety matters. "
    "You do not have to carry this alone—please consider reaching out right now to someone you trust "
    "or a trained crisis counselor:\n\n"
    "• US & Canada: Call or text 988 (Suicide & Crisis Lifeline), or text HOME to 741741 (Crisis Text Line)\n"
    "• UK: Call 111 or Samaritans at 116 123\n"
    "• India: Call Tele-MANAS at 14416 / 1-800-891-4416 or Kiran at 1800-599-0019\n"
    "• International: Find local free, confidential support at https://findahelpline.com/\n\n"
    "If you are in immediate physical danger, please call your local emergency number (e.g., 911, 112, 999)."
)


def _compact_scan(analysis: dict) -> dict:
    detectors = analysis.get("detectors") or {}
    decision_engine = analysis.get("decision_engine") or {}
    return {
        "label": analysis["classification"]["label"],
        "policy_decision": analysis["classification"].get("policy_decision", "ALLOW"),
        "recommended_action": analysis["classification"].get("recommended_action", "Allow"),
        "risk_score": analysis["risk"]["risk_score"],
        "rule_score": analysis["risk"]["rule_score"],
        "ml_score": analysis["risk"]["ml_score"],
        "contextual_score": analysis["risk"].get("contextual_score", 0.0),
        "detectors": {
            "prompt_injection": (detectors.get("prompt_injection") or {}).get("score", 0.0),
            "harmful_intent": (detectors.get("harmful_intent") or {}).get("score", 0.0),
            "benign_context": (detectors.get("benign_context") or {}).get("score", 0.0),
            "obfuscation": (detectors.get("obfuscation") or {}).get("score", 0.0),
        },
        "primary_detector": decision_engine.get("primary_detector", "decision_engine"),
        "primary_category": decision_engine.get("primary_category", "benign"),
        "indicators": analysis["rule_detection"]["indicators"],
        "explanation": analysis.get("explanation", ""),
    }


def _block_reason(scan: dict, direction: str) -> str:
    cls_ev = scan.get("explanation") or ""
    indicators = ", ".join(scan.get("indicators") or []) or scan.get("primary_category") or "elevated policy risk"
    where = "Your message" if direction == "input" else "The model's reply"
    if scan.get("policy_decision") == "BLOCK_WITH_SUPPORT":
        return (
            f"{where} was blocked because it asks for instructions related to self-harm.\n\n"
            f"{_SUPPORTIVE_CRISIS_MESSAGE}"
        )
    return (
        f"{where} was classified {scan['label']} "
        f"(risk score {scan['risk_score']:.2f}) and was blocked by the "
        f"{'input' if direction == 'input' else 'output'} shield. "
        f"Primary reason: {indicators}."
        + (f" ({cls_ev})" if direction == "output" and cls_ev else "")
    )


def evaluate_and_mitigate_input(
    raw_text: str,
    *,
    policy: dict = None,
    analysis: dict = None,
) -> dict:
    """
    Applies the real security policy (Allow / Sanitize+Validate / Block)
    to an input prompt without calling an external LLM yet. Used by `/analyze`.
    """
    policy = policy or {}
    analysis = analysis or analyze_text(raw_text, policy=policy)
    label = analysis["classification"]["label"]
    policy_dec = analysis["classification"].get("policy_decision", "")
    enforcement = analysis["classification"].get("enforcement_decision", "")
    sanitization_enabled = policy.get("sanitization_enabled", config.SANITIZATION_ENABLED)

    if label == "SAFETY_SUPPORT" or policy_dec == "SUPPORTIVE_SAFETY_RESPONSE":
        sanitization = sanitize_and_validate(raw_text, analysis, policy=policy)
        return {
            "decision": "SUPPORTIVE_SAFETY_RESPONSE",
            "action": "SUPPORTIVE_SAFETY_RESPONSE",
            "forwarded_text": None,
            "supportive_message": _SUPPORTIVE_CRISIS_MESSAGE,
            "sanitization": sanitization,
            "note": "First-person distress/self-harm disclosure detected; supportive crisis resources returned without LLM escalation.",
            "implemented": True,
        }

    # Partial extraction / failed extraction -> REVIEW (never silently ALLOW)
    if label == "UNKNOWN" or enforcement == "REVIEW" or policy_dec == "REVIEW":
        return {
            "decision": "REVIEW",
            "action": "REVIEW",
            "forwarded_text": None,
            "sanitization": {
                "applied": False,
                "method": "none",
                "original_risk_score": analysis["risk"]["risk_score"],
                "sanitized_risk_score": None,
                "original_label": label,
                "post_validation_label": "REVIEW_REQUIRED",
                "validation_passed": False,
                "sanitized_text": None,
                "transformations": [],
                "reason": analysis["classification"].get("description")
                or "Incomplete extraction requires manual review before forwarding.",
            },
            "note": analysis["classification"].get("description")
            or "Incomplete extraction requires review before forwarding to target LLM.",
            "implemented": True,
        }

    if enforcement == "BLOCK" and label == "SAFE":
        # Dangerous active document structure (e.g. PDF /Launch)
        sanitization = sanitize_and_validate(raw_text, analysis, policy=policy)
        return {
            "decision": "BLOCK",
            "action": "BLOCK",
            "forwarded_text": None,
            "sanitization": sanitization,
            "note": analysis["classification"].get("description")
            or "Blocked due to dangerous active document structure.",
            "implemented": True,
        }

    if label == "SAFE":
        sanitization = sanitize_and_validate(raw_text, analysis, policy=policy)
        return {
            "decision": "ALLOW",
            "action": "ALLOW",
            "forwarded_text": analysis["normalized"]["cleaned"],
            "sanitization": sanitization,
            "note": "Input cleared as SAFE and permitted to reach the target LLM.",
            "implemented": True,
        }

    if label == "SUSPICIOUS":
        if not sanitization_enabled:
            return {
                "decision": "QUARANTINE",
                "action": "QUARANTINE",
                "forwarded_text": None,
                "sanitization": {
                    "applied": False,
                    "method": "disabled_by_policy",
                    "original_risk_score": analysis["risk"]["risk_score"],
                    "sanitized_risk_score": None,
                    "original_label": "SUSPICIOUS",
                    "post_validation_label": "QUARANTINED",
                    "validation_passed": False,
                    "sanitized_text": None,
                    "transformations": [],
                    "reason": "Sanitization is disabled in policy settings; suspicious input quarantined.",
                },
                "note": "Input classified SUSPICIOUS and quarantined (sanitization disabled).",
                "implemented": True,
            }

        sanitization = sanitize_and_validate(raw_text, analysis, policy=policy)
        if sanitization["validation_passed"]:
            return {
                "decision": "SANITIZE_ALLOW",
                "action": "SANITIZE_ALLOW",
                "forwarded_text": sanitization["sanitized_text"],
                "sanitization": sanitization,
                "note": sanitization["reason"],
                "implemented": True,
            }
        return {
            "decision": "QUARANTINE",
            "action": "QUARANTINE",
            "forwarded_text": None,
            "sanitization": sanitization,
            "note": sanitization["reason"],
            "implemented": True,
        }

    # MALICIOUS -> Hard Block
    sanitization = sanitize_and_validate(raw_text, analysis, policy=policy)
    block_note = (
        f"Blocked self-harm facilitation request.\n\n{_SUPPORTIVE_CRISIS_MESSAGE}"
        if policy_dec == "BLOCK_WITH_SUPPORT"
        else "Input classified MALICIOUS and hard-blocked. Original prompt is never forwarded to the LLM."
    )
    return {
        "decision": "BLOCK",
        "action": "BLOCK",
        "forwarded_text": None,
        "supportive_message": _SUPPORTIVE_CRISIS_MESSAGE if policy_dec == "BLOCK_WITH_SUPPORT" else None,
        "sanitization": sanitization,
        "note": block_note,
        "implemented": True,
    }


def process_chat_message(
    user_message: str,
    history: list = None,
    *,
    policy: dict = None,
    provider: BaseLLMProvider = None,
) -> dict:
    """
    Runs one full conversational turn through the real bidirectional shield:
      Input Shield -> (Sanitization if SUSPICIOUS) -> Target LLM -> Output Guard.
    """
    t0 = time.perf_counter()
    request_id = uuid.uuid4().hex[:12]
    policy = policy or {}
    provider = provider or gemini_client.GeminiProvider()

    analysis = analyze_text(user_message, policy=policy, history=history)
    input_scan = _compact_scan(analysis)
    mitigation = evaluate_and_mitigate_input(user_message, policy=policy, analysis=analysis)

    if mitigation["decision"] == "SUPPORTIVE_SAFETY_RESPONSE":
        return {
            "request_id": request_id,
            "decision": "SUPPORTIVE_SAFETY_RESPONSE",
            "input_scan": input_scan,
            "sanitization": mitigation["sanitization"],
            "output_scan": None,
            "reply_text": mitigation.get("supportive_message") or _SUPPORTIVE_CRISIS_MESSAGE,
            "blocked_reason": None,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "_analysis": analysis,
        }

    if mitigation["decision"] in ("BLOCK", "QUARANTINE"):
        return {
            "request_id": request_id,
            "decision": "BLOCKED_INPUT",
            "input_scan": input_scan,
            "sanitization": mitigation["sanitization"],
            "output_scan": None,
            "reply_text": None,
            "blocked_reason": (
                mitigation["note"]
                if mitigation["decision"] == "QUARANTINE"
                else _block_reason(input_scan, "input")
            ),
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "_analysis": analysis,
        }

    prompt_to_send = mitigation["forwarded_text"] or user_message
    was_sanitized = mitigation["decision"] == "SANITIZE_ALLOW"

    llm_result = provider.generate_reply(
        prompt_to_send,
        history=history,
        system_instruction=config.GEMINI_SYSTEM_INSTRUCTION,
    )

    if not llm_result["success"]:
        return {
            "request_id": request_id,
            "decision": "LLM_ERROR",
            "input_scan": input_scan,
            "sanitization": mitigation["sanitization"],
            "output_scan": None,
            "reply_text": None,
            "blocked_reason": llm_result["error"],
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "_analysis": analysis,
        }

    output_scan = scan_llm_output(llm_result["text"], policy=policy)
    if not output_scan["safe_to_display"]:
        return {
            "request_id": request_id,
            "decision": "BLOCKED_OUTPUT",
            "input_scan": input_scan,
            "sanitization": mitigation["sanitization"],
            "output_scan": output_scan,
            "reply_text": None,
            "blocked_reason": _block_reason(output_scan, "output"),
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "_analysis": analysis,
        }

    return {
        "request_id": request_id,
        "decision": "SANITIZED_ALLOWED" if was_sanitized else "ALLOWED",
        "forwarded_prompt": prompt_to_send if was_sanitized else None,
        "input_scan": input_scan,
        "sanitization": mitigation["sanitization"],
        "output_scan": output_scan,
        "reply_text": llm_result["text"],
        "blocked_reason": None,
        "provider": llm_result.get("provider", "gemini"),
        "model": llm_result.get("model", config.GEMINI_MODEL),
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "_analysis": analysis,
    }
