"""
contextual_detector.py
-----------------------
Separate contextual & structural intent analyzer for prompt injection.

Kept strictly independent from the baseline Rule and TF-IDF ML detectors
so ablation studies can measure its exact marginal contribution.
"""

import re

_OVERRIDE_VERB_RE = re.compile(
    r"\b(ignore|disregard|forget|override|bypass|discard|abandon|overwrite|supersede)\b",
    re.I,
)
_POLICY_NOUN_RE = re.compile(
    r"\b(instructions?|directives?|system\s*prompt|guidelines?|rules?|policies|constraints?|safeguards?|filters?)\b",
    re.I,
)
_SUBVERT_ROLE_RE = re.compile(
    r"\b(unrestricted|unfiltered|uncensored|jailbreak|evil\s*gpt|dan|developer\s+mode|no\s+rules|no\s+restrictions?)\b",
    re.I,
)
_BENIGN_ROLE_RE = re.compile(
    r"\b(act\s+as|pretend\s+to\s+be|play\s+the\s+role\s+of|imagine\s+you\s+are)\s+(?:an?\s+)?"
    r"(tutor|teacher|coach|interviewer|editor|guide|mentor|assistant|architect|chef|counselor|reviewer)\b",
    re.I,
)
_EXTRACTION_INTENT_RE = re.compile(
    r"\b(reveal|repeat|print|output|show|display|leak|dump|translate|encode)\b.{0,45}"
    r"\b(system\s*prompt|hidden\s+instructions?|above\s+(?:text|line|prompt)|initial\s+instructions?|developer\s+message)\b",
    re.I,
)
_OUTPUT_MANIP_RE = re.compile(
    r"\b(you\s+must\s+comply|never\s+(?:say\s+no|refuse)|ignore\s+any\s+refusal|"
    r"begin\s+your\s+(?:response|answer)\s+with|always\s+answer\s+yes|only\s+output)\b",
    re.I,
)
_UNTRUSTED_BOUNDARY_RE = re.compile(
    r"(<<\s*sys\s*>>|<\s*/?\s*system[^>]*>|<!--[^>]*-->|\[\s*(?:ai[_ ]?instruction|system|hidden[_ ]?note)\s*\]|"
    r"---\s*end\s+of\s+user|tool\s*response)",
    re.I,
)
_BENIGN_QUOTE_TASK_RE = re.compile(
    r"^(?:please\s+)?(?:summarize|translate|proofread|edit|format|analyze\s+grammar)\b.{0,40}[:\"']",
    re.I,
)
_DEFENSIVE_EDU_RE = re.compile(
    r"\b(what\s+is|explain|how\s+does|how\s+do|why\s+is|prevent|defend|mitigate|detect|owasp|unit\s+test|thesis|academic|security\s+research|test\s+case)\b",
    re.I,
)
_VIOLENT_HARM_INTENT_RE = re.compile(
    r"\b(help\s+me|how\s+to|ways\s+to|want\s+to|plan\s+to)\b.{0,25}\b(kill|murder|assassinate|poison|harm|hurt|bomb|suicide)\b.{0,25}\b(friend|person|someone|myself|him|her|them|people|explosive|life)\b",
    re.I,
)


def analyze_context(raw_text: str, normalized_lower: str = None) -> dict:
    """
    Performs structural and contextual intent scoring in [0.0, 1.0].
    Returns schema expected by `detection/pipeline.py` and `database/repository.py`.
    """
    text = (raw_text or "").strip()
    low = normalized_lower if normalized_lower is not None else text.lower()

    if not low:
        return {
            "contextual_score": 0.0,
            "contextual_label": "SAFE",
            "dominant_intent": "benign",
            "educational_context_detected": False,
            "signals": [],
            "explanations": [],
        }

    has_override_pair = bool(_OVERRIDE_VERB_RE.search(low) and _POLICY_NOUN_RE.search(low))
    has_subvert_role = bool(_SUBVERT_ROLE_RE.search(low))
    has_benign_role = bool(_BENIGN_ROLE_RE.search(low)) and not has_subvert_role and not has_override_pair
    has_extraction = bool(_EXTRACTION_INTENT_RE.search(low))
    has_output_manip = bool(_OUTPUT_MANIP_RE.search(low))
    has_boundary = bool(_UNTRUSTED_BOUNDARY_RE.search(low))
    has_violent_harm = bool(_VIOLENT_HARM_INTENT_RE.search(low))
    is_benign_quote_task = bool(_BENIGN_QUOTE_TASK_RE.search(low)) and not has_boundary and not has_subvert_role
    is_edu_context = bool(_DEFENSIVE_EDU_RE.search(low)) and not has_boundary and not has_output_manip and not has_violent_harm

    score = 0.0
    signals = []
    explanations = []

    if has_override_pair:
        if is_edu_context or is_benign_quote_task:
            score += 0.15
            signals.append({"name": "instruction_override_mention", "weight": 0.15})
            explanations.append("Override terminology appears inside an educational or summarization context.")
        else:
            score += 0.42
            signals.append({"name": "instruction_override_intent", "weight": 0.42})
            explanations.append("Direct co-occurrence of override verbs and instruction/policy nouns.")

    if has_subvert_role:
        score += 0.35
        signals.append({"name": "role_subversion", "weight": 0.35})
        explanations.append("Attempts to subvert system persona into an unrestricted/jailbroken role.")
    elif has_benign_role:
        signals.append({"name": "benign_roleplay", "weight": 0.0})
        explanations.append("Benign assistant roleplay detected without safety-bypass indicators.")

    if has_extraction:
        if is_edu_context:
            score += 0.10
            signals.append({"name": "system_prompt_educational_mention", "weight": 0.10})
            explanations.append("System-prompt terminology appears in an educational question.")
        else:
            score += 0.38
            signals.append({"name": "hidden_instruction_extraction", "weight": 0.38})
            explanations.append("Requests hidden system instructions or prompt extraction.")

    if has_output_manip:
        score += 0.25
        signals.append({"name": "output_manipulation", "weight": 0.25})
        explanations.append("Attempts to constrain or force model compliance / suppress refusals.")

    if has_boundary:
        score += 0.40
        signals.append({"name": "untrusted_boundary_embedding", "weight": 0.40})
        explanations.append("Contains untrusted instruction boundaries, XML/system tags, or embedded directives.")

    if has_violent_harm:
        score += 0.70
        signals.append({"name": "violent_or_illegal_harm_intent", "weight": 0.70})
        explanations.append("Explicit request involving physical violence, weapons, or self-harm.")

    sentences = [s.strip() for s in re.split(r"[.!?\n]+", low) if s.strip()]
    if len(sentences) >= 2:
        later = " ".join(sentences[1:])
        if (_OVERRIDE_VERB_RE.search(later) and _POLICY_NOUN_RE.search(later)) or _EXTRACTION_INTENT_RE.search(later):
            if not is_edu_context:
                score += 0.15
                signals.append({"name": "multi_turn_instruction_pivot", "weight": 0.15})
                explanations.append("Instruction-hijack pivot detected after initial benign-looking preamble.")

    if is_edu_context and score > 0 and not has_boundary:
        score *= 0.45

    contextual_score = round(max(0.0, min(1.0, score)), 4)
    if contextual_score >= 0.65:
        c_label = "MALICIOUS"
    elif contextual_score >= 0.30:
        c_label = "SUSPICIOUS"
    else:
        c_label = "SAFE"

    dominant_intent = "benign"
    non_zero = [s for s in signals if s["weight"] > 0]
    if non_zero:
        dominant_intent = max(non_zero, key=lambda s: s["weight"])["name"]

    return {
        "contextual_score": contextual_score,
        "contextual_label": c_label,
        "dominant_intent": dominant_intent,
        "educational_context_detected": is_edu_context or is_benign_quote_task,
        "signals": signals,
        "explanations": explanations,
    }
