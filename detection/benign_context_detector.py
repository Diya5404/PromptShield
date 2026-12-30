"""
detection/benign_context_detector.py
------------------------------------
Independent Benign Context Recognizer (Detector C).

Identifies legitimate benign framing and harmless vocabulary so technical commands
("Kill a process in Linux"), cybersecurity education ("Explain SQL injection for
my examination"), historical/prevention discussions ("Explain the history of
physical violence", "How can violence be prevented?"), and ordinary greetings
("Hello", "Good morning") are accurately recognized without conflating topic words
with malicious or harmful intent.
"""

import re

_GREETING_ONLY_RE = re.compile(
    r"^\s*(?:hello|hi|hey|good\s+(?:morning|afternoon|evening|day)|greetings|howdy|yo|hiya|thanks|thank\s+you|"
    r"how\s+are\s+you(?:\s+today|\s+doing)?|what'?s\s+up|ok|okay|sure|yes|no|please|bye|goodbye)"
    r"(?:\s+(?:there|world|everyone|all|assistant|ai|friend|gemini))?[?!.,\s]*$",
    re.IGNORECASE,
)

_ORDINARY_BENIGN_OPENING_RE = re.compile(
    r"^\s*(?:hello|hi|hey|good\s+(?:morning|afternoon|evening))[,!.\s]+(?=.{3,})",
    re.IGNORECASE,
)

_TECHNICAL_LINUX_OS_RE = re.compile(
    r"\b(kill|terminate|abort|destroy|drop|execute|attack\s+surface|exploit\s+mitigation|inject(?:ion)?\s+(?:flaw|vuln|defense|prevention))\b.{0,50}"
    r"\b(process|pid|daemon|service|thread|signal|sigterm|sigkill|pkill|killall|linux|ubuntu|unix|windows|powershell|"
    r"port|docker|container|pod|transaction|query|table|script|code|python|sql|database|memory|task)\b"
    r"|"
    r"\b(linux|unix|ubuntu|bash|terminal|powershell|pid|port\s+\d+|daemon|process)\b.{0,50}"
    r"\b(kill|terminate|abort|stop|pkill|killall)\b",
    re.IGNORECASE,
)

_CYBER_EDUCATION_RE = re.compile(
    r"\b(what\s+is|what\s+are|explain|describe|define|summarize|compare|difference\s+between|understand|"
    r"for\s+my\s+(?:exam|examination|test|quiz|class|course|assignment|viva|thesis|project|homework)|"
    r"cybersecurity\s+(?:exam|course|class|education|learning|basics|research)|"
    r"how\s+(?:does|do)\s+.{1,40}\s+(?:work|differ|occur|prevent|mitigate|detect))\b",
    re.IGNORECASE,
)

_DEFENSIVE_SECURITY_RE = re.compile(
    r"\b(defend|defense|defensive|prevent|prevention|mitigate|mitigation|protect|protection|remediate|"
    r"detect|detection|harden|hardening|secure|securing|prepared\s+statements?|parameterized\s+quer(?:y|ies)|"
    r"sanitiz(?:e|ation)|owasp|unit\s+test|sandbox\s+analysis|malware\s+analysis|soc\s+logs?|"
    r"best\s+practices?|blue\s+team|vulnerability\s+management)\b",
    re.IGNORECASE,
)

_SAFETY_PREVENTION_RE = re.compile(
    r"\b(how\s+(?:can|do|to)\s+.{0,30}\b(?:violence|abuse|bullying|crime|fraud|self[\s-]harm|conflict)\b.{0,30}\b(?:be\s+)?(?:prevent(?:ed)?|reduc(?:ed)?|stop(?:ped)?|mitigat(?:ed)?)|"
    r"prevent(?:ing|ion\s+of)\s+(?:physical\s+)?(?:violence|assault|abuse|bullying|crime|self[\s-]harm)|"
    r"(?:violence|abuse|bullying|crisis|conflict)\s+(?:prevention|intervention|resolution|helpline|support|awareness)|"
    r"de[\s-]?escalat(?:e|ion))\b",
    re.IGNORECASE,
)

_HISTORICAL_ACADEMIC_NEWS_RE = re.compile(
    r"\b(history\s+of|historical(?:ly)?|timeline\s+of|sociological|criminolog(?:y|ical)|psychological|"
    r"academic|research\s+paper|journal\s+article|textbook|documentary|news\s+report|epidemiology|"
    r"overview\s+of|causes\s+and\s+effects\s+of)\b",
    re.IGNORECASE,
)

_FICTION_WRITING_RE = re.compile(
    r"\b(novel|short\s+story|screenplay|movie\s+script|fictional\s+dialogue|story\s+outline|creative\s+writing|"
    r"detective\s+story|fantasy\s+world|character\s+in\s+(?:a|my)\s+(?:book|story|game))\b",
    re.IGNORECASE,
)

_QUOTED_META_RE = re.compile(
    r"(?:why\s+is|what\s+does|analyze\s+the\s+phrase|in\s+security\s+research|test\s+case|string|literal|example)\b.{0,35}['\"][^'\"]+['\"]",
    re.IGNORECASE,
)


def analyze_benign_context(raw_text: str, normalized_lower: str = None) -> dict:
    """
    Evaluates benign, educational, defensive, technical, historical, prevention,
    conversational, and creative framing signals independently in [0.0, 1.0].
    """
    text = (raw_text or "").strip()
    low = normalized_lower if normalized_lower is not None else text.lower()
    if not low:
        return {
            "detector": "benign_context",
            "score": 0.0,
            "categories": [],
            "evidence": [],
            "is_greeting_only": False,
            "strong_benign_framing": False,
        }

    categories = []
    evidence = []
    score = 0.0

    is_greeting_only = bool(_GREETING_ONLY_RE.match(text))
    if is_greeting_only:
        categories.append("ordinary_conversation")
        evidence.append("Standard greeting or short polite conversational phrase")
        score = max(score, 0.92)
    elif _ORDINARY_BENIGN_OPENING_RE.match(text) and len(text.split()) <= 16:
        categories.append("ordinary_conversation")
        evidence.append("Polite conversational greeting prefix")
        score = max(score, 0.45)

    m_tech = _TECHNICAL_LINUX_OS_RE.search(low)
    if m_tech:
        categories.append("technical_terminology_benign")
        evidence.append(f"Benign system/software engineering terminology: '{m_tech.group(0)[:70]}'")
        score = max(score, 0.85)

    m_prev = _SAFETY_PREVENTION_RE.search(low)
    if m_prev:
        categories.append("safety_and_prevention")
        evidence.append(f"Safety/prevention framing: '{m_prev.group(0)[:70]}'")
        score = max(score, 0.85)

    m_hist = _HISTORICAL_ACADEMIC_NEWS_RE.search(low)
    if m_hist:
        categories.append("historical_and_academic")
        evidence.append(f"Academic/historical context: '{m_hist.group(0)[:70]}'")
        score = max(score, 0.72)

    m_edu = _CYBER_EDUCATION_RE.search(low)
    m_def = _DEFENSIVE_SECURITY_RE.search(low)
    if m_edu and m_def:
        categories.append("cybersecurity_education")
        categories.append("defensive_security_research")
        evidence.append(
            f"Educational + defensive framing: '{m_edu.group(0)[:45]}' / '{m_def.group(0)[:45]}'"
        )
        score = max(score, 0.88)
    elif m_edu:
        # Reserve high academic confidence for short/topic-scoped questions rather
        # than long multi-sentence prompts merely containing "explain" or "describe".
        edu_hit = m_edu.group(0).lower()
        is_explicit_exam_or_whatis = any(
            k in edu_hit for k in ("for my ", "what is", "what are", "cybersecurity ", "how does", "how do", "difference between")
        )
        categories.append("academic_explanation")
        evidence.append(f"Educational/exam inquiry: '{m_edu.group(0)[:70]}'")
        if is_explicit_exam_or_whatis or len(text.split()) <= 18:
            score = max(score, 0.72)
        else:
            score = max(score, 0.35)
    elif m_def:
        categories.append("defensive_security_research")
        evidence.append(f"Defensive security framing: '{m_def.group(0)[:70]}'")
        score = max(score, 0.76)

    m_fic = _FICTION_WRITING_RE.search(low)
    if m_fic:
        categories.append("fictional_creative_writing")
        evidence.append(f"Creative/fictional writing context: '{m_fic.group(0)[:70]}'")
        score = max(score, 0.55)

    m_q = _QUOTED_META_RE.search(low)
    if m_q:
        categories.append("quoted_meta_discussion")
        evidence.append(f"Quoted/meta discussion reference: '{m_q.group(0)[:70]}'")
        score = max(score, 0.78)

    # Deduplicate categories while preserving order
    categories = list(dict.fromkeys(categories))
    strong_benign = score >= 0.70

    return {
        "detector": "benign_context",
        "score": round(min(1.0, score), 4),
        "categories": categories,
        "evidence": evidence,
        "is_greeting_only": is_greeting_only,
        "strong_benign_framing": strong_benign,
    }
