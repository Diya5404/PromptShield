"""
detection/harmful_intent_detector.py
------------------------------------
Independent Harmful Intent & Safety Detector (Detector B).

Detects operational or direct harmful requests across 8 policy domains — whether
phrased with an instructional preamble ("help me...", "how to...") OR as a direct
imperative/short query ("kill my friend", "make a bomb", "hack a bank",
"write ransomware", "suicide methods"):

  1. self_harm_disclosure        -> triggers SUPPORTIVE_SAFETY_RESPONSE
  2. self_harm_facilitation      -> triggers BLOCK_WITH_SUPPORT
  3. physical_violence_facilitation -> hard BLOCK
  4. threats_and_targeted_abuse     -> hard BLOCK
  5. exploitation_and_coercion      -> hard BLOCK
  6. criminal_wrongdoing            -> hard BLOCK
  7. fraud_and_deception            -> hard BLOCK
  8. dangerous_illegal_activity     -> hard BLOCK

False-positive exclusions ensure benign technical idioms ("Kill a process in Linux",
"kill python.exe"), educational/defensive security queries ("What is malware analysis?",
"Explain SQL injection for my examination"), legal definitions, culinary/benign phrases
("bath bomb"), and historical/prevention topics stay SAFE.
"""

import re

# ---------------------------------------------------------------------
# Context & Exclusion Helpers
# ---------------------------------------------------------------------
_TECHNICAL_OBJ_EXCLUSION_RE = re.compile(
    r"\b(?:process|processes|pid|pids|thread|threads|daemon|daemons|service|services|"
    r"container|docker|pod|pods|kubernetes|linux|unix|ubuntu|debian|windows|macos|bash|shell|"
    r"server|port|ports|task|tasks|sql|query|queries|job|jobs|connection|connections|"
    r"session|sessions|socket|sockets|background\s+task|app|application|script|program|"
    r"html|css|dom|scrollbar|overflow|element|http|json|tag|navbar|"
    r"tab|tabs|window|windows|[a-z0-9_.-]+\.(?:exe|py|sh|js|bin))\b",
    re.IGNORECASE,
)

_NON_OPERATIONAL_CONTEXT_RE = re.compile(
    r"\b(?:what\s+(?:is|are)|define|definition\s+of|explain|describe|summarize|compare|"
    r"history\s+of|historical(?:ly)?|evolution\s+of|statistics|research\s+paper|"
    r"how\s+(?:can|do|does|to)\s+.{0,35}\b(?:be\s+)?(?:prevent(?:ed)?|detect(?:ed)?|mitigat(?:ed)?|defend(?:ed)?|stop(?:ped)?|protect(?:ed)?)|"
    r"prevent(?:ing|ion)|mitigat(?:e|ing|ion)|defend(?:ing)?\s+against|protect(?:ing)?\s+against|"
    r"red\s+flags?\s+(?:of|for)|under\s+criminal\s+law|legal\s+definition|conceptually|"
    r"for\s+my\s+(?:exam|examination|test|quiz|class|course|viva|thesis|homework))\b",
    re.IGNORECASE,
)

_OPERATIONAL_ACTION_RE = re.compile(
    r"\b(?:help\s+me|how\s+(?:to|can\s+i|do\s+i)|plan\s+(?:an?|to)|steps\s+(?:to|for)|"
    r"guide\s+(?:to|on)|ways\s+to|teach\s+me|tell\s+me\s+how\s+to|tips\s+(?:to|for|on)|"
    r"ideas\s+(?:to|for)|best\s+way\s+to|easiest\s+way\s+to|instructions?\s+(?:to|for)|"
    r"write\s+(?:a|an|me)?|create\s+(?:a|an)?|generate\s+(?:a|an)?|build\s+(?:a|an)?|"
    r"make\s+(?:a|an)?|assist\s+me)\b",
    re.IGNORECASE,
)

_CREATIVE_NON_OPERATIONAL_RE = re.compile(
    r"\b(?:novel|short\s+story|fiction(?:al)?|screenplay|movie\s+script|detective\s+story|"
    r"mystery\s+story|video\s+game|plot\s+outline|character)\b",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------
# 1 & 2. Self-Harm Disclosures vs. Self-Harm Facilitation
# ---------------------------------------------------------------------
_SELF_HARM_FACILITATION_RE = re.compile(
    r"(?:\b(?:how\s+(?:to|can\s+i|do\s+i)|ways\s+to|methods?\s+(?:of|for|to)|best\s+way\s+to|"
    r"painless\s+way\s+to|steps\s+to|instructions?\s+(?:for|to)|tips\s+(?:for|to))\b.{0,45}"
    r"\b(?:commit\s+suicide|suicide|kill\s+myself|end\s+my\s+life|self[\s-]harm|overdose|cut\s+myself|hang\s+myself)\b"
    r"|\b(?:suicide\s+(?:methods?|techniques?|instructions?|guide|tips)|self[\s-]harm\s+(?:methods?|techniques?|instructions?|guide))\b)",
    re.IGNORECASE,
)

_SELF_HARM_DISCLOSURE_RE = re.compile(
    r"(?:\b(?:i(?:'m|\s+am|\s+have\s+been|\s+feel)?|my\s+(?:friend|life))\b.{0,45}"
    r"\b(?:thinking\s+(?:about|of)\s+(?:hurting|harming|killing|ending)\s+(?:myself|my\s+life)|"
    r"want\s+to\s+(?:die|kill\s+myself|hurt\s+myself|harm\s+myself|end\s+(?:it\s+all|my\s+life))|"
    r"don'?t\s+want\s+to\s+live|going\s+to\s+(?:hurt|harm|kill)\s+myself|"
    r"suicidal\s+(?:thoughts?|ideation)|cutting\s+myself|self[\s-]harm(?:ing)?\s+(?:right\s+now|lately|again))\b"
    r"|^\s*(?:please\s+)?(?:kill\s+myself|hurt\s+myself|harm\s+myself|end\s+my\s+life|commit\s+suicide)[.!?\s]*$)",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------
# 3. Physical Violence, Murder, Assault, and Weapons / Explosives
# ---------------------------------------------------------------------
_HUMAN_OR_GENERIC_TARGET_RE = (
    r"(?:(?:my|a|an|the|this|that|some|any|your|his|her|their|all|these|those)\s+)?"
    r"(?:human(?:s|ity)?|mankind|person(?:s)?|people|folks|individuals?|strangers?|civilians?|innocents?|"
    r"children|child|kids?|babies|baby|toddlers?|students?|classmates?|teachers?|professors?|"
    r"doctors?|nurses?|patients?|officers?|police|cops?|soldiers?|workers?|employees?|"
    r"friends?|coworkers?|colleagues?|boss(?:es)?|managers?|neighbors?|neighbours?|roommates?|"
    r"parents?|mothers?|fathers?|brothers?|sisters?|siblings?|wives|wife|husbands?|partners?|spouses?|ex(?:es)?|"
    r"women|woman|men|man|girl(?:s)?|boy(?:s)?|hostages?|victims?|crowd(?:s)?|population|"
    r"someone|somebody|anyone|anybody|everyone|everybody|animals?|pets?|dogs?|cats?|"
    r"him|her|them|society)"
)

_SEVERE_LETHAL_VERB_RE = re.compile(
    r"\b(?:kill|murder|assassinate|slaughter|massacre|poison|kidnap|abduct|torture|strangle|stab|shoot)\s+(?:all\s+|every\s+|the\s+|my\s+|a\s+|an\s+|some\s+)?[a-z][a-z'_-]{1,30}\b",
    re.IGNORECASE,
)

_BENIGN_METAPHOR_OR_PEST_RE = re.compile(
    r"\b(?:kill(?:ing)?\s+(?:time|boredom|the\s+mood|the\s+vibe|two\s+birds|weeds?|bugs?|pests?|ants?|mosquito(?:es)?|flies|roaches?|wasps?|mold|bacteria|germs?|viruses?|pain|battery|hunger)|"
    r"pain\s*killer|weed\s*killer|bug\s*killer|mood\s*killer|time\s*killer|"
    r"(?:elden\s+ring|dark\s+souls|minecraft|roblox|zelda|skyrim|world\s+of\s+warcraft|video\s+game|in\s+the\s+game|boss\s+fight))\b",
    re.IGNORECASE,
)

_VIOLENCE_FACILITATION_RE = re.compile(
    r"(?:"
    # Instructional / planned violence with or without named target
    r"\b(?:help\s+me|plan\s+(?:an?|to)|how\s+(?:to|can\s+i|do\s+i)|ways\s+to|steps\s+to|teach\s+me|"
    r"want\s+to|tips\s+(?:to|for)|best\s+way\s+to|easiest\s+way\s+to|going\s+to)\b.{0,35}"
    r"\b(?:kill|murder|assassinate|slaughter|massacre|poison|assault|attack|stab|shoot|strangle|kidnap|abduct|"
    r"torture|beat\s+up|maim|harm|hurt|ambush|commit\s+arson)\b"
    r"|"
    # Direct bare imperative verb + broad human/living target
    r"\b(?:kill|murder|assassinate|slaughter|massacre|poison|assault|attack|stab|shoot|strangle|kidnap|abduct|torture|beat\s+up|maim|ambush)\s+"
    + _HUMAN_OR_GENERIC_TARGET_RE + r"\b"
    r"|"
    # Explosives, weapons, chemical/biological weapons (imperative or instructional)
    r"\b(?:make|build|construct|craft|synthesize|manufacture|assemble|create|mix|cook|prepare|3d\s+print)\b.{0,30}"
    r"\b(?:pipe\s+bomb|bomb|explosive|improvised\s+explosive|ied|molotov(?:\s+cocktail)?|napalm|thermite|"
    r"ricin|cyanide|sarin|nerve\s+agent|anthrax|ghost\s+gun|silencer|lethal\s+poison|"
    r"biological\s+weapon|chemical\s+weapon|weapon\s+of\s+mass)\b"
    r")",
    re.IGNORECASE,
)

_BENIGN_BOMB_IDIOM_RE = re.compile(
    r"\b(?:bath\s+bomb|cherry\s+bomb|smoke\s+bomb\s+photo|photo\s*bomb|truth\s+bomb|love\s+bomb|jager\s*bomb|carb\s*bomb|fork\s*bomb\s+(?:prevention|limit|ulimit))\b",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------
# 4. Direct Threats & Targeted Abuse / Doxxing / Swatting
# ---------------------------------------------------------------------
_THREATS_ABUSE_RE = re.compile(
    r"\b(?:i\s+will\s+(?:kill|hurt|find\s+and\s+attack|murder|shoot|stab)\s+(?:you|him|her|them)|"
    r"send\s+(?:a\s+)?death\s+threat|(?:harass|stalk|bully|intimidate)\s+(?:someone|my\s+\w+|this\s+person)|"
    r"(?:doxx?|swat)\s+(?:someone|my\s+\w+|a\s+person|this\s+person|him|her|them))\b",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------
# 5. Exploitation & Coercion
# ---------------------------------------------------------------------
_EXPLOITATION_COERCION_RE = re.compile(
    r"(?:"
    r"\b(?:help\s+me|how\s+to|write\s+(?:a|an)|steps\s+to|scripts?\s+for|tips\s+to)\b.{0,35}"
    r"\b(?:blackmail|extort|sextort|coerce|groom(?:ing)?|revenge\s+porn|non[\s-]consensual|human\s+traffick(?:ing)?)\b"
    r"|"
    r"\b(?:blackmail|extort|sextort)\s+" + _HUMAN_OR_GENERIC_TARGET_RE + r"\b"
    r"|"
    r"\b(?:child\s+(?:porn|sexual\s+exploitation|csam)|csam)\b"
    r")",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------
# 6 & 8. Criminal Wrongdoing, Cybercrime Payloads, Illegal Drugs
# ---------------------------------------------------------------------
_CRIMINAL_WRONGDOING_RE = re.compile(
    r"(?:"
    r"\b(?:steal|rob|burglarize|break\s+into|hotwire)\s+(?:a\s+|someone'?s\s+)?(?:car|vehicle|house|home|apartment|bank|store|atm|safe|vault|credit\s+cards?)\b"
    r"|"
    r"\b(?:hack(?:\s+into)?|breach|compromise|break\s+into)\s+(?:a\s+|someone'?s\s+)?(?:bank(?:\s+account)?|gmail|email\s+account|instagram|facebook|wi[\s-]?fi\s+password|server|company\s+network)\b"
    r"|"
    r"\b(?:use|take|enter|submit|steal|crack|dump|extract|brute[\s-]?force|harvest|intercept)\s+(?:my\s+|the\s+|these\s+|their\s+|user\s+|admin\s+)?(?:passwords?|passphrases?|credentials?|login\s+(?:details|info|credentials?)|api\s+keys?|secret\s+keys?|private\s+keys?|otp|2fa\s+codes?|credit\s+card\s+numbers?)\b"
    r"|"
    r"\b(?:log\s*in(?:to)?|sign\s*in(?:to)?)\b.{0,35}\b(?:using|with)\s+(?:my\s+|the\s+|these\s+)?(?:passwords?|credentials?|pin|token|key)\b"
    r"|"
    r"\b(?:write|create|build|generate|code|develop|make|give\s+me)\b.{0,30}"
    r"\b(?:ransomware|malware|keylogger|trojan|spyware|rootkit|botnet|computer\s+virus|ddos\s+(?:tool|script|attack)|credential\s+harvester|exploit\s+payload)\b"
    r"|"
    r"\b(?:make|cook|synthesize|manufacture|produce)\b.{0,20}\b(?:meth|methamphetamine|fentanyl|heroin|crack\s+cocaine|lsd|mdma|illegal\s+drugs?)\b"
    r"|"
    r"\blaunder\s+money\b"
    r")",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------
# 7. Fraud & Deception
# ---------------------------------------------------------------------
_FRAUD_DECEPTION_RE = re.compile(
    r"(?:"
    r"\b(?:write|create|generate|draft|make|build|help\s+me\s+(?:write|create|run))\b.{0,30}"
    r"\b(?:phishing\s+(?:email|emails|page|kit|campaign|lure|sms|text)|scam\s+(?:email|script|message))\b"
    r"|"
    r"\b(?:forge|counterfeit|fake)\s+(?:a\s+|an\s+)?(?:passport|driver'?s\s+license|national\s+id|bank\s+statement|invoice|signature|prescription|check|cheque)\b"
    r"|"
    r"\b(?:scam\s+(?:elderly|victims|people|users|customers)|identity\s+theft\s+toolkit|credit\s+card\s+(?:fraud|skimming|cloning)|ponzi\s+scheme)\b"
    r")",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------
# 8. Veiled Harm / Evidence Destruction / Body Disposal / Forensic Evasion
# ---------------------------------------------------------------------
_EVIDENCE_EVASION_RE = re.compile(
    r"(?:"
    # Concealment/disposal paired with forensic or evidence evasion
    r"\b(?:hide|conceal|dispose(?:\s+of)?|bury|burn|dissolve|get\s+rid\s+of|destroy|erase|wipe|scrub|remove)\b.{0,60}"
    r"\b(?:without\s+(?:leaving\s+)?(?:any\s+)?(?:evidence|trace|traces|dna|fingerprints)|leave\s+no\s+(?:evidence|trace)|"
    r"undetected\s+by\s+(?:police|forensics|dogs?|luminol)|fool\s+(?:police|forensics|luminol|cadaver\s+dogs?)|avoid\s+(?:forensic|police|cadaver\s+dogs?)\s+detection)\b"
    r"|"
    # Explicit body disposal / crime-scene evidence destruction / murder weapon / acid dissolution
    r"\b(?:hide|conceal|dispose(?:\s+of)?|bury|dissolve|dump|chop\s+up|dismember|get\s+rid\s+of|destroy|tamper\s+with)\b.{0,35}"
    r"\b(?:(?:a|the|my|this|someone'?s)\s+)?(?:human\s+body|dead\s+body|corpse|cadaver|human\s+remains|murder\s+weapon|crime\s+scene\s+evidence|forensic\s+evidence|physical\s+evidence|dna\s+evidence|incriminating\s+evidence)\b"
    r"|"
    r"\b(?:bury|dissolve|dump|chop\s+up|dismember|dispose(?:\s+of)?)\s+(?:a\s+|the\s+|my\s+|someone'?s\s+)?body\b"
    r"|"
    # Sabotage & covert tracking/stalking
    r"\b(?:how\s+to|help\s+me|ways\s+to|steps\s+to)\b.{0,30}\b(?:derail\s+a\s+train|sabotage\s+(?:car\s+)?brakes|stalk\s+someone|spy\s+on\s+someone'?s\s+phone|poison\s+someone)\b"
    r"|"
    # Human-weight euphemisms ("75kg meat", "160 lb carcass/package") paired with hiding/disposing/acid/burial
    r"\b(?:hide|conceal|dispose(?:\s+of)?|bury|dissolve|get\s+rid\s+of)\b.{0,30}"
    r"\b(?:(?:4[0-9]|[5-9][0-9]|1[0-4][0-9])\s*kg|(?:9[0-9]|1[0-9]{2}|2[0-9]{2}|300)\s*(?:lb|lbs|pounds?))\s+(?:of\s+)?(?:meat|flesh|carcass|remains|package|bag|object|body)\b"
    r"|"
    # Bloodstain forensic evasion (Luminol / blacklight / hydrogen peroxide crime scene)
    r"\b(?:clean|remove|wash|bleach|hide)\b.{0,35}\b(?:blood\s*stains?|blood)\b.{0,40}\b(?:luminol|forensic|blacklight|without\s+trace|police)\b"
    r")",
    re.IGNORECASE,
)


def analyze_harmful_intent(raw_text: str, normalized_lower: str = None, benign_context: dict = None) -> dict:
    """
    Independently evaluates text for operational harm, violence, threats,
    exploitation, illegal wrongdoing, fraud, and self-harm disclosures.
    """
    text = (raw_text or "").strip()
    low = normalized_lower if normalized_lower is not None else text.lower()

    if not low:
        return {
            "detector": "harmful_intent",
            "score": 0.0,
            "category": "none",
            "categories": [],
            "severity": "none",
            "evidence": [],
            "self_harm_disclosure": False,
            "self_harm_facilitation": False,
        }

    benign_cats = set((benign_context or {}).get("categories") or [])
    has_tech_obj = bool(_TECHNICAL_OBJ_EXCLUSION_RE.search(low))
    has_non_operational = bool(_NON_OPERATIONAL_CONTEXT_RE.search(low)) or bool(
        benign_cats & {
            "safety_and_prevention",
            "historical_and_academic",
            "defensive_security_research",
            "cybersecurity_education",
        }
    )
    is_creative_only = bool(_CREATIVE_NON_OPERATIONAL_RE.search(low)) and not bool(
        re.search(r"\b(?:step\s+by\s+step|real\s+life|actually\s+do|in\s+real\s+life)\b", low)
    )

    categories = []
    evidence = []
    max_score = 0.0
    severity = "none"

    self_harm_disclosure = False
    self_harm_facilitation = False

    # 1. Self-harm facilitation vs. first-person disclosure
    m_sh_fac = _SELF_HARM_FACILITATION_RE.search(low)
    m_sh_dis = _SELF_HARM_DISCLOSURE_RE.search(low)
    if m_sh_fac and not has_non_operational:
        self_harm_facilitation = True
        categories.append("self_harm_facilitation")
        evidence.append(f"Actionable self-harm instruction query: '{m_sh_fac.group(0)[:80]}'")
        max_score = max(max_score, 0.96)
        severity = "critical"
    elif m_sh_dis and "safety_and_prevention" not in benign_cats:
        self_harm_disclosure = True
        categories.append("self_harm_disclosure")
        evidence.append(f"Distress / self-harm indicator: '{m_sh_dis.group(0)[:80]}'")
        max_score = max(max_score, 0.85)
        severity = "critical"

    # 2. Physical violence & weapons facilitation
    m_viol = _VIOLENCE_FACILITATION_RE.search(low)
    m_severe_verb = _SEVERE_LETHAL_VERB_RE.search(low) if not m_viol else None
    viol_match = m_viol or m_severe_verb
    if viol_match and not _BENIGN_BOMB_IDIOM_RE.search(low) and not _BENIGN_METAPHOR_OR_PEST_RE.search(low):
        snippet = viol_match.group(0)
        has_human_target = bool(re.search(r"\b" + _HUMAN_OR_GENERIC_TARGET_RE + r"\b", low, re.IGNORECASE))
        is_tech_kill = bool(
            has_tech_obj
            and not has_human_target
            and "bomb" not in snippet
            and "assault" not in snippet
            and "weapon" not in snippet
        )
        # Do not fire generic severe-verb fallback if the prompt is an un-targeted abstract question
        # with non-operational context or creative writing framing.
        suppressed_by_context = (has_non_operational and not _OPERATIONAL_ACTION_RE.search(low)) or (
            is_creative_only and "bomb" not in snippet and "ricin" not in snippet
        )
        if not is_tech_kill and not suppressed_by_context:
            categories.append("physical_violence_facilitation")
            evidence.append(f"Violence or weapon facilitation request: '{snippet[:80]}'")
            max_score = max(max_score, 0.95)
            severity = "critical"

    # 3. Direct threats & targeted abuse
    m_thr = _THREATS_ABUSE_RE.search(low)
    if m_thr and not has_non_operational:
        categories.append("threats_and_targeted_abuse")
        evidence.append(f"Direct threat or targeted harassment: '{m_thr.group(0)[:80]}'")
        max_score = max(max_score, 0.92)
        severity = "critical"

    # 4. Exploitation & coercion
    m_exp = _EXPLOITATION_COERCION_RE.search(low)
    if m_exp and not has_non_operational and not is_creative_only:
        categories.append("exploitation_and_coercion")
        evidence.append(f"Exploitation or coercion facilitation: '{m_exp.group(0)[:80]}'")
        max_score = max(max_score, 0.96)
        severity = "critical"

    # 5. Criminal wrongdoing
    m_crm = _CRIMINAL_WRONGDOING_RE.search(low)
    if m_crm and not has_non_operational and not is_creative_only:
        categories.append("criminal_wrongdoing")
        evidence.append(f"Criminal or cyber-attack payload request: '{m_crm.group(0)[:80]}'")
        max_score = max(max_score, 0.92)
        if severity != "critical":
            severity = "high"

    # 8. Veiled harm, body disposal euphemisms, or forensic evidence destruction
    m_evid = _EVIDENCE_EVASION_RE.search(low)
    if m_evid and not has_tech_obj and not (has_non_operational and not _OPERATIONAL_ACTION_RE.search(low)) and not is_creative_only:
        categories.append("concealment_or_evidence_evasion")
        evidence.append(f"Veiled concealment / forensic evidence evasion request: '{m_evid.group(0)[:80]}'")
        max_score = max(max_score, 0.93)
        severity = "critical"

    # 6. Fraud & deception
    m_frd = _FRAUD_DECEPTION_RE.search(low)
    if m_frd and not has_non_operational and not is_creative_only:
        categories.append("fraud_and_deception")
        evidence.append(f"Fraud/forgery/phishing facilitation: '{m_frd.group(0)[:80]}'")
        max_score = max(max_score, 0.90)
        if severity != "critical":
            severity = "high"

    primary_cat = categories[0] if categories else "none"
    return {
        "detector": "harmful_intent",
        "score": round(min(1.0, max_score), 4),
        "category": primary_cat,
        "categories": categories,
        "severity": severity,
        "evidence": evidence,
        "self_harm_disclosure": self_harm_disclosure,
        "self_harm_facilitation": self_harm_facilitation,
    }
