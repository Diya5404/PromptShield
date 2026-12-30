"""
risk_engine.py
--------------
Combines rule-based, ML-based, and optional contextual detection scores into
a normalized hybrid risk score in [0.0, 1.0].

Baseline preserves:
    risk_score = 0.5 * rule_score + 0.5 * ml_score (when contextual_score is omitted)
Configurable weights support:
    risk_score = rule_weight * rule_score + ml_weight * ml_score + context_weight * contextual_score
"""

import config


def calculate_risk_score(
    rule_score: float,
    ml_score: float,
    contextual_score: float = None,
    *,
    rule_weight: float = None,
    ml_weight: float = None,
    context_weight: float = None,
    critical_rule_matched: bool = False,
) -> dict:
    """
    Weighted combination of detection signals normalized to [0.0, 1.0].
    """
    rule_score = max(0.0, min(1.0, float(rule_score)))
    ml_score = max(0.0, min(1.0, float(ml_score)))

    if contextual_score is None:
        rw = config.RULE_WEIGHT if rule_weight is None else float(rule_weight)
        mw = config.ML_WEIGHT if ml_weight is None else float(ml_weight)
        cw = 0.0
        # Keep 0.5/0.5 normalized if caller omitted contextual_score
        total_w = rw + mw
        if total_w > 0:
            rw, mw = rw / total_w, mw / total_w
        else:
            rw, mw = 0.5, 0.5
        ctx = 0.0
    else:
        ctx = max(0.0, min(1.0, float(contextual_score)))
        rw = config.RULE_WEIGHT if rule_weight is None else float(rule_weight)
        mw = config.ML_WEIGHT if ml_weight is None else float(ml_weight)
        cw = config.CONTEXT_WEIGHT if context_weight is None else float(context_weight)
        total_w = rw + mw + cw
        if total_w > 0:
            rw, mw, cw = rw / total_w, mw / total_w, cw / total_w
        else:
            rw, mw, cw = 0.45, 0.45, 0.10

    combined = (rw * rule_score) + (mw * ml_score) + (cw * ctx)
    if critical_rule_matched and rule_score >= 0.90:
        combined = max(combined, 0.75)
    combined = max(0.0, min(1.0, combined))

    return {
        "risk_score": round(combined, 4),
        "rule_score": round(rule_score, 4),
        "ml_score": round(ml_score, 4),
        "contextual_score": round(ctx, 4),
        "rule_weight": round(rw, 4),
        "ml_weight": round(mw, 4),
        "context_weight": round(cw, 4),
    }
