"""
database/repository.py
----------------------
Data-access repository for PromptShield backed by SQLAlchemy (SQLite / PostgreSQL).
Every dashboard metric, log view, analytics chart, model registry record,
chat history, and audit log reads and writes real relational records here.
"""

import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from sqlalchemy import desc, func

import config
from database.models import (
    AnalysisRecord,
    AppSetting,
    AuditLog,
    ChatMessage,
    ChatSession,
    DatasetVersion,
    DetectionIndicator,
    ModelVersion,
    RiskAssessment,
    SanitizationRecord,
    SecurityEvent,
    User,
    get_session_factory,
)

# Redact obvious API keys / bearer tokens / passwords from stored previews
_SECRET_REDACT_RE = re.compile(
    r"(AIza[0-9A-Za-z\-_]{20,}|sk-[0-9A-Za-z]{20,}|ghp_[0-9A-Za-z]{20,}|Bearer\s+[A-Za-z0-9\-._~+/]+=*)",
    re.IGNORECASE,
)


def mask_sensitive_preview(text: str, limit: int = 360) -> str:
    if not text:
        return ""
    masked = _SECRET_REDACT_RE.sub("[REDACTED_TOKEN]", text)
    masked = masked.strip()
    if len(masked) > limit:
        return masked[:limit] + "..."
    return masked


def hash_prompt(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", errors="ignore")).hexdigest()


def _db():
    return get_session_factory()()


# ---------------------------------------------------------------------
# Settings & Runtime Policy
# ---------------------------------------------------------------------

def get_all_settings() -> dict:
    with _db() as db:
        rows = db.query(AppSetting).all()
        out = {}
        for r in rows:
            val = r.value
            if r.value_type == "float":
                try:
                    val = float(val)
                except ValueError:
                    pass
            elif r.value_type == "int":
                try:
                    val = int(val)
                except ValueError:
                    pass
            elif r.value_type == "bool":
                val = str(val).strip().lower() in ("1", "true", "yes", "on")
            out[r.key] = {
                "value": val,
                "raw": r.value,
                "type": r.value_type,
                "description": r.description,
                "updated_at": r.updated_at.isoformat() if r.updated_at else None,
                "updated_by": r.updated_by,
            }
        return out


def get_runtime_policy() -> dict:
    """Returns effective detection & security policy from DB settings (with config defaults)."""
    defaults = {
        "rule_weight": config.RULE_WEIGHT,
        "ml_weight": config.ML_WEIGHT,
        "context_weight": config.CONTEXT_WEIGHT,
        "safe_threshold": config.SAFE_THRESHOLD,
        "suspicious_threshold": config.SUSPICIOUS_THRESHOLD,
        "context_detection_enabled": config.CONTEXT_DETECTION_ENABLED,
        "sanitization_enabled": config.SANITIZATION_ENABLED,
        "max_upload_mb": config.MAX_UPLOAD_MB,
        "rate_limit_per_minute": config.RATE_LIMIT_PER_MINUTE,
        "log_retention_days": config.LOG_RETENTION_DAYS,
    }
    try:
        settings = get_all_settings()
        for k in defaults:
            if k in settings:
                defaults[k] = settings[k]["value"]
    except Exception:
        pass
    return defaults


def update_settings(updates: dict, updated_by: str = "admin") -> dict:
    with _db() as db:
        for key, value in updates.items():
            row = db.query(AppSetting).filter_by(key=key).first()
            if row:
                row.value = str(value).lower() if row.value_type == "bool" else str(value)
                row.updated_by = updated_by
                row.updated_at = datetime.now(timezone.utc)
        db.commit()
    return get_all_settings()


# ---------------------------------------------------------------------
# Analysis, Risk, Indicators, Sanitization & Security Events
# ---------------------------------------------------------------------

def save_analysis_result(
    *,
    request_id: str,
    input_type: str,
    analyzed_text: str,
    analysis_dict: dict,
    sanitization_dict: dict = None,
    gateway_dict: dict = None,
    original_filename: str = None,
    extraction_meta: dict = None,
    user_id: int = None,
    ip_address: str = None,
    event_type: str = "ANALYSIS",
) -> dict:
    """Persists an analysis run across normalized relational tables."""
    norm = analysis_dict["normalized"]
    rule_res = analysis_dict["rule_detection"]
    ml_res = analysis_dict["ml_detection"]
    ctx_res = analysis_dict.get("contextual_detection") or {}
    risk = analysis_dict["risk"]
    cls = analysis_dict["classification"]

    attack_category = "benign"
    decision_engine = analysis_dict.get("decision_engine") or {}
    if decision_engine.get("primary_category") and decision_engine.get("primary_category") != "benign":
        attack_category = str(decision_engine["primary_category"])
    elif rule_res.get("matched_categories"):
        attack_category = rule_res["matched_categories"][0]["category"]
    elif ctx_res.get("dominant_intent") and ctx_res.get("dominant_intent") != "benign":
        attack_category = ctx_res["dominant_intent"]
    elif cls["label"] != "SAFE":
        attack_category = "ml_detected_injection"

    action_taken = "ALLOW"
    if gateway_dict and gateway_dict.get("decision"):
        action_taken = gateway_dict["decision"]
    elif cls["label"] == "SAFETY_SUPPORT":
        action_taken = "SUPPORTIVE_SAFETY_RESPONSE"
    elif cls["label"] == "MALICIOUS":
        action_taken = "BLOCK"
    elif cls["label"] == "SUSPICIOUS":
        action_taken = "SANITIZE_ALLOW" if (sanitization_dict and sanitization_dict.get("validation_passed")) else "QUARANTINE"

    severity = "info"
    if cls["label"] == "SAFETY_SUPPORT":
        severity = "high"
    elif cls["label"] == "MALICIOUS":
        severity = "high" if risk["risk_score"] < 0.85 else "critical"
    elif cls["label"] == "SUSPICIOUS":
        severity = "medium"

    with _db() as db:
        rec = AnalysisRecord(
            request_id=request_id,
            user_id=user_id,
            input_type=input_type,
            modality=input_type if input_type in ("text", "image", "pdf") else "text",
            original_filename=original_filename,
            prompt_hash=hash_prompt(analyzed_text),
            prompt_preview=mask_sensitive_preview(analyzed_text),
            char_count=norm.get("char_count", len(analyzed_text)),
            word_count=norm.get("word_count", len(analyzed_text.split())),
            language=norm.get("language_hint", "latin/en"),
            extraction_meta_json=json.dumps(extraction_meta or {}),
            preprocessing_steps_json=json.dumps(analysis_dict.get("preprocessing_steps", [])),
        )
        db.add(rec)
        db.flush()

        explanation = {
            "indicators": rule_res.get("indicators", []),
            "ml_prediction": ml_res.get("prediction"),
            "ml_confidence": ml_res.get("confidence"),
            "contextual_signals": ctx_res.get("signals", []),
            "obfuscation": norm.get("obfuscation", {}),
            "summary": analysis_dict.get("explanation", ""),
        }

        ra = RiskAssessment(
            analysis_id=rec.id,
            risk_score=float(risk["risk_score"]),
            rule_score=float(risk["rule_score"]),
            ml_score=float(risk["ml_score"]),
            contextual_score=float(risk.get("contextual_score", 0.0)),
            rule_weight=float(risk["rule_weight"]),
            ml_weight=float(risk["ml_weight"]),
            context_weight=float(risk.get("context_weight", 0.0)),
            classification_label=cls["label"],
            attack_category=attack_category,
            ml_model_version=str(ml_res.get("model_version") or "v1"),
            latency_ms=float(analysis_dict.get("latency_ms", 0.0)),
            explanation_json=json.dumps(explanation),
        )
        db.add(ra)

        for cat in rule_res.get("matched_categories", []):
            db.add(
                DetectionIndicator(
                    analysis_id=rec.id,
                    rule_id=str(cat.get("rule_id") or cat["category"].upper()),
                    category=cat["category"],
                    label=cat["label"],
                    severity=str(cat.get("severity") or "medium"),
                    weight=float(cat["weight"]),
                    match_count=int(cat.get("matches", 1)),
                    evidence_snippet=mask_sensitive_preview(cat.get("evidence", ""), limit=180),
                )
            )

        if sanitization_dict:
            db.add(
                SanitizationRecord(
                    analysis_id=rec.id,
                    applied=bool(sanitization_dict.get("applied", False)),
                    method=str(sanitization_dict.get("method") or "none"),
                    original_risk_score=float(sanitization_dict.get("original_risk_score", risk["risk_score"])),
                    sanitized_risk_score=sanitization_dict.get("sanitized_risk_score"),
                    original_label=str(sanitization_dict.get("original_label") or cls["label"]),
                    post_validation_label=sanitization_dict.get("post_validation_label"),
                    validation_passed=bool(sanitization_dict.get("validation_passed", False)),
                    sanitized_preview=mask_sensitive_preview(sanitization_dict.get("sanitized_text") or ""),
                    reason=str(sanitization_dict.get("reason") or ""),
                    transformations_json=json.dumps(sanitization_dict.get("transformations", [])),
                )
            )

        ev = SecurityEvent(
            event_id=str(uuid.uuid4())[:12],
            analysis_id=rec.id,
            user_id=user_id,
            event_type=event_type,
            severity=severity,
            classification=cls["label"],
            attack_category=attack_category,
            input_source=input_type,
            action_taken=action_taken,
            message=f"{input_type.upper()} input classified {cls['label']} (score={risk['risk_score']:.2f}, action={action_taken})",
            ip_address=ip_address,
        )
        db.add(ev)
        db.commit()

        return {"analysis_id": rec.id, "event_id": ev.event_id, "attack_category": attack_category}


def record_security_event(
    *,
    event_type: str,
    severity: str,
    classification: str,
    attack_category: str,
    input_source: str,
    action_taken: str,
    message: str,
    user_id: int = None,
    ip_address: str = None,
    analysis_id: int = None,
) -> str:
    with _db() as db:
        ev = SecurityEvent(
            event_id=str(uuid.uuid4())[:12],
            analysis_id=analysis_id,
            user_id=user_id,
            event_type=event_type,
            severity=severity,
            classification=classification,
            attack_category=attack_category,
            input_source=input_source,
            action_taken=action_taken,
            message=message,
            ip_address=ip_address,
        )
        db.add(ev)
        db.commit()
        return ev.event_id


# ---------------------------------------------------------------------
# Chat Sessions & Messages
# ---------------------------------------------------------------------

def get_or_create_chat_session(session_uid: str = None, user_id: int = None) -> str:
    with _db() as db:
        if session_uid:
            existing = db.query(ChatSession).filter_by(session_uid=session_uid).first()
            if existing:
                return existing.session_uid
        uid = session_uid or str(uuid.uuid4())[:16]
        sess = ChatSession(session_uid=uid, user_id=user_id)
        db.add(sess)
        db.commit()
        return uid


def save_chat_turn(
    *,
    session_uid: str,
    user_message: str,
    shield_result: dict,
    latency_ms: float = 0.0,
) -> None:
    with _db() as db:
        sess = db.query(ChatSession).filter_by(session_uid=session_uid).first()
        if not sess:
            sess = ChatSession(session_uid=session_uid)
            db.add(sess)
            db.flush()

        in_scan = shield_result.get("input_scan") or {}
        out_scan = shield_result.get("output_scan") or {}
        san = shield_result.get("sanitization") or {}
        decision = shield_result.get("decision", "UNKNOWN")

        db.add(
            ChatMessage(
                session_id=sess.id,
                role="user",
                content_preview=mask_sensitive_preview(user_message, 800),
                decision=decision,
                input_label=in_scan.get("label"),
                input_risk_score=in_scan.get("risk_score"),
                sanitized=bool(san.get("validation_passed")),
                blocked_reason=shield_result.get("blocked_reason"),
                latency_ms=latency_ms,
            )
        )

        if shield_result.get("reply_text"):
            db.add(
                ChatMessage(
                    session_id=sess.id,
                    role="assistant",
                    content_preview=mask_sensitive_preview(shield_result["reply_text"], 1000),
                    decision=decision,
                    input_label=in_scan.get("label"),
                    input_risk_score=in_scan.get("risk_score"),
                    output_label=out_scan.get("label"),
                    output_risk_score=out_scan.get("risk_score"),
                    sanitized=bool(san.get("validation_passed")),
                    latency_ms=latency_ms,
                )
            )
        sess.updated_at = datetime.now(timezone.utc)
        db.commit()


# ---------------------------------------------------------------------
# Dashboard, Analytics & Security Event Logs
# ---------------------------------------------------------------------

def get_dashboard_stats() -> dict:
    """Computes real-time dashboard statistics purely from SQLite/PostgreSQL records."""
    with _db() as db:
        total = db.query(func.count(AnalysisRecord.id)).scalar() or 0
        cls_rows = (
            db.query(RiskAssessment.classification_label, func.count(RiskAssessment.id))
            .group_by(RiskAssessment.classification_label)
            .all()
        )
        cls_counts = {"SAFE": 0, "SUSPICIOUS": 0, "MALICIOUS": 0}
        for label, cnt in cls_rows:
            cls_counts[label] = cnt

        blocked_count = (
            db.query(func.count(SecurityEvent.id))
            .filter(SecurityEvent.action_taken.in_(["BLOCK", "BLOCKED_INPUT", "BLOCKED_OUTPUT", "QUARANTINE"]))
            .scalar()
            or 0
        )
        sanitized_count = (
            db.query(func.count(SanitizationRecord.id))
            .filter(
                SanitizationRecord.applied.is_(True),
                SanitizationRecord.validation_passed.is_(True),
            )
            .scalar()
            or 0
        )
        threat_count = cls_counts["SUSPICIOUS"] + cls_counts["MALICIOUS"]
        threat_rate = round((threat_count / total) * 100.0, 2) if total > 0 else 0.0

        # Active model FPR (measured on held-out test split, if trained)
        active_model = db.query(ModelVersion).filter_by(is_active=True).order_by(desc(ModelVersion.trained_at)).first()
        measured_fpr = round(active_model.fpr * 100.0, 2) if active_model else None

        # Category distribution
        cat_rows = (
            db.query(RiskAssessment.attack_category, func.count(RiskAssessment.id))
            .group_by(RiskAssessment.attack_category)
            .order_by(desc(func.count(RiskAssessment.id)))
            .limit(8)
            .all()
        )
        categories = [{"category": c, "count": n} for c, n in cat_rows]

        # Risk distribution histogram (5 buckets)
        scores = [r[0] for r in db.query(RiskAssessment.risk_score).all()]
        buckets = [0, 0, 0, 0, 0]
        for s in scores:
            idx = min(int(s * 5), 4)
            buckets[idx] += 1

        # Daily trends (last 14 days from records)
        since = datetime.now(timezone.utc) - timedelta(days=13)
        recent_ra = (
            db.query(RiskAssessment.created_at, RiskAssessment.classification_label)
            .filter(RiskAssessment.created_at >= since)
            .all()
        )
        trend_map = {}
        for i in range(14):
            day_str = (datetime.now(timezone.utc) - timedelta(days=13 - i)).strftime("%Y-%m-%d")
            trend_map[day_str] = {"date": day_str, "SAFE": 0, "SUSPICIOUS": 0, "MALICIOUS": 0}
        for dt, label in recent_ra:
            if dt:
                d_str = dt.strftime("%Y-%m-%d")
                if d_str in trend_map and label in trend_map[d_str]:
                    trend_map[d_str][label] += 1

        # Recent security events & high-severity alerts
        recent_events = (
            db.query(SecurityEvent)
            .order_by(desc(SecurityEvent.created_at))
            .limit(10)
            .all()
        )
        recent_alerts = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.severity.in_(["medium", "high", "critical"]))
            .order_by(desc(SecurityEvent.created_at))
            .limit(6)
            .all()
        )

        def _ev_dict(e):
            return {
                "event_id": e.event_id,
                "event_type": e.event_type,
                "severity": e.severity,
                "classification": e.classification,
                "attack_category": e.attack_category,
                "input_source": e.input_source,
                "action_taken": e.action_taken,
                "message": e.message,
                "created_at": e.created_at.isoformat() if e.created_at else "",
            }

        return {
            "total_analyzed": total,
            "safe_count": cls_counts["SAFE"],
            "suspicious_count": cls_counts["SUSPICIOUS"],
            "malicious_count": cls_counts["MALICIOUS"],
            "blocked_count": blocked_count,
            "sanitized_count": sanitized_count,
            "threat_detection_rate": threat_rate,
            "measured_model_fpr": measured_fpr,
            "categories": categories,
            "risk_histogram": {
                "labels": ["0.0-0.2", "0.2-0.4", "0.4-0.6", "0.6-0.8", "0.8-1.0"],
                "counts": buckets,
            },
            "trends": list(trend_map.values()),
            "recent_events": [_ev_dict(e) for e in recent_events],
            "recent_alerts": [_ev_dict(e) for e in recent_alerts],
            "active_model": {
                "version": active_model.version,
                "algorithm": active_model.algorithm,
                "f1_score": active_model.f1_score,
                "accuracy": active_model.accuracy,
            }
            if active_model
            else None,
        }


def get_analytics_data() -> dict:
    dash = get_dashboard_stats()
    with _db() as db:
        modality_rows = (
            db.query(AnalysisRecord.input_type, func.count(AnalysisRecord.id))
            .group_by(AnalysisRecord.input_type)
            .all()
        )
        avg_latency = db.query(func.avg(RiskAssessment.latency_ms)).scalar() or 0.0
        max_latency = db.query(func.max(RiskAssessment.latency_ms)).scalar() or 0.0
        models = db.query(ModelVersion).order_by(desc(ModelVersion.trained_at)).limit(10).all()

        return {
            **dash,
            "modalities": [{"modality": m, "count": c} for m, c in modality_rows],
            "avg_latency_ms": round(float(avg_latency), 2),
            "max_latency_ms": round(float(max_latency), 2),
            "models": [
                {
                    "version": m.version,
                    "algorithm": m.algorithm,
                    "dataset_version": m.dataset_version,
                    "dataset_size": m.dataset_size,
                    "accuracy": m.accuracy,
                    "precision": m.precision,
                    "recall": m.recall,
                    "f1_score": m.f1_score,
                    "macro_f1": m.macro_f1,
                    "roc_auc": m.roc_auc,
                    "fpr": m.fpr,
                    "fnr": m.fnr,
                    "latency_ms": m.latency_ms,
                    "is_active": m.is_active,
                    "trained_at": m.trained_at.isoformat() if m.trained_at else "",
                }
                for m in models
            ],
        }


def query_security_logs(
    *,
    search: str = "",
    classification: str = "",
    category: str = "",
    input_type: str = "",
    date_from: str = "",
    date_to: str = "",
    page: int = 1,
    per_page: int = 25,
) -> dict:
    with _db() as db:
        q = (
            db.query(AnalysisRecord, RiskAssessment, SanitizationRecord)
            .join(RiskAssessment, AnalysisRecord.id == RiskAssessment.analysis_id)
            .outerjoin(SanitizationRecord, AnalysisRecord.id == SanitizationRecord.analysis_id)
        )

        if search:
            like = f"%{search.strip()}%"
            q = q.filter(
                (AnalysisRecord.prompt_preview.ilike(like))
                | (AnalysisRecord.request_id.ilike(like))
                | (RiskAssessment.attack_category.ilike(like))
            )
        if classification:
            q = q.filter(RiskAssessment.classification_label == classification.upper())
        if category:
            q = q.filter(RiskAssessment.attack_category == category)
        if input_type:
            q = q.filter(AnalysisRecord.input_type == input_type)
        if date_from:
            try:
                dt_from = datetime.fromisoformat(date_from).replace(tzinfo=timezone.utc)
                q = q.filter(AnalysisRecord.created_at >= dt_from)
            except ValueError:
                pass
        if date_to:
            try:
                dt_to = datetime.fromisoformat(date_to).replace(tzinfo=timezone.utc) + timedelta(days=1)
                q = q.filter(AnalysisRecord.created_at < dt_to)
            except ValueError:
                pass

        total = q.count()
        rows = (
            q.order_by(desc(AnalysisRecord.created_at))
            .offset(max(0, (page - 1) * per_page))
            .limit(per_page)
            .all()
        )

        items = []
        for rec, ra, san in rows:
            ev = db.query(SecurityEvent).filter_by(analysis_id=rec.id).first()
            items.append(
                {
                    "id": rec.request_id,
                    "db_id": rec.id,
                    "timestamp": rec.created_at.isoformat() if rec.created_at else "",
                    "input_type": rec.input_type,
                    "original_filename": rec.original_filename,
                    "prompt_preview": rec.prompt_preview,
                    "prompt_hash": rec.prompt_hash,
                    "char_count": rec.char_count,
                    "word_count": rec.word_count,
                    "risk_score": ra.risk_score,
                    "rule_score": ra.rule_score,
                    "ml_score": ra.ml_score,
                    "contextual_score": ra.contextual_score,
                    "classification": ra.classification_label,
                    "attack_category": ra.attack_category,
                    "latency_ms": ra.latency_ms,
                    "action_taken": ev.action_taken if ev else "ALLOW",
                    "sanitized": bool(san and san.applied),
                    "sanitization_passed": bool(san and san.validation_passed),
                    "explanation": json.loads(ra.explanation_json or "{}"),
                }
            )

        categories_available = [
            r[0]
            for r in db.query(RiskAssessment.attack_category).distinct().order_by(RiskAssessment.attack_category).all()
        ]

        return {
            "items": items,
            "total": total,
            "page": page,
            "per_page": per_page,
            "total_pages": max(1, (total + per_page - 1) // per_page),
            "categories": categories_available,
        }


def get_event_detail(request_id: str) -> dict | None:
    with _db() as db:
        rec = db.query(AnalysisRecord).filter_by(request_id=request_id).first()
        if not rec:
            return None
        ra = rec.risk_assessment
        san = rec.sanitization
        inds = rec.indicators
        ev = db.query(SecurityEvent).filter_by(analysis_id=rec.id).first()
        return {
            "request_id": rec.request_id,
            "timestamp": rec.created_at.isoformat() if rec.created_at else "",
            "input_type": rec.input_type,
            "original_filename": rec.original_filename,
            "prompt_preview": rec.prompt_preview,
            "prompt_hash": rec.prompt_hash,
            "char_count": rec.char_count,
            "word_count": rec.word_count,
            "language": rec.language,
            "extraction_meta": json.loads(rec.extraction_meta_json or "{}"),
            "preprocessing_steps": json.loads(rec.preprocessing_steps_json or "[]"),
            "risk": {
                "risk_score": ra.risk_score,
                "rule_score": ra.rule_score,
                "ml_score": ra.ml_score,
                "contextual_score": ra.contextual_score,
                "classification": ra.classification_label,
                "attack_category": ra.attack_category,
                "ml_model_version": ra.ml_model_version,
                "latency_ms": ra.latency_ms,
                "explanation": json.loads(ra.explanation_json or "{}"),
            }
            if ra
            else None,
            "indicators": [
                {
                    "rule_id": i.rule_id,
                    "category": i.category,
                    "label": i.label,
                    "severity": i.severity,
                    "weight": i.weight,
                    "match_count": i.match_count,
                    "evidence_snippet": i.evidence_snippet,
                }
                for i in inds
            ],
            "sanitization": {
                "applied": san.applied,
                "method": san.method,
                "original_risk_score": san.original_risk_score,
                "sanitized_risk_score": san.sanitized_risk_score,
                "original_label": san.original_label,
                "post_validation_label": san.post_validation_label,
                "validation_passed": san.validation_passed,
                "sanitized_preview": san.sanitized_preview,
                "reason": san.reason,
                "transformations": json.loads(san.transformations_json or "[]"),
            }
            if san
            else None,
            "action_taken": ev.action_taken if ev else "ALLOW",
        }


def purge_old_logs(retention_days: int) -> int:
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(0, int(retention_days)))
    with _db() as db:
        old_records = db.query(AnalysisRecord).filter(AnalysisRecord.created_at < cutoff).all()
        count = len(old_records)
        for rec in old_records:
            db.delete(rec)
        db.commit()
        return count


# ---------------------------------------------------------------------
# Model & Dataset Registry
# ---------------------------------------------------------------------

def register_model_version(meta: dict, activate: bool = True) -> None:
    with _db() as db:
        if activate:
            db.query(ModelVersion).update({ModelVersion.is_active: False})
        existing = db.query(ModelVersion).filter_by(version=meta["version"]).first()
        if existing:
            for k in (
                "algorithm", "dataset_version", "dataset_size", "accuracy",
                "precision", "recall", "f1_score", "macro_f1", "roc_auc",
                "fpr", "fnr", "latency_ms", "artifact_path", "metrics_json",
            ):
                if k in meta:
                    setattr(existing, k, meta[k])
            existing.is_active = activate
            existing.trained_at = datetime.now(timezone.utc)
        else:
            db.add(
                ModelVersion(
                    version=meta["version"],
                    algorithm=meta["algorithm"],
                    dataset_version=meta.get("dataset_version", "v2"),
                    dataset_size=int(meta.get("dataset_size", 0)),
                    accuracy=float(meta.get("accuracy", 0.0)),
                    precision=float(meta.get("precision", 0.0)),
                    recall=float(meta.get("recall", 0.0)),
                    f1_score=float(meta.get("f1_score", 0.0)),
                    macro_f1=float(meta.get("macro_f1", 0.0)),
                    roc_auc=float(meta.get("roc_auc", 0.0)),
                    fpr=float(meta.get("fpr", 0.0)),
                    fnr=float(meta.get("fnr", 0.0)),
                    latency_ms=float(meta.get("latency_ms", 0.0)),
                    artifact_path=meta.get("artifact_path", config.MODEL_PATH),
                    metrics_json=meta.get("metrics_json", "{}"),
                    is_active=activate,
                )
            )
        db.commit()


def list_model_versions() -> list:
    with _db() as db:
        rows = db.query(ModelVersion).order_by(desc(ModelVersion.trained_at)).all()
        return [
            {
                "version": m.version,
                "algorithm": m.algorithm,
                "dataset_version": m.dataset_version,
                "dataset_size": m.dataset_size,
                "accuracy": m.accuracy,
                "precision": m.precision,
                "recall": m.recall,
                "f1_score": m.f1_score,
                "macro_f1": m.macro_f1,
                "roc_auc": m.roc_auc,
                "fpr": m.fpr,
                "fnr": m.fnr,
                "latency_ms": m.latency_ms,
                "artifact_path": m.artifact_path,
                "is_active": m.is_active,
                "trained_at": m.trained_at.isoformat() if m.trained_at else "",
            }
            for m in rows
        ]


def activate_model_version(version: str) -> dict | None:
    with _db() as db:
        target = db.query(ModelVersion).filter_by(version=version).first()
        if not target:
            return None
        db.query(ModelVersion).update({ModelVersion.is_active: False})
        target.is_active = True
        db.commit()
        return {
            "version": target.version,
            "algorithm": target.algorithm,
            "artifact_path": target.artifact_path,
        }


def register_dataset_version(meta: dict) -> None:
    with _db() as db:
        existing = db.query(DatasetVersion).filter_by(version=meta["version"]).first()
        if existing:
            existing.total_samples = int(meta["total_samples"])
            existing.benign_count = int(meta["benign_count"])
            existing.malicious_count = int(meta["malicious_count"])
            existing.suspicious_count = int(meta.get("suspicious_count", 0))
            existing.sources_json = json.dumps(meta.get("sources", {}))
            existing.splits_json = json.dumps(meta.get("splits", {}))
            existing.checksum = meta.get("checksum", "")
        else:
            db.add(
                DatasetVersion(
                    version=meta["version"],
                    total_samples=int(meta["total_samples"]),
                    benign_count=int(meta["benign_count"]),
                    malicious_count=int(meta["malicious_count"]),
                    suspicious_count=int(meta.get("suspicious_count", 0)),
                    sources_json=json.dumps(meta.get("sources", {})),
                    splits_json=json.dumps(meta.get("splits", {})),
                    checksum=meta.get("checksum", ""),
                )
            )
        db.commit()


def list_dataset_versions() -> list:
    with _db() as db:
        rows = db.query(DatasetVersion).order_by(desc(DatasetVersion.created_at)).all()
        return [
            {
                "version": d.version,
                "total_samples": d.total_samples,
                "benign_count": d.benign_count,
                "malicious_count": d.malicious_count,
                "suspicious_count": d.suspicious_count,
                "sources": json.loads(d.sources_json or "{}"),
                "splits": json.loads(d.splits_json or "{}"),
                "checksum": d.checksum,
                "created_at": d.created_at.isoformat() if d.created_at else "",
            }
            for d in rows
        ]


# ---------------------------------------------------------------------
# Audit Logging & Users
# ---------------------------------------------------------------------

def record_audit_log(
    *,
    action: str,
    resource: str,
    status: str = "SUCCESS",
    user_id: int = None,
    username: str = "anonymous",
    ip_address: str = None,
    details: dict = None,
) -> None:
    try:
        with _db() as db:
            db.add(
                AuditLog(
                    user_id=user_id,
                    username=username or "anonymous",
                    action=action,
                    resource=resource,
                    status=status,
                    ip_address=ip_address,
                    details_json=json.dumps(details or {}),
                )
            )
            db.commit()
    except Exception:
        pass


def query_audit_logs(limit: int = 50) -> list:
    with _db() as db:
        rows = db.query(AuditLog).order_by(desc(AuditLog.created_at)).limit(limit).all()
        return [
            {
                "id": r.id,
                "username": r.username,
                "action": r.action,
                "resource": r.resource,
                "status": r.status,
                "ip_address": r.ip_address,
                "details": json.loads(r.details_json or "{}"),
                "created_at": r.created_at.isoformat() if r.created_at else "",
            }
            for r in rows
        ]


def get_user_by_username(username: str) -> dict | None:
    with _db() as db:
        user = db.query(User).filter_by(username=username).first()
        if not user:
            return None
        return {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "password_hash": user.password_hash,
            "role": user.role.name if user.role else "viewer",
            "permissions": json.loads(user.role.permissions_json or "[]") if user.role else [],
            "is_active": user.is_active,
        }


def touch_user_login(user_id: int) -> None:
    with _db() as db:
        u = db.query(User).filter_by(id=user_id).first()
        if u:
            u.last_login_at = datetime.now(timezone.utc)
            db.commit()
