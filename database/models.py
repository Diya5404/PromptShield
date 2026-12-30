"""
database/models.py
------------------
SQLAlchemy ORM schema for PromptShield.
Supports SQLite locally and PostgreSQL in production via DATABASE_URL.
"""

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

import config

Base = declarative_base()


def utcnow():
    return datetime.now(timezone.utc)


class Role(Base):
    __tablename__ = "roles"

    id = Column(Integer, primary_key=True)
    name = Column(String(32), unique=True, nullable=False)  # admin, analyst, viewer
    description = Column(String(255), nullable=False, default="")
    permissions_json = Column(Text, nullable=False, default="[]")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    users = relationship("User", back_populates="role")


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(128), unique=True, nullable=True)
    password_hash = Column(String(255), nullable=False)
    role_id = Column(Integer, ForeignKey("roles.id"), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_login_at = Column(DateTime(timezone=True), nullable=True)

    role = relationship("Role", back_populates="users")


class AnalysisRecord(Base):
    __tablename__ = "analysis_records"

    id = Column(Integer, primary_key=True)
    request_id = Column(String(36), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    input_type = Column(String(24), nullable=False, index=True)  # text, image, pdf, chat
    modality = Column(String(24), nullable=False, default="text")
    original_filename = Column(String(255), nullable=True)
    prompt_hash = Column(String(64), nullable=False, index=True)
    prompt_preview = Column(String(512), nullable=False)
    char_count = Column(Integer, nullable=False, default=0)
    word_count = Column(Integer, nullable=False, default=0)
    language = Column(String(32), nullable=False, default="latin/en")
    extraction_meta_json = Column(Text, nullable=False, default="{}")
    preprocessing_steps_json = Column(Text, nullable=False, default="[]")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    risk_assessment = relationship(
        "RiskAssessment", back_populates="analysis", uselist=False, cascade="all, delete-orphan"
    )
    indicators = relationship(
        "DetectionIndicator", back_populates="analysis", cascade="all, delete-orphan"
    )
    sanitization = relationship(
        "SanitizationRecord", back_populates="analysis", uselist=False, cascade="all, delete-orphan"
    )
    security_events = relationship(
        "SecurityEvent", back_populates="analysis", cascade="all, delete-orphan"
    )


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"

    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("analysis_records.id", ondelete="CASCADE"), unique=True, nullable=False)
    risk_score = Column(Float, nullable=False)
    rule_score = Column(Float, nullable=False)
    ml_score = Column(Float, nullable=False)
    contextual_score = Column(Float, nullable=False, default=0.0)
    rule_weight = Column(Float, nullable=False, default=0.45)
    ml_weight = Column(Float, nullable=False, default=0.45)
    context_weight = Column(Float, nullable=False, default=0.10)
    classification_label = Column(String(16), nullable=False, index=True)  # SAFE, SUSPICIOUS, MALICIOUS
    attack_category = Column(String(64), nullable=False, default="benign", index=True)
    ml_model_version = Column(String(64), nullable=False, default="unknown")
    latency_ms = Column(Float, nullable=False, default=0.0)
    explanation_json = Column(Text, nullable=False, default="{}")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    analysis = relationship("AnalysisRecord", back_populates="risk_assessment")


class DetectionIndicator(Base):
    __tablename__ = "detection_indicators"

    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("analysis_records.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_id = Column(String(32), nullable=False)
    category = Column(String(64), nullable=False)
    label = Column(String(160), nullable=False)
    severity = Column(String(16), nullable=False, default="medium")
    weight = Column(Float, nullable=False, default=0.0)
    match_count = Column(Integer, nullable=False, default=1)
    evidence_snippet = Column(String(255), nullable=True)

    analysis = relationship("AnalysisRecord", back_populates="indicators")


class SanitizationRecord(Base):
    __tablename__ = "sanitization_records"

    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("analysis_records.id", ondelete="CASCADE"), unique=True, nullable=False)
    applied = Column(Boolean, default=False, nullable=False)
    method = Column(String(64), nullable=False, default="none")
    original_risk_score = Column(Float, nullable=False, default=0.0)
    sanitized_risk_score = Column(Float, nullable=True)
    original_label = Column(String(16), nullable=False, default="SAFE")
    post_validation_label = Column(String(16), nullable=True)
    validation_passed = Column(Boolean, default=False, nullable=False)
    sanitized_preview = Column(String(512), nullable=True)
    reason = Column(Text, nullable=False, default="")
    transformations_json = Column(Text, nullable=False, default="[]")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    analysis = relationship("AnalysisRecord", back_populates="sanitization")


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True)
    event_id = Column(String(36), unique=True, nullable=False, index=True)
    analysis_id = Column(Integer, ForeignKey("analysis_records.id", ondelete="CASCADE"), nullable=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    event_type = Column(String(48), nullable=False, index=True)  # ANALYSIS, CHAT_INPUT_BLOCK, CHAT_OUTPUT_BLOCK, SANITIZED, AUTH_FAIL, RATE_LIMIT
    severity = Column(String(16), nullable=False, default="info", index=True)  # info, low, medium, high, critical
    classification = Column(String(16), nullable=False, default="SAFE", index=True)
    attack_category = Column(String(64), nullable=False, default="none")
    input_source = Column(String(24), nullable=False, default="text")
    action_taken = Column(String(32), nullable=False, default="ALLOW")  # ALLOW, SANITIZE_ALLOW, BLOCK, QUARANTINE
    message = Column(Text, nullable=False, default="")
    ip_address = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    analysis = relationship("AnalysisRecord", back_populates="security_events")


class ChatSession(Base):
    __tablename__ = "chat_sessions"

    id = Column(Integer, primary_key=True)
    session_uid = Column(String(36), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    title = Column(String(160), nullable=False, default="Shielded Chat Session")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    messages = relationship("ChatMessage", back_populates="session", cascade="all, delete-orphan")


class ChatMessage(Base):
    __tablename__ = "chat_messages"

    id = Column(Integer, primary_key=True)
    session_id = Column(Integer, ForeignKey("chat_sessions.id", ondelete="CASCADE"), nullable=False, index=True)
    role = Column(String(16), nullable=False)  # user, assistant, shield
    content_preview = Column(String(1024), nullable=False)
    decision = Column(String(32), nullable=False)  # ALLOWED, SANITIZED_ALLOWED, BLOCKED_INPUT, BLOCKED_OUTPUT, LLM_ERROR
    input_label = Column(String(16), nullable=True)
    input_risk_score = Column(Float, nullable=True)
    output_label = Column(String(16), nullable=True)
    output_risk_score = Column(Float, nullable=True)
    sanitized = Column(Boolean, default=False, nullable=False)
    blocked_reason = Column(Text, nullable=True)
    latency_ms = Column(Float, nullable=False, default=0.0)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    session = relationship("ChatSession", back_populates="messages")


class ModelVersion(Base):
    __tablename__ = "model_versions"

    id = Column(Integer, primary_key=True)
    version = Column(String(64), unique=True, nullable=False, index=True)
    algorithm = Column(String(64), nullable=False)
    dataset_version = Column(String(64), nullable=False)
    dataset_size = Column(Integer, nullable=False, default=0)
    accuracy = Column(Float, nullable=False, default=0.0)
    precision = Column(Float, nullable=False, default=0.0)
    recall = Column(Float, nullable=False, default=0.0)
    f1_score = Column(Float, nullable=False, default=0.0)
    macro_f1 = Column(Float, nullable=False, default=0.0)
    roc_auc = Column(Float, nullable=False, default=0.0)
    fpr = Column(Float, nullable=False, default=0.0)
    fnr = Column(Float, nullable=False, default=0.0)
    latency_ms = Column(Float, nullable=False, default=0.0)
    artifact_path = Column(String(255), nullable=False)
    metrics_json = Column(Text, nullable=False, default="{}")
    is_active = Column(Boolean, default=False, nullable=False)
    trained_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class DatasetVersion(Base):
    __tablename__ = "dataset_versions"

    id = Column(Integer, primary_key=True)
    version = Column(String(64), unique=True, nullable=False, index=True)
    total_samples = Column(Integer, nullable=False, default=0)
    benign_count = Column(Integer, nullable=False, default=0)
    malicious_count = Column(Integer, nullable=False, default=0)
    suspicious_count = Column(Integer, nullable=False, default=0)
    sources_json = Column(Text, nullable=False, default="{}")
    splits_json = Column(Text, nullable=False, default="{}")
    checksum = Column(String(64), nullable=False, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    username = Column(String(64), nullable=False, default="anonymous")
    action = Column(String(64), nullable=False, index=True)
    resource = Column(String(128), nullable=False)
    status = Column(String(24), nullable=False, default="SUCCESS")
    ip_address = Column(String(64), nullable=True)
    details_json = Column(Text, nullable=False, default="{}")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class AppSetting(Base):
    __tablename__ = "app_settings"

    key = Column(String(64), primary_key=True)
    value = Column(String(255), nullable=False)
    value_type = Column(String(16), nullable=False, default="string")
    description = Column(String(255), nullable=False, default="")
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    updated_by = Column(String(64), nullable=False, default="system")


Index("ix_security_events_created_cls", SecurityEvent.created_at, SecurityEvent.classification)

_ENGINE = None
_SESSION_FACTORY = None


def get_engine(db_url: str = None):
    global _ENGINE
    url = db_url or config.DATABASE_URL
    if _ENGINE is None or str(_ENGINE.url) != url:
        connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
        _ENGINE = create_engine(url, connect_args=connect_args, future=True, pool_pre_ping=True)
    return _ENGINE


def get_session_factory(db_url: str = None):
    global _SESSION_FACTORY
    engine = get_engine(db_url)
    _SESSION_FACTORY = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    return _SESSION_FACTORY


def reset_engine():
    global _ENGINE, _SESSION_FACTORY
    if _ENGINE is not None:
        _ENGINE.dispose()
    _ENGINE = None
    _SESSION_FACTORY = None
