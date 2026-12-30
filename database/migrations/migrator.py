"""
migrator.py
-----------
Versioned database migration runner for PromptShield.
Tracks applied migrations in `schema_migrations`, creates tables,
and idempotently seeds default RBAC roles, users, and application settings.
"""

import json
from datetime import datetime, timezone
from argon2 import PasswordHasher
from sqlalchemy import text

import config
from database.models import (
    AppSetting,
    Base,
    Role,
    User,
    get_engine,
    get_session_factory,
)

_ph = PasswordHasher()


def _ensure_migrations_table(engine):
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version VARCHAR(64) PRIMARY KEY, "
                "description VARCHAR(255) NOT NULL, "
                "applied_at VARCHAR(64) NOT NULL)"
            )
        )
        if str(engine.url).startswith("sqlite"):
            conn.execute(text("PRAGMA journal_mode=WAL"))
            conn.execute(text("PRAGMA foreign_keys=ON"))


def _applied_versions(engine) -> set:
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT version FROM schema_migrations")).fetchall()
        return {r[0] for r in rows}


def _record_migration(engine, version: str, description: str):
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO schema_migrations (version, description, applied_at) "
                "VALUES (:v, :d, :t)"
            ),
            {
                "v": version,
                "d": description,
                "t": datetime.now(timezone.utc).isoformat(),
            },
        )


def _migration_001_initial_schema(engine):
    Base.metadata.create_all(engine)


def _migration_002_seed_defaults(engine):
    Session = get_session_factory(str(engine.url))
    with Session() as db:
        roles_spec = [
            (
                "admin",
                "Full administrative access including model training, settings, and log retention.",
                ["analyze", "chat", "logs:read", "logs:export", "logs:purge", "analytics:read", "models:manage", "settings:manage", "audit:read"],
            ),
            (
                "analyst",
                "Security analyst access to inspect logs, export reports, and view analytics.",
                ["analyze", "chat", "logs:read", "logs:export", "analytics:read", "models:read"],
            ),
            (
                "viewer",
                "Standard user access to Prompt Analyzer and Shielded Chat.",
                ["analyze", "chat"],
            ),
        ]
        role_map = {}
        for name, desc, perms in roles_spec:
            role = db.query(Role).filter_by(name=name).first()
            if not role:
                role = Role(name=name, description=desc, permissions_json=json.dumps(perms))
                db.add(role)
                db.flush()
            role_map[name] = role

        users_spec = [
            (config.PROMPTSHIELD_ADMIN_USER, "admin@promptshield.local", config.PROMPTSHIELD_ADMIN_PASSWORD, "admin"),
            (config.PROMPTSHIELD_ANALYST_USER, "analyst@promptshield.local", config.PROMPTSHIELD_ANALYST_PASSWORD, "analyst"),
        ]
        for username, email, pwd, role_name in users_spec:
            if not db.query(User).filter_by(username=username).first():
                db.add(
                    User(
                        username=username,
                        email=email,
                        password_hash=_ph.hash(pwd),
                        role_id=role_map[role_name].id,
                        is_active=True,
                    )
                )

        settings_spec = [
            ("rule_weight", str(config.RULE_WEIGHT), "float", "Weight of rule-based detector in hybrid risk score"),
            ("ml_weight", str(config.ML_WEIGHT), "float", "Weight of ML detector in hybrid risk score"),
            ("context_weight", str(config.CONTEXT_WEIGHT), "float", "Weight of contextual detector in hybrid risk score"),
            ("safe_threshold", str(config.SAFE_THRESHOLD), "float", "Upper threshold for SAFE classification"),
            ("suspicious_threshold", str(config.SUSPICIOUS_THRESHOLD), "float", "Upper threshold for SUSPICIOUS classification"),
            ("context_detection_enabled", str(config.CONTEXT_DETECTION_ENABLED).lower(), "bool", "Enable contextual injection detector"),
            ("sanitization_enabled", str(config.SANITIZATION_ENABLED).lower(), "bool", "Enable conservative prompt sanitization for SUSPICIOUS inputs"),
            ("max_upload_mb", str(config.MAX_UPLOAD_MB), "int", "Maximum file upload size in MB"),
            ("rate_limit_per_minute", str(config.RATE_LIMIT_PER_MINUTE), "int", "API requests allowed per minute per client"),
            ("log_retention_days", str(config.LOG_RETENTION_DAYS), "int", "Retention window for analysis and security logs in days"),
        ]
        for key, val, vtype, desc in settings_spec:
            if not db.query(AppSetting).filter_by(key=key).first():
                db.add(AppSetting(key=key, value=val, value_type=vtype, description=desc, updated_by="migration"))

        db.commit()


MIGRATIONS = [
    ("001_initial_schema", "Create core PromptShield relational tables", _migration_001_initial_schema),
    ("002_seed_defaults", "Seed RBAC roles, initial users, and runtime settings", _migration_002_seed_defaults),
]


def run_migrations(db_url: str = None) -> list:
    """Applies any pending migrations and returns the list of newly applied versions."""
    engine = get_engine(db_url)
    _ensure_migrations_table(engine)
    applied = _applied_versions(engine)
    newly_applied = []

    for version, desc, fn in MIGRATIONS:
        if version not in applied:
            fn(engine)
            _record_migration(engine, version, desc)
            newly_applied.append(version)

    return newly_applied
