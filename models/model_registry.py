"""
model_registry.py
-----------------
Versioned model artifact registry (`models/registry.json`) synchronized
with the database `ModelVersion` table when available.
"""

import os
import json
import shutil
from datetime import datetime, timezone

import config

VERSIONS_DIR = os.path.join(config.MODEL_DIR, "versions")
os.makedirs(VERSIONS_DIR, exist_ok=True)


def _read_registry() -> dict:
    if not os.path.exists(config.MODEL_REGISTRY_PATH):
        return {"active_version": None, "models": []}
    try:
        with open(config.MODEL_REGISTRY_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {"active_version": None, "models": []}
        data.setdefault("models", [])
        return data
    except Exception:
        return {"active_version": None, "models": []}


def _write_registry(data: dict) -> None:
    os.makedirs(os.path.dirname(config.MODEL_REGISTRY_PATH), exist_ok=True)
    with open(config.MODEL_REGISTRY_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def register_model(meta: dict, activate: bool = True) -> dict:
    reg = _read_registry()
    version = meta["version"]
    models = [m for m in reg["models"] if m.get("version") != version]
    entry = {
        **meta,
        "is_active": bool(activate),
        "trained_at": meta.get("trained_at") or datetime.now(timezone.utc).isoformat(),
    }
    if activate:
        for m in models:
            m["is_active"] = False
        reg["active_version"] = version
    models.insert(0, entry)
    reg["models"] = models
    _write_registry(reg)
    return entry


def get_active_model_meta() -> dict | None:
    reg = _read_registry()
    active_v = reg.get("active_version")
    for m in reg.get("models", []):
        if m.get("version") == active_v or m.get("is_active"):
            return m
    return reg["models"][0] if reg.get("models") else None


def list_registered_models() -> list[dict]:
    return _read_registry().get("models", [])


def activate_model(version: str) -> dict | None:
    reg = _read_registry()
    target = None
    for m in reg.get("models", []):
        if m.get("version") == version:
            target = m
            m["is_active"] = True
        else:
            m["is_active"] = False
    if not target:
        return None
    reg["active_version"] = version
    _write_registry(reg)

    model_art = target.get("artifact_path")
    vec_art = target.get("vectorizer_path")
    if not model_art or not os.path.exists(model_art):
        model_art = os.path.join(VERSIONS_DIR, version, "model.pkl")
    if not vec_art or not os.path.exists(vec_art):
        vec_art = os.path.join(VERSIONS_DIR, version, "vectorizer.pkl")
    if model_art and os.path.exists(model_art):
        shutil.copy2(model_art, config.MODEL_PATH)
    if vec_art and os.path.exists(vec_art):
        shutil.copy2(vec_art, config.VECTORIZER_PATH)
    return target
