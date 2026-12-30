"""
detection/ml_detector.py
------------------------
Loads the active trained ML model + TF-IDF vectorizer and exposes `predict(text)`,
`is_ready()`, `reload_model()`, and `get_active_model_info()`.
Supports any scikit-learn estimator exposing `predict_proba` or `decision_function`.
"""

import os
import math
import joblib

import config
from models import model_registry

_model = None
_vectorizer = None
_load_error = None
_active_meta = None


def _load(force: bool = False):
    global _model, _vectorizer, _load_error, _active_meta
    if not force and _model is not None and _vectorizer is not None:
        return
    _load_error = None
    try:
        if not (os.path.exists(config.MODEL_PATH) and os.path.exists(config.VECTORIZER_PATH)):
            raise FileNotFoundError(
                "Model/vectorizer not found. Run `python models/train_model.py` first."
            )
        _model = joblib.load(config.MODEL_PATH)
        _vectorizer = joblib.load(config.VECTORIZER_PATH)
        _active_meta = model_registry.get_active_model_meta() or {}
    except Exception as exc:  # pragma: no cover
        _model = None
        _vectorizer = None
        _load_error = str(exc)


def reload_model() -> bool:
    _load(force=True)
    return is_ready()


def is_ready() -> bool:
    _load()
    return _model is not None and _vectorizer is not None


def get_active_model_info() -> dict:
    _load()
    meta = _active_meta or {}
    return {
        "available": is_ready(),
        "version": meta.get("version", "v1.0-baseline"),
        "algorithm": meta.get("algorithm", type(_model).__name__ if _model else "unavailable"),
        "dataset_version": meta.get("dataset_version", "unknown"),
        "trained_at": meta.get("trained_at"),
        "metrics": meta.get("metrics", {}),
    }


def predict(text: str) -> dict:
    """
    Returns:
        {
            "ml_score": float in [0, 1],
            "prediction": "MALICIOUS" | "SAFE" | "UNAVAILABLE",
            "confidence": float in [0, 1],
            "algorithm": str,
            "model_version": str,
            "available": bool,
            "error": str | None,
        }
    """
    _load()
    if not is_ready():
        return {
            "ml_score": 0.0,
            "prediction": "UNAVAILABLE",
            "confidence": 0.0,
            "algorithm": "unavailable",
            "model_version": "none",
            "available": False,
            "error": _load_error,
        }

    vec = _vectorizer.transform([text or ""])
    if hasattr(_model, "predict_proba"):
        proba = _model.predict_proba(vec)[0]
        classes = list(_model.classes_)
        mal_idx = classes.index(1) if 1 in classes else 1
        ml_score = float(proba[mal_idx])
    elif hasattr(_model, "decision_function"):
        margin = float(_model.decision_function(vec)[0])
        ml_score = 1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, margin))))
    else:
        pred_cls = int(_model.predict(vec)[0])
        ml_score = 1.0 if pred_cls == 1 else 0.0

    prediction = "MALICIOUS" if ml_score >= 0.5 else "SAFE"
    confidence = ml_score if prediction == "MALICIOUS" else 1.0 - ml_score
    meta = _active_meta or {}

    return {
        "ml_score": round(ml_score, 4),
        "prediction": prediction,
        "confidence": round(confidence, 4),
        "algorithm": meta.get("algorithm") or type(_model).__name__,
        "model_version": meta.get("version") or "v1.0-baseline",
        "available": True,
        "error": None,
    }
