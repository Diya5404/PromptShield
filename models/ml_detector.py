"""
models/ml_detector.py
---------------------
Backward-compatible re-export shim pointing to `detection.ml_detector`.
"""

from detection.ml_detector import (  # noqa: F401
    is_ready,
    predict,
    reload_model,
    get_active_model_info,
)
