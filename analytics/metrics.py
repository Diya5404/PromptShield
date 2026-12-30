"""
analytics/metrics.py
--------------------
Aggregates real-time dashboard KPIs, analytics metrics, and model/dataset
evaluation summaries from SQLite/PostgreSQL and `results/` artifacts.
Never fabricates statistics when tables are empty.
"""

import os
import json
import config
from database import repository
from models import model_registry


def get_dashboard_metrics() -> dict:
    return repository.get_dashboard_stats()


def get_security_analytics() -> dict:
    data = repository.get_analytics_data()
    eval_path = os.path.join(config.RESULTS_FOLDER, "evaluation_report.json")
    comp_path = os.path.join(config.RESULTS_FOLDER, "model_comparison.json")

    eval_report = {}
    if os.path.exists(eval_path):
        try:
            eval_report = json.load(open(eval_path, encoding="utf-8"))
        except Exception:
            pass

    comp_report = {}
    if os.path.exists(comp_path):
        try:
            comp_report = json.load(open(comp_path, encoding="utf-8"))
        except Exception:
            pass

    data["evaluation_report"] = eval_report
    data["model_comparison"] = comp_report
    data["registered_models"] = model_registry.list_registered_models()
    return data
