"""
analytics/reports.py
--------------------
CSV and JSON security event log export utilities.
"""

import csv
import io
import json
from database import repository


def export_logs_json(filters: dict) -> str:
    res = repository.query_security_logs(
        search=filters.get("search", ""),
        classification=filters.get("classification", ""),
        category=filters.get("category", ""),
        input_type=filters.get("input_type", ""),
        date_from=filters.get("date_from", ""),
        date_to=filters.get("date_to", ""),
        page=1,
        per_page=10000,
    )
    return json.dumps(res["items"], indent=2)


def export_logs_csv(filters: dict) -> str:
    res = repository.query_security_logs(
        search=filters.get("search", ""),
        classification=filters.get("classification", ""),
        category=filters.get("category", ""),
        input_type=filters.get("input_type", ""),
        date_from=filters.get("date_from", ""),
        date_to=filters.get("date_to", ""),
        page=1,
        per_page=10000,
    )
    buf = io.StringIO()
    fields = [
        "id", "timestamp", "input_type", "classification", "attack_category",
        "risk_score", "rule_score", "ml_score", "contextual_score",
        "action_taken", "sanitized", "sanitization_passed", "latency_ms",
        "original_filename", "prompt_preview",
    ]
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for item in res["items"]:
        writer.writerow(item)
    return buf.getvalue()
